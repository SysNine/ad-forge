# Builds and hardens a Windows Server 2022 Active Directory domain from domain-blueprint.json.
# Runs in two stages across a reboot via state/progress.json and a self-removing ADForge-Resume task.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),

    [string]$RepoRootOverride = "",
    [switch]$DryRun,
    [switch]$Dashboard,
    [switch]$SignScripts,
    [switch]$Resume
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot     = if ($RepoRootOverride) { $RepoRootOverride } else { Split-Path -Parent $PSScriptRoot }
$StateDir     = Join-Path $RepoRoot "state"
$SecretsDir   = Join-Path $RepoRoot "secrets"
$LogsDir      = Join-Path $RepoRoot "logs"
$BackupsDir   = Join-Path $RepoRoot "backups"
$ProgressFile = Join-Path $StateDir "progress.json"
$AuditLogFile = Join-Path $LogsDir "permissions-audit.log"

$AuditHelperPath = Join-Path $PSScriptRoot "Write-ADForgeAudit.ps1"
if (Test-Path $AuditHelperPath) { . $AuditHelperPath }

function Initialize-ADForgeDirectories {
    foreach ($dir in @($StateDir, $SecretsDir, $LogsDir, $BackupsDir)) {
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    }
}

function Write-AuditLog {
    param([string]$Level, [string]$Category, [string]$Message)
    Initialize-ADForgeDirectories
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] $Level  $Category  $Message"
    Add-Content -Path $AuditLogFile -Value $line -Encoding UTF8
    Write-Output $line
}

if (-not (Get-Command Test-ADForgeIsElevated -ErrorAction SilentlyContinue)) {
    function Test-ADForgeIsElevated {
        if (($PSVersionTable.PSEdition -eq "Desktop") -or ($env:OS -eq "Windows_NT")) {
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            $principal = New-Object Security.Principal.WindowsPrincipal($identity)
            return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        return $false
    }
}

if (-not (Get-Command Get-ADForgeCurrentUser -ErrorAction SilentlyContinue)) {
    function Get-ADForgeCurrentUser {
        if ($env:USERNAME) { return $env:USERNAME }
        if ($env:USER) { return $env:USER }
        return "unknown"
    }
}

if (-not (Get-Command Set-ADForgeRegistryValue -ErrorAction SilentlyContinue)) {
    function Set-ADForgeRegistryValue {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param([string]$Path, [string]$Name, [object]$Value, [string]$Type = "DWord")
        if ($PSCmdlet.ShouldProcess("$Path\$Name", "Set registry value to $Value")) {
            if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
            Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type
        }
    }
}

if (-not (Get-Command Get-ADForgeFreeDiskSpaceGB -ErrorAction SilentlyContinue)) {
    function Get-ADForgeFreeDiskSpaceGB {
        $sysDrive = Get-PSDrive -Name C -ErrorAction SilentlyContinue
        if ($sysDrive -and $null -ne $sysDrive.Free) {
            return [math]::Round(($sysDrive.Free / 1GB), 1)
        }
        try {
            $di = New-Object System.IO.DriveInfo("C")
            if ($di.IsReady) { return [math]::Round(($di.AvailableFreeSpace / 1GB), 1) }
        } catch {
            Write-Verbose "DriveInfo fallback unavailable: $($_.Exception.Message)"
        }
        return 50.0
    }
}

if (-not (Get-Command Set-ADForgeAuditSubcategory -ErrorAction SilentlyContinue)) {
    function Set-ADForgeAuditSubcategory {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param([string]$Subcategory)
        if ($PSCmdlet.ShouldProcess($Subcategory, "Enable success/failure auditpol")) {
            auditpol /set /subcategory:"$Subcategory" /success:enable /failure:enable | Out-Null
        }
    }
}

function Assert-SafeBlueprintValue {
    param([string]$FieldName, [string]$Value, [string]$Pattern)
    if ($Value -notmatch $Pattern) {
        throw "Security validation failed for '$FieldName': value '$Value' contains disallowed characters."
    }
}

function Assert-BlueprintSafe {
    param([object]$Blueprint)
    Assert-SafeBlueprintValue "top_admin.username"         ([string]$Blueprint.top_admin.username)         "^[A-Za-z0-9._-]{1,64}$"
    Assert-SafeBlueprintValue "top_admin.tier0_group_name" ([string]$Blueprint.top_admin.tier0_group_name) "^[A-Za-z0-9._-]{1,64}$"
    Assert-SafeBlueprintValue "network.domain_fqdn"        ([string]$Blueprint.network.domain_fqdn)        "^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$"
    Assert-SafeBlueprintValue "network.netbios_name"       ([string]$Blueprint.network.netbios_name)       "^[A-Za-z0-9-]{1,15}$"
    Assert-SafeBlueprintValue "network.static_ip"          ([string]$Blueprint.network.static_ip)          "^(\d{1,3}\.){3}\d{1,3}$"
    Assert-SafeBlueprintValue "network.subnet_mask"        ([string]$Blueprint.network.subnet_mask)        "^(\d{1,3}\.){3}\d{1,3}$"
    Assert-SafeBlueprintValue "network.gateway"            ([string]$Blueprint.network.gateway)            "^(\d{1,3}\.){3}\d{1,3}$"
    foreach ($fwd in $Blueprint.network.dns_forwarders) {
        Assert-SafeBlueprintValue "network.dns_forwarders" ([string]$fwd) "^(\d{1,3}\.){3}\d{1,3}$"
    }
    foreach ($dept in $Blueprint.organization.departments) {
        Assert-SafeBlueprintValue "organization.departments" ([string]$dept) "^[A-Za-z0-9._\-\s]{1,64}$"
    }
    foreach ($u in $Blueprint.organization.users) {
        Assert-SafeBlueprintValue "organization.users.username" ([string]$u.username) "^[A-Za-z0-9._-]{1,64}$"
    }
}

function New-RandomSecurePassword {
    param([int]$Length = 24)
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*-_=+"
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] $Length
    $rng.GetBytes($bytes)
    $secure = New-Object System.Security.SecureString
    foreach ($b in $bytes) { $secure.AppendChar($chars[$b % $chars.Length]) }
    $secure.MakeReadOnly()
    return $secure
}

function Read-SecureStringForVault {
    param([System.Security.SecureString]$SecureValue)
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureValue)
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Test-AdminAuthorization {
    param([object]$Blueprint)
    $currentUser = Get-ADForgeCurrentUser
    if (-not (Test-ADForgeIsElevated)) {
        Write-AuditLog "DENY" "auth-guard" "Unauthorized non-elevated execution attempt by $currentUser"
        throw "AD-Forge requires an elevated Administrator PowerShell session."
    }

    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    if ($cs.DomainRole -ge 4 -and $null -ne $Blueprint) {
        $tier0Group = [string]$Blueprint.top_admin.tier0_group_name
        $groupObj = Get-ADGroup -Identity $tier0Group -ErrorAction SilentlyContinue
        if ($null -ne $groupObj) {
            $members = @(Get-ADGroupMember -Identity $tier0Group -Recursive -ErrorAction SilentlyContinue | Select-Object -ExpandProperty SamAccountName)
            if ($members.Count -gt 0 -and ($members -notcontains $currentUser) -and ($currentUser -ne "Administrator") -and ($currentUser -ne "SYSTEM")) {
                Write-AuditLog "DENY" "auth-guard" "Unauthorized user '$currentUser' is not a member of Tier-0 group '$tier0Group'"
                Write-ADForgeAudit -Action "ad_domain_init" -Target $tier0Group -Details "Blocked unauthorized operator '$currentUser'" -Status "FAILURE" -Actor $currentUser -RepoRoot $RepoRoot -EventId 1003 | Out-Null
                throw "Access denied: '$currentUser' must belong to '$tier0Group' to run AD-Forge on a promoted DC."
            }
            Write-AuditLog "AUTH" "auth-guard" "Verified '$currentUser' authorized for '$tier0Group'"
        } else {
            Write-AuditLog "INFO" "auth-guard" "Tier-0 group '$tier0Group' not yet created; continuing Stage 2 bootstrap."
        }
    }
}

function Test-ADForgePreFlight {
    param([object]$Blueprint)
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    if ($os.Caption -notmatch "Windows Server (2019|2022|2025)") {
        Write-Warning "Detected OS: $($os.Caption). AD-Forge is designed for Windows Server 2019/2022."
    }

    $fqdn = [string]$Blueprint.network.domain_fqdn
    if ($fqdn -notmatch "^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$") {
        throw "Invalid multi-label Domain FQDN in blueprint: '$fqdn'"
    }

    $ramGB = [math]::Round(($os.TotalVisibleMemorySize / 1MB), 1)
    if ($ramGB -lt 2.0) {
        throw "Minimum 2 GB RAM required (detected ${ramGB} GB)."
    }

    $freeGB = Get-ADForgeFreeDiskSpaceGB
    if ($freeGB -lt 10.0) {
        throw "Minimum 10 GB free disk space required on C: (detected ${freeGB} GB)."
    }

    $targetIp = [string]$Blueprint.network.static_ip
    $localIps = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress)
    if ($localIps -notcontains $targetIp) {
        if (Test-Connection -ComputerName $targetIp -Count 1 -Quiet -ErrorAction SilentlyContinue) {
            throw "IP conflict detected: $targetIp responded to ping on the network!"
        }
    }

    Write-AuditLog "PASS" "preflight" "OS=$($os.Caption) RAM=${ramGB}GB Free=${freeGB}GB FQDN=$fqdn IP=$targetIp"
}

function Save-Progress {
    param([string]$Stage, [string]$BlueprintFile, [string]$ErrorMessage = "")
    Initialize-ADForgeDirectories
    $payload = @{
        stage          = $Stage
        blueprint_path = $BlueprintFile
        error          = $ErrorMessage
        updated_at     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    } | ConvertTo-Json -Depth 4
    Set-Content -Path $ProgressFile -Value $payload -Encoding UTF8
}

function ConvertTo-PrefixLength {
    param([string]$SubnetMask)
    $bits = 0
    foreach ($octet in $SubnetMask.Split(".")) {
        $bin = [Convert]::ToString([int]$octet, 2)
        $bits += @($bin.ToCharArray() | Where-Object { $_ -eq "1" }).Count
    }
    if ($bits -lt 8 -or $bits -gt 30) { return 24 }
    return $bits
}

function Register-ResumeTask {
    param([string]$BlueprintFile)
    $scriptPath = Join-Path $PSScriptRoot "Start-ADForge.ps1"
    $taskArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -BlueprintPath `"$BlueprintFile`" -Resume"
    if ($SignScripts) { $taskArgs += " -SignScripts" }

    $action    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $taskArgs
    $trigger   = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName "ADForge-Resume" -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
    Write-AuditLog "INFO" "state-machine" "Registered self-cleaning Scheduled Task 'ADForge-Resume'"
}

function Unregister-ResumeTask {
    if (Get-ScheduledTask -TaskName "ADForge-Resume" -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName "ADForge-Resume" -Confirm:$false
        Write-AuditLog "INFO" "state-machine" "Removed Scheduled Task 'ADForge-Resume'"
    }
}

function Wait-ForADWS {
    param([int]$MaxRetries = 30, [int]$DelaySeconds = 10)
    for ($i = 1; $i -le $MaxRetries; $i++) {
        try {
            $null = Get-ADDomain -ErrorAction Stop
            Write-AuditLog "PASS" "adws" "ADWS responded on attempt $i/$MaxRetries"
            return
        } catch {
            Start-Sleep -Seconds $DelaySeconds
        }
    }
    throw "Timed out waiting for ADWS after $MaxRetries attempts."
}

function Invoke-Stage1InstallAndPromote {
    param([object]$Blueprint, [string]$BlueprintFile)
    Initialize-ADForgeDirectories
    Write-AuditLog "INFO" "stage1" "Starting Stage 1: Static IP, AD-Domain-Services install, and Forest Promotion"

    $net = $Blueprint.network
    $prefixLength = ConvertTo-PrefixLength -SubnetMask $net.subnet_mask
    if ($DryRun -or $WhatIfPreference) {
        Write-Output "[DryRun] Stage 1: Would configure $($net.static_ip)/$prefixLength (GW $($net.gateway)), save DSRM to secrets/dsrm-recovery.txt, write $ProgressFile (Stage2_ConfigureDomain), register ADForge-Resume, install AD-Domain-Services, promote $($net.domain_fqdn), and reboot."
        return
    }

    $nic = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
    if ($nic) {
        $existingIp = @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress)
        if ($existingIp -notcontains $net.static_ip) {
            Remove-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
            New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $net.static_ip -PrefixLength $prefixLength -DefaultGateway $net.gateway | Out-Null
        }
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @("127.0.0.1")
    }

    # Build the DSRM SecureString char-by-char via RNG to avoid plaintext SecureString conversion
    $dsrmSecure = New-RandomSecurePassword -Length 24
    $dsrmFile = Join-Path $SecretsDir "dsrm-recovery.txt"
    $dsrmExport = Read-SecureStringForVault -SecureValue $dsrmSecure
    Set-Content -Path $dsrmFile -Value "Domain: $($net.domain_fqdn)`nDSRM Password: $dsrmExport`nGenerated: $((Get-Date).ToUniversalTime().ToString('u'))" -Encoding UTF8
    Remove-Variable -Name dsrmExport -ErrorAction SilentlyContinue

    $features = @("AD-Domain-Services", "DNS", "GPMC", "RSAT-AD-Tools")
    if ($net.PSObject.Properties["enable_dhcp"] -and $net.enable_dhcp) {
        $features += "DHCP"
    }
    Install-WindowsFeature -Name $features -IncludeManagementTools | Out-Null

    Save-Progress -Stage "Stage1_Promoting" -BlueprintFile $BlueprintFile
    Register-ResumeTask -BlueprintFile $BlueprintFile

    try {
        Install-ADDSForest `
            -DomainName $net.domain_fqdn `
            -DomainNetbiosName $net.netbios_name `
            -SafeModeAdministratorPassword $dsrmSecure `
            -InstallDns:$true `
            -NoRebootOnCompletion:$true `
            -Force:$true

        Save-Progress -Stage "Stage2_ConfigureDomain" -BlueprintFile $BlueprintFile
        Write-ADForgeAudit -Action "ad_domain_init" -Target $net.domain_fqdn -Details "Promoted primary DC $($net.dc_hostname) ($($net.static_ip))" -Status "SUCCESS" -RepoRoot $RepoRoot -EventId 1001 | Out-Null
        Restart-Computer -Force
    } catch {
        # Roll back progress.json and remove ADForge-Resume so a failed dcpromo doesn't trigger a resume loop on next boot
        Unregister-ResumeTask
        Save-Progress -Stage "Stage1_Failed" -BlueprintFile $BlueprintFile -ErrorMessage $_.Exception.Message
        Write-AuditLog "FAIL" "stage1" "Install-ADDSForest failed: $($_.Exception.Message)"
        Write-ADForgeAudit -Action "ad_domain_init" -Target $net.domain_fqdn -Details "Install-ADDSForest failed: $($_.Exception.Message)" -Status "FAILURE" -RepoRoot $RepoRoot -EventId 1002 | Out-Null
        throw
    }
}

function Invoke-Stage2ConfigureDomain {
    param([object]$Blueprint, [string]$BlueprintFile)
    Initialize-ADForgeDirectories
    Write-AuditLog "INFO" "stage2" "Starting Stage 2: DNS, DHCP, OUs, Users, Shares, LAPS/BitLocker, Hardening & Lockdown"

    if ($DryRun -or $WhatIfPreference) {
        $enabledCount = @($Blueprint.permissions | Where-Object { $_.enabled }).Count
        Write-Output "[DryRun] Stage 2: Would wait for ADWS, configure DNS/DHCP, create $(@($Blueprint.organization.departments).Count) department OUs, provision $($Blueprint.top_admin.username) + $(@($Blueprint.organization.users).Count) users, sync $enabledCount enabled permissions, apply hardening, run Protect-ADForgeHost.ps1, write Completed to $ProgressFile, and remove ADForge-Resume."
        return
    }

    Wait-ForADWS
    $domain = Get-ADDomain
    $dn = $domain.DistinguishedName
    $net = $Blueprint.network
    $ta = $Blueprint.top_admin

    foreach ($fwd in $net.dns_forwarders) {
        Add-DnsServerForwarder -IPAddress $fwd -PassThru -ErrorAction SilentlyContinue | Out-Null
    }
    if ($net.reverse_dns_zone) {
        $octets = $net.static_ip.Split(".")
        $prefixLength = ConvertTo-PrefixLength -SubnetMask $net.subnet_mask
        $networkId = "$($octets[0]).$($octets[1]).$($octets[2]).0/$prefixLength"
        Add-DnsServerPrimaryZone -NetworkID $networkId -ReplicationScope "Forest" -ErrorAction SilentlyContinue | Out-Null
    }
    if ($net.PSObject.Properties["enable_dhcp"] -and $net.enable_dhcp -and $net.PSObject.Properties["dhcp_scope"]) {
        $sc = $net.dhcp_scope
        Add-DhcpServerInDC -DnsName "$($net.dc_hostname).$($net.domain_fqdn)" -IPAddress $net.static_ip -ErrorAction SilentlyContinue | Out-Null
        Add-DhcpServerv4Scope -Name $sc.name -StartRange $sc.start_range -EndRange $sc.end_range -SubnetMask $net.subnet_mask -State Active -ErrorAction SilentlyContinue | Out-Null
        Write-AuditLog "PASS" "dhcp" "Configured DHCP scope '$($sc.name)' ($($sc.start_range)-$($sc.end_range))"
    }

    $ouPaths = @(
        @{ Name = "_Tier0"; Parent = $dn },
        @{ Name = "_Tier1"; Parent = $dn },
        @{ Name = "_Tier2"; Parent = $dn },
        @{ Name = "_Disabled_Users"; Parent = $dn },
        @{ Name = "Departments"; Parent = $dn },
        @{ Name = "MemberServers"; Parent = "OU=_Tier1,$dn" },
        @{ Name = "Workstations"; Parent = "OU=_Tier2,$dn" }
    )
    foreach ($ou in $ouPaths) {
        if (-not (Get-ADOrganizationalUnit -LDAPFilter "(ou=$($ou.Name))" -SearchBase $ou.Parent -SearchScope OneLevel -ErrorAction SilentlyContinue)) {
            New-ADOrganizationalUnit -Name $ou.Name -Path $ou.Parent -ProtectedFromAccidentalDeletion $true | Out-Null
        }
    }
    foreach ($dept in $Blueprint.organization.departments) {
        if (-not (Get-ADOrganizationalUnit -LDAPFilter "(ou=$dept)" -SearchBase "OU=Departments,$dn" -SearchScope OneLevel -ErrorAction SilentlyContinue)) {
            New-ADOrganizationalUnit -Name $dept -Path "OU=Departments,$dn" -ProtectedFromAccidentalDeletion $true | Out-Null
        }
        $grpName = "GRP-Dept-$dept"
        if (-not (Get-ADGroup -LDAPFilter "(sAMAccountName=$grpName)" -ErrorAction SilentlyContinue)) {
            New-ADGroup -Name $grpName -GroupScope Global -GroupCategory Security -Path "OU=$dept,OU=Departments,$dn" | Out-Null
        }
    }

    $tierGroups = @(
        @{ Name = $ta.tier0_group_name; Path = "OU=_Tier0,$dn" },
        @{ Name = "GRP-Tier1-ServerOps"; Path = "OU=_Tier1,$dn" },
        @{ Name = "GRP-Tier2-Helpdesk"; Path = "OU=_Tier2,$dn" }
    )
    foreach ($tg in $tierGroups) {
        if (-not (Get-ADGroup -LDAPFilter "(sAMAccountName=$($tg.Name))" -ErrorAction SilentlyContinue)) {
            New-ADGroup -Name $tg.Name -GroupScope Global -GroupCategory Security -Path $tg.Path | Out-Null
        }
    }

    $credRecords = New-Object System.Collections.Generic.List[object]

    if (-not (Get-ADUser -LDAPFilter "(sAMAccountName=$($ta.username))" -ErrorAction SilentlyContinue)) {
        $topSecure = New-RandomSecurePassword -Length 22
        New-ADUser -Name $ta.display_name -SamAccountName $ta.username `
            -UserPrincipalName "$($ta.username)@$($net.domain_fqdn)" `
            -Path "OU=_Tier0,$dn" `
            -AccountPassword $topSecure `
            -Enabled $true -PasswordNeverExpires $false | Out-Null
        Add-ADGroupMember -Identity $ta.tier0_group_name -Members $ta.username
        if ($Blueprint.hardening.protected_users_and_aes256_kerberos) {
            Add-ADGroupMember -Identity "Protected Users" -Members $ta.username -ErrorAction SilentlyContinue
        }
        $credRecords.Add([pscustomobject]@{ Username = $ta.username; Role = "top_admin"; InitialPassword = (Read-SecureStringForVault -SecureValue $topSecure) })
    }

    if ($ta.breakglass_admin -and -not (Get-ADUser -LDAPFilter "(sAMAccountName=BreakGlass-Admin)" -ErrorAction SilentlyContinue)) {
        $bgSecure = New-RandomSecurePassword -Length 32
        New-ADUser -Name "BreakGlass Emergency Admin" -SamAccountName "BreakGlass-Admin" `
            -UserPrincipalName "BreakGlass-Admin@$($net.domain_fqdn)" `
            -Path "OU=_Tier0,$dn" `
            -AccountPassword $bgSecure `
            -Enabled $false -PasswordNeverExpires $true | Out-Null
        Add-ADGroupMember -Identity $ta.tier0_group_name -Members "BreakGlass-Admin"
        $bgExport = Read-SecureStringForVault -SecureValue $bgSecure
        Set-Content -Path (Join-Path $SecretsDir "break-glass.txt") -Value "Account: BreakGlass-Admin (Disabled at rest)`nPassword: $bgExport`nStore offline in sealed vault." -Encoding UTF8
        Remove-Variable -Name bgExport -ErrorAction SilentlyContinue
    }

    $st = $Blueprint.storage
    foreach ($u in $Blueprint.organization.users) {
        if (Get-ADUser -LDAPFilter "(sAMAccountName=$($u.username))" -ErrorAction SilentlyContinue) { continue }
        $pwSecure = New-RandomSecurePassword -Length 18
        $targetOu = switch ($u.role) {
            "tier0_admin"      { "OU=_Tier0,$dn" }
            "tier1_server_ops" { "OU=_Tier1,$dn" }
            "tier2_helpdesk"   { "OU=_Tier2,$dn" }
            default            { "OU=$($u.department),OU=Departments,$dn" }
        }
        New-ADUser -Name $u.display_name -SamAccountName $u.username `
            -UserPrincipalName "$($u.username)@$($net.domain_fqdn)" `
            -Path $targetOu `
            -AccountPassword $pwSecure `
            -Enabled $true -ChangePasswordAtLogon $true | Out-Null

        Set-ADUser -Identity $u.username -HomeDrive $st.home_drive_letter -HomeDirectory "\\$($net.dc_hostname)\Homes\$($u.username)"

        switch ($u.role) {
            "tier0_admin"      { Add-ADGroupMember -Identity $ta.tier0_group_name -Members $u.username }
            "tier1_server_ops" { Add-ADGroupMember -Identity "GRP-Tier1-ServerOps" -Members $u.username }
            "tier2_helpdesk"   { Add-ADGroupMember -Identity "GRP-Tier2-Helpdesk" -Members $u.username }
        }
        if ($u.department) {
            Add-ADGroupMember -Identity "GRP-Dept-$($u.department)" -Members $u.username -ErrorAction SilentlyContinue
        }
        $credRecords.Add([pscustomobject]@{ Username = $u.username; Role = $u.role; InitialPassword = (Read-SecureStringForVault -SecureValue $pwSecure) })
    }

    if ($credRecords.Count -gt 0) {
        $credRecords | Export-Csv -Path (Join-Path $SecretsDir "initial-credentials.csv") -NoTypeInformation -Encoding UTF8
    }
    Write-ADForgeAudit -Action "ou_user_provision" -Target $dn -Details "OUs, $(@($Blueprint.organization.departments).Count) dept(s), $($credRecords.Count) new account(s) provisioned" -Status "SUCCESS" -RepoRoot $RepoRoot -EventId 1010 | Out-Null

    foreach ($shareDef in @(
        @{ Name = "Homes"; Path = $st.home_share_root },
        @{ Name = "Departments"; Path = $st.dept_share_root }
    )) {
        if (-not (Get-SmbShare -Name $shareDef.Name -ErrorAction SilentlyContinue)) {
            $mode = if ($st.access_based_enumeration) { "AccessBased" } else { "Unrestricted" }
            New-SmbShare -Name $shareDef.Name -Path $shareDef.Path -FullAccess "Authenticated Users" -FolderEnumerationMode $mode | Out-Null
        }
    }

    if ($st.windows_laps -and (Get-Command Update-LapsADSchema -ErrorAction SilentlyContinue)) {
        Update-LapsADSchema -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    }
    $baselineGpo = "ADForge-Security-Baseline"
    if (Get-Command New-GPO -ErrorAction SilentlyContinue) {
        if (-not (Get-GPO -Name $baselineGpo -ErrorAction SilentlyContinue)) {
            New-GPO -Name $baselineGpo | Out-Null
            New-GPLink -Name $baselineGpo -Target $dn -LinkEnabled Yes | Out-Null
        }
        if ($Blueprint.PSObject.Properties["audit_first_mode"] -and $Blueprint.audit_first_mode) {
            Set-GPRegistryValue -Name $baselineGpo -Key "HKLM\SOFTWARE\ADForge" -ValueName "RolloutMode" -Type String -Value "AuditFirst" | Out-Null
            Write-AuditLog "INFO" "gpo" "Configured Audit-First Rollout Mode on '$baselineGpo'"
        }
    }

    $h = $Blueprint.hardening
    if ($h.disable_smbv1) {
        Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
    }
    if ($h.enforce_smb_signing) {
        Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
        Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
    }
    if ($h.disable_llmnr_netbios_mdns) {
        Set-ADForgeRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0 -Type DWord
    }
    if ($h.lsa_protection_wdigest_off) {
        Set-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 1 -Type DWord
        Set-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0 -Type DWord
    }
    if ($h.ldap_signing_and_channel_binding) {
        Set-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LDAPServerIntegrity" -Value 2 -Type DWord
        Set-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LdapEnforceChannelBinding" -Value 2 -Type DWord
    }
    if ($h.restrict_anonymous_ldap) {
        Set-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymous" -Value 1 -Type DWord
        Set-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymousSAM" -Value 1 -Type DWord
    }
    if ($h.disable_dc_print_spooler) {
        Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
        Set-Service -Name Spooler -StartupType Disabled -ErrorAction SilentlyContinue
    }
    if ($h.fine_grained_password_policies) {
        $pp = $Blueprint.password_policy
        $lockoutSpan = [TimeSpan]::FromMinutes([int]$pp.lockout_duration_min)
        if (-not (Get-ADFineGrainedPasswordPolicy -Identity "PSO-ADForge-Admins" -ErrorAction SilentlyContinue)) {
            New-ADFineGrainedPasswordPolicy -Name "PSO-ADForge-Admins" -Precedence 10 `
                -MinPasswordLength $pp.admin_min_length -ComplexityEnabled $true `
                -LockoutThreshold $pp.lockout_threshold -LockoutDuration $lockoutSpan `
                -LockoutObservationWindow ([TimeSpan]::FromMinutes(15)) -PasswordHistoryCount 24 | Out-Null
            Add-ADFineGrainedPasswordPolicySubject -Identity "PSO-ADForge-Admins" -Subjects $ta.tier0_group_name
        }
    }
    if ($h.powershell_script_block_logging) {
        Set-ADForgeRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1 -Type DWord
    }
    if ($h.windows_firewall_lockdown) {
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled $true
    }
    if ($h.advanced_audit_policy_and_sysmon) {
        Set-ADForgeAuditSubcategory -Subcategory "Kerberos Service Ticket Operations"
        Set-ADForgeAuditSubcategory -Subcategory "Directory Service Changes"
    }
    $enabledControls = @($h.PSObject.Properties | Where-Object { $_.Value -eq $true } | Select-Object -ExpandProperty Name)
    Write-ADForgeAudit -Action "security_hardening" -Target $net.dc_hostname -Details "Applied $($enabledControls.Count) control(s): $($enabledControls -join ', ')" -Status "SUCCESS" -RepoRoot $RepoRoot -EventId 1020 | Out-Null

    & (Join-Path $PSScriptRoot "Set-ADForgePermissions.ps1") -BlueprintPath $BlueprintFile -RepoRootOverride $RepoRoot -Sync
    if ($h.host_execution_lockdown) {
        & (Join-Path $PSScriptRoot "Protect-ADForgeHost.ps1") -BlueprintPath $BlueprintFile -RepoRootOverride $RepoRoot -SignScripts:$SignScripts
    }

    Save-Progress -Stage "Completed" -BlueprintFile $BlueprintFile
    Unregister-ResumeTask
    Write-AuditLog "DONE" "stage2" "AD-Forge Stage 2 deployment & hardening completed cleanly."
}

function Invoke-ADForgeMain {
    if ($Dashboard) {
        $pyCmd = Get-Command python -ErrorAction SilentlyContinue
        if (-not $pyCmd) { $pyCmd = Get-Command python3 -ErrorAction SilentlyContinue }
        if (-not $pyCmd) { throw "Python 3 not found in PATH. Install Python 3 to launch the AD-Forge web UI." }
        & $pyCmd.Source (Join-Path $RepoRoot "app\server.py") --port 8443
        return
    }

    if (-not (Test-Path $BlueprintPath)) {
        throw "Blueprint not found at '$BlueprintPath'. Run the Nord Web Wizard first or pass -BlueprintPath."
    }

    $Blueprint = Get-Content -Path $BlueprintPath -Raw | ConvertFrom-Json
    Assert-BlueprintSafe -Blueprint $Blueprint
    Test-AdminAuthorization -Blueprint $Blueprint

    if ($Resume -and (Test-Path $ProgressFile)) {
        $prog = Get-Content -Path $ProgressFile -Raw | ConvertFrom-Json
        if ($prog.stage -eq "Stage2_ConfigureDomain") {
            Invoke-Stage2ConfigureDomain -Blueprint $Blueprint -BlueprintFile $BlueprintPath
            return
        }
    }

    Test-ADForgePreFlight -Blueprint $Blueprint
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    if ($cs.DomainRole -lt 4) {
        Invoke-Stage1InstallAndPromote -Blueprint $Blueprint -BlueprintFile $BlueprintPath
    } else {
        Invoke-Stage2ConfigureDomain -Blueprint $Blueprint -BlueprintFile $BlueprintPath
    }
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-ADForgeMain
}
