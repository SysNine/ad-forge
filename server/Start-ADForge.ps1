<#
.SYNOPSIS
    AD-Forge Windows Server 2022 Active Directory deployment & hardening orchestrator.
.DESCRIPTION
    Reads all domain, organization, user, storage, permission, and defense-in-depth hardening
    settings dynamically from domain-blueprint.json. Implements an authorization guard, pre-flight
    safety validator, two-stage reboot state machine (state/progress.json + ADForge-Resume task),
    and automated host lockdown.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),

    [switch]$DryRun,
    [switch]$Dashboard,
    [switch]$SignScripts,
    [switch]$Resume
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot   = Split-Path -Parent $PSScriptRoot
$StateDir   = Join-Path $RepoRoot "state"
$SecretsDir = Join-Path $RepoRoot "secrets"
$LogsDir    = Join-Path $RepoRoot "logs"
$BackupsDir = Join-Path $RepoRoot "backups"
$ProgressFile = Join-Path $StateDir "progress.json"
$AuditLogFile = Join-Path $LogsDir "permissions-audit.log"

foreach ($dir in @($StateDir, $SecretsDir, $LogsDir, $BackupsDir)) {
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
}

function Write-AuditLog {
    param([string]$Level, [string]$Category, [string]$Message)
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] $Level  $Category  $Message"
    Add-Content -Path $AuditLogFile -Value $line -Encoding UTF8
    Write-Host $line -ForegroundColor Cyan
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
    foreach ($b in $bytes) {
        $secure.AppendChar($chars[$b % $chars.Length])
    }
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
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-AuditLog "DENY" "auth-guard" "Unauthorized non-elevated execution attempt by $($env:USERNAME)"
        throw "AD-Forge requires an elevated Administrator PowerShell session."
    }

    # Post-promotion check: verify caller belongs to the configured Tier-0 group or Built-in Administrators
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    if ($cs.DomainRole -ge 4 -and $null -ne $Blueprint) {
        $tier0Group = $Blueprint.top_admin.tier0_group_name
        try {
            $members = Get-ADGroupMember -Identity $tier0Group -Recursive -ErrorAction Stop | Select-Object -ExpandProperty SamAccountName
            if ($members -and ($members -notcontains $env:USERNAME) -and ($env:USERNAME -ne "Administrator") -and ($env:USERNAME -ne "SYSTEM")) {
                Write-AuditLog "DENY" "auth-guard" "User '$($env:USERNAME)' is not a member of configured Tier-0 group '$tier0Group'"
                throw "Access denied: '$($env:USERNAME)' must belong to '$tier0Group' to run AD-Forge on a promoted DC."
            }
            Write-AuditLog "AUTH" "auth-guard" "Verified '$($env:USERNAME)' authorized for '$tier0Group'"
        } catch {
            if ($_.Exception.Message -like "Access denied:*") { throw }
            Write-AuditLog "INFO" "auth-guard" "Tier-0 group '$tier0Group' not yet created; continuing Stage 2 bootstrap."
        }
    }
}

function Invoke-PreFlightChecks {
    param([object]$Blueprint)
    Write-Host "=== Running AD-Forge Pre-Flight Safety Validator ===" -ForegroundColor Cyan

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

    $sysDrive = Get-PSDrive -Name C
    $freeGB = [math]::Round(($sysDrive.Free / 1GB), 1)
    if ($freeGB -lt 10.0) {
        throw "Minimum 10 GB free disk space required on C: (detected ${freeGB} GB)."
    }

    # Static IP conflict check (skip if already assigned locally)
    $targetIp = [string]$Blueprint.network.static_ip
    $localIps = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress
    if ($localIps -notcontains $targetIp) {
        if (Test-Connection -ComputerName $targetIp -Count 1 -Quiet -ErrorAction SilentlyContinue) {
            throw "IP conflict detected: $targetIp responded to ping on the network!"
        }
    }

    Write-AuditLog "PASS" "preflight" "OS=$($os.Caption) RAM=${ramGB}GB Free=${freeGB}GB FQDN=$fqdn IP=$targetIp"
}

function Save-Progress {
    param([string]$Stage, [string]$BlueprintFile)
    $payload = @{
        stage          = $Stage
        blueprint_path = $BlueprintFile
        updated_at     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    } | ConvertTo-Json -Depth 4
    Set-Content -Path $ProgressFile -Value $payload -Encoding UTF8
}

function ConvertTo-PrefixLength {
    param([string]$SubnetMask)
    $bits = 0
    foreach ($octet in $SubnetMask.Split(".")) {
        $bin = [Convert]::ToString([int]$octet, 2)
        $bits += ($bin.ToCharArray() | Where-Object { $_ -eq "1" }).Count
    }
    if ($bits -lt 8 -or $bits -gt 30) { return 24 }
    return $bits
}

function Register-ResumeTask {
    param([string]$BlueprintFile)
    $scriptPath = Join-Path $PSScriptRoot "Start-ADForge.ps1"
    $taskArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -BlueprintPath `"$BlueprintFile`" -Resume"
    if ($SignScripts) { $taskArgs += " -SignScripts" }

    $action  = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $taskArgs
    $trigger = New-ScheduledTaskTrigger -AtStartup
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
    Write-Host "Waiting for Active Directory Web Services (ADWS) to respond..." -ForegroundColor Yellow
    for ($i = 1; $i -le $MaxRetries; $i++) {
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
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
    Write-AuditLog "INFO" "stage1" "Starting Stage 1: Static IP, AD-Domain-Services install, and Forest Promotion"

    $net = $Blueprint.network
    $prefixLength = ConvertTo-PrefixLength -SubnetMask $net.subnet_mask
    if ($DryRun -or $WhatIfPreference) {
        Write-Host "[DryRun] Stage 1: Would configure $($net.static_ip)/$prefixLength (GW $($net.gateway)), save DSRM to secrets/dsrm-recovery.txt, write $ProgressFile (Stage2_ConfigureDomain), register ADForge-Resume, install AD-Domain-Services, promote $($net.domain_fqdn), and reboot." -ForegroundColor Yellow
        return
    }

    # 1. Configure Static IP & DNS on primary UP adapter
    $nic = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
    if ($nic) {
        $existingIp = (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress
        if ($existingIp -notcontains $net.static_ip) {
            Remove-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
            New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $net.static_ip -PrefixLength $prefixLength -DefaultGateway $net.gateway | Out-Null
        }
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @("127.0.0.1")
    }

    # 2. Generate 24-char DSRM SecureString via RNG char-by-char
    $dsrmSecure = New-RandomSecurePassword -Length 24
    $dsrmFile = Join-Path $SecretsDir "dsrm-recovery.txt"
    $dsrmExport = Read-SecureStringForVault -SecureValue $dsrmSecure
    Set-Content -Path $dsrmFile -Value "Domain: $($net.domain_fqdn)`nDSRM Password: $dsrmExport`nGenerated: $((Get-Date).ToUniversalTime().ToString('u'))" -Encoding UTF8
    Remove-Variable -Name dsrmExport -ErrorAction SilentlyContinue

    # 3. Install AD-Domain-Services & DNS
    Install-WindowsFeature -Name AD-Domain-Services, DNS, GPMC, RSAT-AD-Tools -IncludeManagementTools | Out-Null

    # 4. Save Stage 2 resume state before reboot
    Save-Progress -Stage "Stage2_ConfigureDomain" -BlueprintFile $BlueprintFile
    Register-ResumeTask -BlueprintFile $BlueprintFile

    # 5. Promote Forest & Domain (reboots automatically)
    Import-Module ADDSDeployment
    Install-ADDSForest `
        -DomainName $net.domain_fqdn `
        -DomainNetbiosName $net.netbios_name `
        -SafeModeAdministratorPassword $dsrmSecure `
        -InstallDns:$true `
        -Force:$true
}

function Invoke-Stage2ConfigureDomain {
    param([object]$Blueprint, [string]$BlueprintFile)
    Write-AuditLog "INFO" "stage2" "Starting Stage 2: DNS, OUs, Users, Shares, LAPS/BitLocker, Hardening & Lockdown"

    if ($DryRun -or $WhatIfPreference) {
        $enabledCount = @($Blueprint.permissions | Where-Object { $_.enabled }).Count
        Write-Host "[DryRun] Stage 2: Would wait for ADWS, configure DNS/Reverse DNS, create $(@($Blueprint.organization.departments).Count) department OUs, provision $($Blueprint.top_admin.username) + $(@($Blueprint.organization.users).Count) users, sync $enabledCount enabled permissions, apply hardening, run Protect-ADForgeHost.ps1, write Completed to $ProgressFile, and remove ADForge-Resume." -ForegroundColor Yellow
        return
    }

    Wait-ForADWS
    $domain = Get-ADDomain
    $dn = $domain.DistinguishedName
    $net = $Blueprint.network
    $ta = $Blueprint.top_admin

    # 1. Configure DNS Forwarders & Reverse Lookup Zone
    foreach ($fwd in $net.dns_forwarders) {
        Add-DnsServerForwarder -IPAddress $fwd -PassThru -ErrorAction SilentlyContinue | Out-Null
    }
    if ($net.reverse_dns_zone) {
        $octets = $net.static_ip.Split(".")
        $prefixLength = ConvertTo-PrefixLength -SubnetMask $net.subnet_mask
        $networkId = "$($octets[0]).$($octets[1]).$($octets[2]).0/$prefixLength"
        Add-DnsServerPrimaryZone -NetworkID $networkId -ReplicationScope "Forest" -ErrorAction SilentlyContinue | Out-Null
    }

    # 2. Build Tier-0 / Tier-1 / Tier-2 & Department OU Hierarchy
    $ouPaths = @(
        @{ Name = "_Tier0"; Parent = $dn },
        @{ Name = "_Tier1"; Parent = $dn },
        @{ Name = "_Tier2"; Parent = $dn },
        @{ Name = "Departments"; Parent = $dn },
        @{ Name = "MemberServers"; Parent = "OU=_Tier1,$dn" },
        @{ Name = "Workstations"; Parent = "OU=_Tier2,$dn" }
    )
    foreach ($ou in $ouPaths) {
        if (-not (Get-ADOrganizationalUnit -LDAPFilter "(ou=$($ou.Name))" -SearchBase $ou.Parent -SearchScope OneLevel -ErrorAction SilentlyContinue)) {
            New-ADOrganizationalUnit -Name $ou.Name -Path $ou.Parent -ProtectedFromAccidentalDeletion $true
        }
    }
    foreach ($dept in $Blueprint.organization.departments) {
        if (-not (Get-ADOrganizationalUnit -LDAPFilter "(ou=$dept)" -SearchBase "OU=Departments,$dn" -SearchScope OneLevel -ErrorAction SilentlyContinue)) {
            New-ADOrganizationalUnit -Name $dept -Path "OU=Departments,$dn" -ProtectedFromAccidentalDeletion $true
        }
        $grpName = "GRP-Dept-$dept"
        if (-not (Get-ADGroup -LDAPFilter "(sAMAccountName=$grpName)" -ErrorAction SilentlyContinue)) {
            New-ADGroup -Name $grpName -GroupScope Global -GroupCategory Security -Path "OU=$dept,OU=Departments,$dn"
        }
    }

    # 3. Core Tier Security Groups (including dynamic top_admin.tier0_group_name)
    $tierGroups = @(
        @{ Name = $ta.tier0_group_name; Path = "OU=_Tier0,$dn" },
        @{ Name = "GRP-Tier1-ServerOps"; Path = "OU=_Tier1,$dn" },
        @{ Name = "GRP-Tier2-Helpdesk"; Path = "OU=_Tier2,$dn" }
    )
    foreach ($tg in $tierGroups) {
        if (-not (Get-ADGroup -LDAPFilter "(sAMAccountName=$($tg.Name))" -ErrorAction SilentlyContinue)) {
            New-ADGroup -Name $tg.Name -GroupScope Global -GroupCategory Security -Path $tg.Path
        }
    }

    # 4. Provision Top Admin, BreakGlass-Admin, and Custom Users (save credentials to gitignored secrets/)
    $credRecords = New-Object System.Collections.Generic.List[object]

    if (-not (Get-ADUser -LDAPFilter "(sAMAccountName=$($ta.username))" -ErrorAction SilentlyContinue)) {
        $topSecure = New-RandomSecurePassword -Length 22
        New-ADUser -Name $ta.display_name -SamAccountName $ta.username `
            -UserPrincipalName "$($ta.username)@$($net.domain_fqdn)" `
            -Path "OU=_Tier0,$dn" `
            -AccountPassword $topSecure `
            -Enabled $true -PasswordNeverExpires $false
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
            -Enabled $false -PasswordNeverExpires $true
        Add-ADGroupMember -Identity $ta.tier0_group_name -Members "BreakGlass-Admin"
        $bgExport = Read-SecureStringForVault -SecureValue $bgSecure
        Set-Content -Path (Join-Path $SecretsDir "break-glass.txt") -Value "Account: BreakGlass-Admin (Disabled at rest)`nPassword: $bgExport`nStore offline in sealed vault." -Encoding UTF8
        Remove-Variable -Name bgExport -ErrorAction SilentlyContinue
    }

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
            -Enabled $true -ChangePasswordAtLogon $true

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

    # 5. Create Home & Department SMB Shares with Access-Based Enumeration (ABE)
    $st = $Blueprint.storage
    foreach ($shareDef in @(
        @{ Name = "Homes"; Path = $st.home_share_root },
        @{ Name = "Departments"; Path = $st.dept_share_root }
    )) {
        if (-not (Test-Path $shareDef.Path)) { New-Item -ItemType Directory -Path $shareDef.Path -Force | Out-Null }
        if (-not (Get-SmbShare -Name $shareDef.Name -ErrorAction SilentlyContinue)) {
            $mode = if ($st.access_based_enumeration) { "AccessBased" } else { "Unrestricted" }
            New-SmbShare -Name $shareDef.Name -Path $shareDef.Path -FullAccess "Authenticated Users" -FolderEnumerationMode $mode | Out-Null
        }
    }

    # 6. Windows LAPS & BitLocker AD Recovery Baseline
    if ($st.windows_laps -and (Get-Command Update-LapsADSchema -ErrorAction SilentlyContinue)) {
        Update-LapsADSchema -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
        Set-LapsADComputerSelfPermission -Identity "OU=Workstations,OU=_Tier2,$dn" -ErrorAction SilentlyContinue | Out-Null
    }

    # 7. Apply Defense-in-Depth Hardening Controls
    $h = $Blueprint.hardening
    if ($h.disable_smbv1) {
        Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
        Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null
    }
    if ($h.enforce_smb_signing) {
        Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
        Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
    }
    if ($h.disable_llmnr_netbios_mdns) {
        New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Force | Out-Null
        Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0 -Type DWord
    }
    if ($h.lsa_protection_wdigest_off) {
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 1 -Type DWord
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0 -Type DWord
    }
    if ($h.ldap_signing_and_channel_binding) {
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LDAPServerIntegrity" -Value 2 -Type DWord
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LdapEnforceChannelBinding" -Value 2 -Type DWord
    }
    if ($h.restrict_anonymous_ldap) {
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymous" -Value 1 -Type DWord
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymousSAM" -Value 1 -Type DWord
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
                -LockoutObservationWindow ([TimeSpan]::FromMinutes(15)) -PasswordHistoryCount 24
            Add-ADFineGrainedPasswordPolicySubject -Identity "PSO-ADForge-Admins" -Subjects $ta.tier0_group_name
        }
    }
    if ($h.powershell_script_block_logging) {
        $psKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
        New-Item -Path $psKey -Force | Out-Null
        Set-ItemProperty -Path $psKey -Name "EnableScriptBlockLogging" -Value 1 -Type DWord
    }
    if ($h.windows_firewall_lockdown) {
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
    }
    if ($h.advanced_audit_policy_and_sysmon) {
        auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable | Out-Null
        auditpol /set /subcategory:"Directory Service Changes" /success:enable /failure:enable | Out-Null
    }

    # 8. Sync Permissions & Run Host Lockdown
    & (Join-Path $PSScriptRoot "Set-ADForgePermissions.ps1") -BlueprintPath $BlueprintFile -Sync
    if ($h.host_execution_lockdown) {
        & (Join-Path $PSScriptRoot "Protect-ADForgeHost.ps1") -BlueprintPath $BlueprintFile -SignScripts:$SignScripts
    }

    # 9. Generate Security Posture Handover Report & Clean Up Resume Task
    & (Join-Path $PSScriptRoot "Test-ADSecurityPosture.ps1") -BlueprintPath $BlueprintFile
    Save-Progress -Stage "Completed" -BlueprintFile $BlueprintFile
    Unregister-ResumeTask
    Write-AuditLog "DONE" "stage2" "AD-Forge Stage 2 deployment & hardening completed cleanly."
}

# ==================== MAIN ENTRYPOINT ====================
if ($Dashboard) {
    Write-Host "Starting AD-Forge Nord Web Console on http://127.0.0.1:8443 ..." -ForegroundColor Cyan
    python3 (Join-Path $RepoRoot "app\server.py") --port 8443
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

Invoke-PreFlightChecks -Blueprint $Blueprint
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
if ($cs.DomainRole -lt 4) {
    Invoke-Stage1InstallAndPromote -Blueprint $Blueprint -BlueprintFile $BlueprintPath
} else {
    Invoke-Stage2ConfigureDomain -Blueprint $Blueprint -BlueprintFile $BlueprintPath
}
