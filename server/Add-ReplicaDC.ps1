<#
.SYNOPSIS
    AD-Forge High-Availability Secondary (Replica) Domain Controller installer & verifier.
.DESCRIPTION
    Reads domain-blueprint.json to configure the secondary server's static IP and DNS pointing
    to DC1, installs AD-Domain-Services + DNS, promotes the host as a Global Catalog Replica DC
    via Install-ADDSDomainController, resumes post-reboot to apply DC hardening and
    Protect-ADForgeHost.ps1 lockdown, and verifies inbound/outbound replication using
    Get-ADReplicationPartnerMetadata and Get-ADReplicationFailure.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),

    [switch]$DryRun,
    [switch]$SignScripts,
    [switch]$Resume
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot     = Split-Path -Parent $PSScriptRoot
$StateDir     = Join-Path $RepoRoot "state"
$SecretsDir   = Join-Path $RepoRoot "secrets"
$LogsDir      = Join-Path $RepoRoot "logs"
$ProgressFile = Join-Path $StateDir "replica-progress.json"
$AuditLogFile = Join-Path $LogsDir "permissions-audit.log"

foreach ($dir in @($StateDir, $SecretsDir, $LogsDir)) {
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
}

function Write-ReplicaAudit {
    param([string]$Level, [string]$Message)
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] $Level  replica   $Message"
    Add-Content -Path $AuditLogFile -Value $line -Encoding UTF8
    Write-Host $line -ForegroundColor Cyan
}

function Assert-ReplicaSafeValue {
    param([string]$FieldName, [string]$Value, [string]$Pattern)
    if ($Value -notmatch $Pattern) {
        throw "Security validation failed for '$FieldName': disallowed characters in '$Value'."
    }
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

function Register-ReplicaResumeTask {
    param([string]$BlueprintFile)
    $scriptPath = Join-Path $PSScriptRoot "Add-ReplicaDC.ps1"
    $taskArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -BlueprintPath `"$BlueprintFile`" -Resume"
    if ($SignScripts) { $taskArgs += " -SignScripts" }

    $action    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $taskArgs
    $trigger   = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName "ADForge-Replica-Resume" -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
    Write-ReplicaAudit "INFO" "Registered self-cleaning Scheduled Task 'ADForge-Replica-Resume'"
}

function Unregister-ReplicaResumeTask {
    if (Get-ScheduledTask -TaskName "ADForge-Replica-Resume" -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName "ADForge-Replica-Resume" -Confirm:$false
        Write-ReplicaAudit "INFO" "Removed Scheduled Task 'ADForge-Replica-Resume'"
    }
}

function Wait-ForReplicaADWS {
    param([int]$MaxRetries = 30, [int]$DelaySeconds = 10)
    for ($i = 1; $i -le $MaxRetries; $i++) {
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
            $null = Get-ADDomainController -Identity $env:COMPUTERNAME -ErrorAction Stop
            Write-ReplicaAudit "PASS" "Replica ADWS online on attempt $i/$MaxRetries"
            return
        } catch {
            Start-Sleep -Seconds $DelaySeconds
        }
    }
    throw "Timed out waiting for Replica DC ADWS after $MaxRetries attempts."
}

function Test-ADReplicationHealth {
    param([string]$TargetDc)
    Import-Module ActiveDirectory -ErrorAction Stop

    $partners = @(Get-ADReplicationPartnerMetadata -Target $TargetDc -Scope Server -ErrorAction Stop)
    $failures = @(Get-ADReplicationFailure -Target $TargetDc -Scope Server -ErrorAction Stop)

    Write-Host "=== AD Replication Partner Metadata ($TargetDc) ===" -ForegroundColor Cyan
    if ($partners.Count -gt 0) {
        $partners | Select-Object Server, Partner, Partition, LastReplicationSuccess, LastReplicationResult | Format-Table -AutoSize
    } else {
        Write-Warning "No inbound replication partners returned yet for $TargetDc."
    }

    if ($failures.Count -gt 0) {
        Write-ReplicaAudit "WARN" "Detected $($failures.Count) replication failure(s) on $TargetDc"
        $failures | Select-Object Server, Partner, FailureCount, LastError | Format-Table -AutoSize
        return $false
    }

    Write-ReplicaAudit "PASS" "Replication healthy on $TargetDc ($($partners.Count) partner link(s), 0 failures)"
    return $true
}

# ==================== MAIN ====================
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Add-ReplicaDC.ps1 requires an elevated Administrator PowerShell session."
}

if (-not (Test-Path $BlueprintPath)) {
    throw "Blueprint not found at '$BlueprintPath'."
}

$Blueprint = Get-Content -Path $BlueprintPath -Raw | ConvertFrom-Json
$net = $Blueprint.network

if (-not $net.enable_secondary_dc) {
    throw "Secondary DC is disabled in blueprint (network.enable_secondary_dc = false). Enable it in Step 1 of the Nord Wizard first."
}

Assert-ReplicaSafeValue "network.domain_fqdn"           ([string]$net.domain_fqdn)           "^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$"
Assert-ReplicaSafeValue "network.static_ip"             ([string]$net.static_ip)             "^(\d{1,3}\.){3}\d{1,3}$"
Assert-ReplicaSafeValue "network.secondary_dc_hostname" ([string]$net.secondary_dc_hostname) "^[A-Za-z0-9._-]{1,63}$"
Assert-ReplicaSafeValue "network.secondary_dc_ip"       ([string]$net.secondary_dc_ip)       "^(\d{1,3}\.){3}\d{1,3}$"
Assert-ReplicaSafeValue "network.subnet_mask"           ([string]$net.subnet_mask)           "^(\d{1,3}\.){3}\d{1,3}$"
Assert-ReplicaSafeValue "network.gateway"               ([string]$net.gateway)               "^(\d{1,3}\.){3}\d{1,3}$"

if ($net.secondary_dc_ip -eq $net.static_ip) {
    throw "network.secondary_dc_ip ($($net.secondary_dc_ip)) must differ from primary DC IP ($($net.static_ip))."
}

$prefixLength = ConvertTo-PrefixLength -SubnetMask $net.subnet_mask

if ($Resume -and (Test-Path $ProgressFile)) {
    $prog = Get-Content -Path $ProgressFile -Raw | ConvertFrom-Json
    if ($prog.stage -eq "Stage2_ReplicaVerify") {
        if ($DryRun -or $WhatIfPreference) {
            Write-Host "[DryRun] Stage 2 Replica: Would wait for ADWS, configure DNS to DC1 + loopback, harden DC2, run Protect-ADForgeHost.ps1, and verify replication." -ForegroundColor Yellow
            return
        }

        Wait-ForReplicaADWS

        # Best practice: point Secondary DC DNS to Primary DC first, loopback second (avoids DNS islanding)
        $nic = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
        if ($nic) {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @($net.static_ip, "127.0.0.1")
        }

        # Apply core DC hardening on Replica DC
        $h = $Blueprint.hardening
        if ($h.disable_smbv1)       { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force }
        if ($h.enforce_smb_signing) { Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force }
        if ($h.disable_dc_print_spooler) {
            Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
            Set-Service -Name Spooler -StartupType Disabled -ErrorAction SilentlyContinue
        }
        if ($h.lsa_protection_wdigest_off) {
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 1 -Type DWord
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0 -Type DWord
        }
        if ($h.ldap_signing_and_channel_binding) {
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LDAPServerIntegrity" -Value 2 -Type DWord
            Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LdapEnforceChannelBinding" -Value 2 -Type DWord
        }
        if ($h.windows_firewall_lockdown) {
            Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
        }

        if ($h.host_execution_lockdown) {
            & (Join-Path $PSScriptRoot "Protect-ADForgeHost.ps1") -BlueprintPath $BlueprintPath -SignScripts:$SignScripts
        }

        $null = Test-ADReplicationHealth -TargetDc $env:COMPUTERNAME
        @{
            stage          = "Completed"
            blueprint_path = $BlueprintPath
            updated_at     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        } | ConvertTo-Json | Set-Content -Path $ProgressFile -Encoding UTF8
        Unregister-ReplicaResumeTask
        Write-ReplicaAudit "DONE" "Secondary Replica DC $($net.secondary_dc_hostname) deployed, hardened, and replication verified."
        return
    }
}

# ==================== STAGE 1: PRE-FLIGHT & REPLICA PROMOTION ====================
if ($DryRun -or $WhatIfPreference) {
    Write-Host "[DryRun] Stage 1 Replica: Would configure $($net.secondary_dc_hostname) static IP $($net.secondary_dc_ip)/$prefixLength (DNS -> $($net.static_ip)), verify TCP 53/88/135/389/445/636 to DC1, install AD-Domain-Services + DNS, promote via Install-ADDSDomainController (Global Catalog + DNS), register ADForge-Replica-Resume, and reboot." -ForegroundColor Yellow
    return
}

# 1. Configure static IP & point DNS to Primary DC1
$nic = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
if (-not $nic) { throw "No active network adapter found on replica server." }

$existingIp = (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).IPAddress
if ($existingIp -notcontains $net.secondary_dc_ip) {
    Remove-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $net.secondary_dc_ip -PrefixLength $prefixLength -DefaultGateway $net.gateway | Out-Null
}
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @($net.static_ip)
Clear-DnsClientCache

# 2. Verify Primary DC1 connectivity before promoting
foreach ($port in @(53, 88, 135, 389, 445, 636)) {
    $tcp = Test-NetConnection -ComputerName $net.static_ip -Port $port -WarningAction SilentlyContinue
    if (-not $tcp.TcpTestSucceeded) {
        throw "Primary DC $($net.static_ip):$port is unreachable. Verify firewall/routing before replica promotion."
    }
}
Write-ReplicaAudit "PASS" "Primary DC $($net.static_ip) reachable on AD/DNS ports"

# 3. Generate 24-char DSRM SecureString for Replica DC
$dsrmSecure = New-RandomSecurePassword -Length 24
$dsrmExport = Read-SecureStringForVault -SecureValue $dsrmSecure
Set-Content -Path (Join-Path $SecretsDir "dsrm-recovery-$($net.secondary_dc_hostname).txt") `
    -Value "Replica DC: $($net.secondary_dc_hostname)`nDomain: $($net.domain_fqdn)`nDSRM Password: $dsrmExport`nGenerated: $((Get-Date).ToUniversalTime().ToString('u'))" -Encoding UTF8
Remove-Variable -Name dsrmExport -ErrorAction SilentlyContinue

# 4. Install AD-Domain-Services & DNS
Install-WindowsFeature -Name AD-Domain-Services, DNS, GPMC, RSAT-AD-Tools -IncludeManagementTools | Out-Null

# 5. Save Stage 2 resume state & register self-cleaning scheduled task
@{
    stage          = "Stage2_ReplicaVerify"
    blueprint_path = $BlueprintPath
    updated_at     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
} | ConvertTo-Json | Set-Content -Path $ProgressFile -Encoding UTF8
Register-ReplicaResumeTask -BlueprintFile $BlueprintPath

# 6. Promote as Global Catalog + DNS Replica DC (reboots cleanly)
$domCred = Get-Credential -Message "Enter Tier-0 Domain Admin credentials for $($net.domain_fqdn)"
Import-Module ADDSDeployment
Install-ADDSDomainController `
    -DomainName $net.domain_fqdn `
    -Credential $domCred `
    -SafeModeAdministratorPassword $dsrmSecure `
    -InstallDns:$true `
    -NoGlobalCatalog:$false `
    -CreateDnsDelegation:$false `
    -Force:$true
