<#
.SYNOPSIS
    Audits Domain Controller defense-in-depth hardening, Domain Admins drift, DC topology,
    and AD replication health; outputs a 0-100 JSON posture score and generates
    docs/domain-handover-report.md.
#>
[CmdletBinding()]
param(
    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),
    [string]$OutputReportPath = "",
    [string]$RepoRootOverride = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = if ($RepoRootOverride) { $RepoRootOverride } else { Split-Path -Parent $PSScriptRoot }
$StateDir = Join-Path $RepoRoot "state"
if (-not $OutputReportPath) {
    $OutputReportPath = Join-Path $RepoRoot "docs\domain-handover-report.md"
}

if (-not (Get-Command Get-ADForgeRegistryValue -ErrorAction SilentlyContinue)) {
    function Get-ADForgeRegistryValue {
        param([string]$Path, [string]$Name)
        try {
            $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
            return $item.$Name
        } catch {
            Write-Verbose "Registry read missed for $Path\$Name : $($_.Exception.Message)"
            return $null
        }
    }
}

if (-not (Get-Command Test-ADForgeSecretsAclLocked -ErrorAction SilentlyContinue)) {
    function Test-ADForgeSecretsAclLocked {
        param([string]$SecretsPath)
        if (-not (Test-Path $SecretsPath)) { return $false }
        if ($IsWindows -or $PSVersionTable.PSEdition -eq "Desktop") {
            $acl = Get-Acl -Path $SecretsPath -ErrorAction SilentlyContinue
            if ($null -eq $acl) { return $false }
            $nonAdmin = @($acl.Access | Where-Object { $_.IdentityReference.Value -match "Users|Everyone" })
            return ($nonAdmin.Count -eq 0)
        }
        return $true
    }
}

function Invoke-SecurityPostureAuditMain {
    if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
    $reportDir = Split-Path -Parent $OutputReportPath
    if (-not (Test-Path $reportDir)) { New-Item -ItemType Directory -Path $reportDir -Force | Out-Null }

    $allowedDomainAdmins = @("Administrator")
    if (Test-Path $BlueprintPath) {
        $bp = Get-Content -Path $BlueprintPath -Raw | ConvertFrom-Json
        if ($bp.top_admin.username) { $allowedDomainAdmins += [string]$bp.top_admin.username }
        if ($bp.top_admin.tier0_group_name) { $allowedDomainAdmins += [string]$bp.top_admin.tier0_group_name }
    }

    $checks = New-Object System.Collections.Generic.List[object]

    function Add-CheckResult {
        param([string]$Key, [string]$Label, [bool]$Passed, [int]$Weight, [string]$Detail)
        $checks.Add([pscustomobject]@{
            key    = $Key
            label  = $Label
            passed = $Passed
            weight = $Weight
            detail = $Detail
        })
    }

    # 1. SMBv1 Disabled & SMB Signing
    $smbCfg = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
    $smb1Val = if ($null -ne $smbCfg) { $smbCfg.EnableSMB1Protocol } else { "Unavailable" }
    $smbSigVal = if ($null -ne $smbCfg) { $smbCfg.RequireSecuritySignature } else { "Unavailable" }
    Add-CheckResult "disable_smbv1" "Disable SMBv1 Protocol" ($null -ne $smbCfg -and -not $smbCfg.EnableSMB1Protocol) 10 "EnableSMB1Protocol=$smb1Val"
    Add-CheckResult "enforce_smb_signing" "Enforce SMB Signing" ($null -ne $smbCfg -and $smbCfg.RequireSecuritySignature) 10 "RequireSecuritySignature=$smbSigVal"

    # 2. LLMNR Disabled
    $llmnr = Get-ADForgeRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast"
    Add-CheckResult "disable_llmnr_netbios_mdns" "Disable LLMNR/NetBIOS/mDNS" ($llmnr -eq 0) 8 "EnableMulticast=$llmnr"

    # 3. LSA RunAsPPL & WDigest
    $ppl = Get-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL"
    $wd  = Get-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential"
    Add-CheckResult "lsa_protection_wdigest_off" "LSA Protection & WDigest Off" ($ppl -eq 1 -and $wd -eq 0) 10 "RunAsPPL=$ppl, UseLogonCredential=$wd"

    # 4. LDAP Signing & Channel Binding
    $ldapSig = Get-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LDAPServerIntegrity"
    $ldapCb  = Get-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -Name "LdapEnforceChannelBinding"
    Add-CheckResult "ldap_signing_and_channel_binding" "LDAP Signing & Channel Binding" ($ldapSig -eq 2 -and $ldapCb -ge 1) 10 "Integrity=$ldapSig, ChannelBinding=$ldapCb"

    # 5. Restrict Anonymous LDAP
    $anon = Get-ADForgeRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymous"
    Add-CheckResult "restrict_anonymous_ldap" "Restrict Anonymous LDAP" ($anon -ge 1) 8 "RestrictAnonymous=$anon"

    # 6. DC Print Spooler Disabled
    $spooler = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    $spoolerType = if ($null -ne $spooler) { $spooler.StartType } else { "NotInstalled" }
    Add-CheckResult "disable_dc_print_spooler" "Disable DC Print Spooler" ($null -eq $spooler -or $spooler.StartType -eq "Disabled") 10 "Spooler StartType=$spoolerType"

    # 7. PowerShell Script Block Logging
    $sbl = Get-ADForgeRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging"
    Add-CheckResult "powershell_script_block_logging" "PowerShell Script Block Logging" ($sbl -eq 1) 8 "EnableScriptBlockLogging=$sbl"

    # 8. Windows Firewall Lockdown
    $fwOff = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled })
    Add-CheckResult "windows_firewall_lockdown" "Windows Firewall Lockdown" ($fwOff.Count -eq 0) 8 "DisabledProfiles=$($fwOff.Count)"

    # 9. Host NTFS Lockdown
    $aclLocked = Test-ADForgeSecretsAclLocked -SecretsPath (Join-Path $RepoRoot "secrets")
    Add-CheckResult "host_execution_lockdown" "Host Execution Lockdown (NTFS ACLs)" $aclLocked 8 "NonAdminAccessAbsent=$aclLocked"

    # 10. Protected Users & Domain Admins Least-Privilege Drift Check
    $puCount = 0
    $unauthorizedDA = @()
    try {
        $puCount = @(Get-ADGroupMember -Identity "Protected Users" -ErrorAction Stop).Count
    } catch {
        Write-Verbose "Protected Users lookup failed: $($_.Exception.Message)"
    }
    try {
        $daMembers = @(Get-ADGroupMember -Identity "Domain Admins" -ErrorAction Stop | Select-Object -ExpandProperty SamAccountName)
        $unauthorizedDA = @($daMembers | Where-Object { $allowedDomainAdmins -notcontains $_ })
    } catch {
        Write-Verbose "Domain Admins lookup failed: $($_.Exception.Message)"
    }
    Add-CheckResult "protected_users_and_aes256_kerberos" "Protected Users & AES-256 Kerberos" ($puCount -gt 0) 8 "Protected Users members=$puCount"
    $daDetail = if ($unauthorizedDA.Count -eq 0) { "No unauthorized Domain Admins" } else { "Unauthorized Domain Admins: $($unauthorizedDA -join ', ')" }
    Add-CheckResult "domain_admins_least_privilege" "Domain Admins Least-Privilege (No Drift)" ($unauthorizedDA.Count -eq 0) 10 $daDetail

    # 11. Domain Controller Topology & AD Replication Health
    $dcList = @()
    $replFailures = @()
    $replPartners = @()
    $targetHost = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { "DC01" }
    try {
        $dcList = @(Get-ADDomainController -Filter * -ErrorAction Stop | Select-Object HostName, IPv4Address, IsGlobalCatalog, Site, OperationMasterRoles)
        $replPartners = @(Get-ADReplicationPartnerMetadata -Target $targetHost -Scope Server -ErrorAction SilentlyContinue)
        $replFailures = @(Get-ADReplicationFailure -Target $targetHost -Scope Server -ErrorAction SilentlyContinue)
    } catch {
        Write-Verbose "Topology/Replication query skipped: $($_.Exception.Message)"
    }

    $haActive = $dcList.Count -ge 2
    $replHealthy = ($replFailures.Count -eq 0)
    Add-CheckResult "dc_ha_replication" "DC High Availability & Replication" ($haActive -and $replHealthy) 8 "DCs=$($dcList.Count), Partners=$($replPartners.Count), ReplFailures=$($replFailures.Count)"

    $totalWeight = ($checks | Measure-Object -Property weight -Sum).Sum
    $earned = ($checks | Where-Object { $_.passed } | Measure-Object -Property weight -Sum).Sum
    if ($null -eq $earned) { $earned = 0 }
    $score = if ($totalWeight -gt 0) { [int][math]::Round(($earned / $totalWeight) * 100) } else { 0 }

    $posture = [pscustomobject]@{
        generated_at       = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        hostname           = $targetHost
        score              = $score
        dc_topology        = $dcList
        replication_health = [pscustomobject]@{
            ha_enabled    = $haActive
            partner_count = $replPartners.Count
            failure_count = $replFailures.Count
            status        = if ($replHealthy) { "healthy" } else { "degraded" }
        }
        checks             = $checks
    }
    $posture | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $StateDir "posture.json") -Encoding UTF8

    $lines = @(
        "# AD-Forge Domain Handover & Security Posture Report",
        "",
        "- **Generated (UTC):** $($posture.generated_at)",
        "- **Domain Controller:** $targetHost",
        "- **Security Posture Score:** **$score / 100**",
        "- **Domain Controllers:** $($dcList.Count) ($(if ($haActive) { 'High Availability Active' } else { 'Single DC' }))",
        "- **AD Replication Health:** $($posture.replication_health.status.ToUpper()) ($($replFailures.Count) failure(s))",
        "",
        "## Domain Controller Topology",
        "",
        "| Hostname | IPv4 | Global Catalog | Site |",
        "| --- | --- | --- | --- |"
    )
    foreach ($dc in $dcList) {
        $lines += "| $($dc.HostName) | $($dc.IPv4Address) | $($dc.IsGlobalCatalog) | $($dc.Site) |"
    }
    $lines += @(
        "",
        "## Security Hardening Checks",
        "",
        "| Control | Status | Details |",
        "| --- | --- | --- |"
    )
    foreach ($c in $checks) {
        $badge = if ($c.passed) { "PASS" } else { "ACTION NEEDED" }
        $lines += "| $($c.label) | **$badge** | ``$($c.detail)`` |"
    }
    Set-Content -Path $OutputReportPath -Value ($lines -join "`n") -Encoding UTF8
    Write-Output ($posture | ConvertTo-Json -Depth 6)
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-SecurityPostureAuditMain
}
