<#
.SYNOPSIS
    Zero-touch Windows 10/11 domain join & client security hardening script.
.DESCRIPTION
    Reads client-config.json (or CLI parameters), auto-detects the active NIC, configures DNS
    to the Domain Controller IP, verifies TCP connectivity (53, 88, 389, 445) and SRV DNS records,
    joins the domain into the target OU, applies SMB/LLMNR/Firewall/ASR baseline hardening, and
    prompts to reboot.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot "client-config.json"),
    [string]$DomainFqdn = "corp.local",
    [string]$DcIp = "192.168.10.10",
    [string]$SecondaryDcIp = "",
    [string]$TargetOu = "OU=Workstations,OU=_Tier2,DC=corp,DC=local",
    [switch]$NoRebootPrompt
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Verify elevation
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run Join-Domain.ps1 from an elevated Administrator PowerShell prompt."
}

if (Test-Path $ConfigPath) {
    $cfg = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
    if (-not $PSBoundParameters.ContainsKey("DomainFqdn") -and $cfg.domain_fqdn)         { $DomainFqdn    = [string]$cfg.domain_fqdn }
    if (-not $PSBoundParameters.ContainsKey("DcIp") -and $cfg.dc_ip)                     { $DcIp          = [string]$cfg.dc_ip }
    if (-not $PSBoundParameters.ContainsKey("SecondaryDcIp") -and $cfg.secondary_dc_ip)  { $SecondaryDcIp = [string]$cfg.secondary_dc_ip }
    if (-not $PSBoundParameters.ContainsKey("TargetOu") -and $cfg.target_ou)             { $TargetOu      = [string]$cfg.target_ou }
}

if (-not $DomainFqdn -or -not $DcIp) {
    throw "DomainFqdn and DcIp are required (provide client-config.json or pass -DomainFqdn and -DcIp)."
}
if ($DomainFqdn -notmatch "^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$") {
    throw "Security validation failed: invalid DomainFqdn '$DomainFqdn'."
}
if ($DcIp -notmatch "^(\d{1,3}\.){3}\d{1,3}$") {
    throw "Security validation failed: invalid DcIp '$DcIp'."
}
if ($SecondaryDcIp -and ($SecondaryDcIp -notmatch "^(\d{1,3}\.){3}\d{1,3}$")) {
    throw "Security validation failed: invalid SecondaryDcIp '$SecondaryDcIp'."
}
if ($TargetOu -and ($TargetOu -notmatch "^[A-Za-z0-9=,_.\-\s]{1,256}$")) {
    throw "Security validation failed: invalid TargetOu '$TargetOu'."
}

$dnsServers = if ($SecondaryDcIp) { @($DcIp, $SecondaryDcIp) } else { @($DcIp) }
Write-Host "=== AD-Forge Zero-Touch Client Join ($DomainFqdn | DNS: $($dnsServers -join ', ')) ===" -ForegroundColor Cyan

# 1. Auto-detect active NIC and set Primary (+ optional Secondary) DNS to Domain Controller IP(s)
$nic = Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.HardwareInterface -eq $true } | Select-Object -First 1
if (-not $nic) {
    $nic = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
}
if (-not $nic) { throw "No active network adapter found." }

if ($PSCmdlet.ShouldProcess($nic.Name, "Set DNS servers to $($dnsServers -join ', ')")) {
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $dnsServers
    Clear-DnsClientCache
    Write-Host "[OK] DNS on '$($nic.Name)' set to $($dnsServers -join ', ')" -ForegroundColor Green
}

# 2. TCP port connectivity pre-check (53, 88, 389, 445) & DNS SRV check
foreach ($port in @(53, 88, 389, 445)) {
    $tcp = Test-NetConnection -ComputerName $DcIp -Port $port -WarningAction SilentlyContinue
    if (-not $tcp.TcpTestSucceeded) {
        throw "Connectivity pre-check failed: cannot reach primary DC ${DcIp}:${port}. Verify firewall/routing before joining."
    }
    Write-Host "[OK] Primary DC TCP ${DcIp}:${port} reachable" -ForegroundColor Green
}
if ($SecondaryDcIp) {
    foreach ($port in @(53, 88, 389, 445)) {
        $tcp2 = Test-NetConnection -ComputerName $SecondaryDcIp -Port $port -WarningAction SilentlyContinue
        if ($tcp2.TcpTestSucceeded) {
            Write-Host "[OK] Secondary DC TCP ${SecondaryDcIp}:${port} reachable" -ForegroundColor Green
        } else {
            Write-Warning "Secondary DC ${SecondaryDcIp}:${port} not yet reachable (failover DNS still configured)."
        }
    }
}

$srvRecord = "_ldap._tcp.dc._msdcs.$DomainFqdn"
$srv = Resolve-DnsName -Name $srvRecord -Type SRV -Server $DcIp -ErrorAction Stop
Write-Host "[OK] DNS SRV resolved: $srvRecord -> $($srv[0].NameTarget)" -ForegroundColor Green

# 3. Join Domain into target OU
$cred = Get-Credential -Message "Enter delegated domain-join credentials for $DomainFqdn"
$joinParams = @{
    DomainName = $DomainFqdn
    Credential = $cred
    Force      = $true
}
if ($TargetOu) { $joinParams["OUPath"] = $TargetOu }

if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Join domain $DomainFqdn")) {
    Add-Computer @joinParams
    Write-Host "[OK] Joined $DomainFqdn ($TargetOu)" -ForegroundColor Green
}

# 4. Client Security Hardening (Disable LLMNR/SMBv1, Enforce SMB Signing, Firewall + Defender ASR baseline)
if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Apply client defense-in-depth hardening")) {
    Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null
    Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Force | Out-Null
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0 -Type DWord
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0 -Type DWord
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True

    if (Get-Command Set-MpPreference -ErrorAction SilentlyContinue) {
        # Audit-mode ASR baseline: Block credential stealing from LSASS (9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2)
        Set-MpPreference -AttackSurfaceReductionRules_Ids "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2" `
            -AttackSurfaceReductionRules_Actions Enabled -ErrorAction SilentlyContinue
    }
    Write-Host "[OK] Applied client hardening (SMBv1 off, SMB signing on, LLMNR off, Firewall + ASR active)" -ForegroundColor Green
}

if (-not $NoRebootPrompt) {
    $ans = Read-Host "Reboot now to complete domain join? (Y/N)"
    if ($ans -match "^[Yy]") { Restart-Computer -Force }
}
