# Joins a Windows 10/11 host to the domain, sets DC DNS, and applies baseline client hardening.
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

if (-not (Get-Command Test-ClientIsElevated -ErrorAction SilentlyContinue)) {
    function Test-ClientIsElevated {
        if (($PSVersionTable.PSEdition -eq "Desktop") -or ($env:OS -eq "Windows_NT")) {
            $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
            return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        return $false
    }
}

if (-not (Get-Command Set-ClientRegistryValue -ErrorAction SilentlyContinue)) {
    function Set-ClientRegistryValue {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param([string]$Path, [string]$Name, [object]$Value, [string]$Type = "DWord")
        if ($PSCmdlet.ShouldProcess("$Path\$Name", "Set client registry value")) {
            if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
            Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type
        }
    }
}

function Invoke-JoinDomainMain {
    if (-not (Test-ClientIsElevated)) {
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

    $nic = Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.HardwareInterface -eq $true } | Select-Object -First 1
    if (-not $nic) {
        $nic = Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | Select-Object -First 1
    }
    if (-not $nic) { throw "No active network adapter found." }

    if ($PSCmdlet.ShouldProcess($nic.Name, "Set DNS servers to $($dnsServers -join ', ')")) {
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $dnsServers
        if (Get-Command Clear-DnsClientCache -ErrorAction SilentlyContinue) { Clear-DnsClientCache }
    }

    foreach ($port in @(53, 88, 389, 445)) {
        $tcp = Test-NetConnection -ComputerName $DcIp -Port $port -WarningAction SilentlyContinue
        if (-not $tcp.TcpTestSucceeded) {
            throw "Connectivity pre-check failed: cannot reach primary DC ${DcIp}:${port}."
        }
    }
    if ($SecondaryDcIp) {
        foreach ($port in @(53, 88, 389, 445)) {
            $tcp2 = Test-NetConnection -ComputerName $SecondaryDcIp -Port $port -WarningAction SilentlyContinue
            if (-not $tcp2.TcpTestSucceeded) {
                Write-Warning "Secondary DC ${SecondaryDcIp}:${port} not yet reachable (failover DNS still configured)."
            }
        }
    }

    $srvRecord = "_ldap._tcp.dc._msdcs.$DomainFqdn"
    $null = Resolve-DnsName -Name $srvRecord -Type SRV -Server $DcIp -ErrorAction Stop

    $cred = Get-Credential -Message "Enter delegated domain-join credentials for $DomainFqdn"
    $joinParams = @{
        DomainName = $DomainFqdn
        Credential = $cred
        Force      = $true
    }
    if ($TargetOu) { $joinParams["OUPath"] = $TargetOu }

    $hostName = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { "CLIENT-VM" }
    if ($PSCmdlet.ShouldProcess($hostName, "Join domain $DomainFqdn")) {
        Add-Computer @joinParams
    }

    if ($PSCmdlet.ShouldProcess($hostName, "Apply client hardening settings")) {
        if (Get-Command Disable-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
            Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null
        }
        Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
        Set-ClientRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0 -Type DWord
        Set-ClientRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0 -Type DWord
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled $true
        if (Get-Command Set-MpPreference -ErrorAction SilentlyContinue) {
            Set-MpPreference -AttackSurfaceReductionRules_Ids "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2" `
                -AttackSurfaceReductionRules_Actions Enabled -ErrorAction SilentlyContinue
        }
    }

    if (-not $NoRebootPrompt) {
        $ans = Read-Host "Reboot now to complete domain join? (Y/N)"
        if ($ans -match "^[Yy]") { Restart-Computer -Force }
    }
    Write-Output "[OK] Joined $DomainFqdn with DNS $($dnsServers -join ', ') and client hardening applied"
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-JoinDomainMain
}
