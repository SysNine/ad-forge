<#
.SYNOPSIS
    Runs gpupdate /force and prints a Nord-style pass/fail security check for Windows 10/11 clients.
#>
[CmdletBinding()]
param(
    [string]$ExpectedDomain = "corp.local",
    [string]$ExpectedDcIp = "192.168.10.10"
)

Set-StrictMode -Version Latest

Write-Host "=== AD-Forge Client Security Verification ($ExpectedDomain @ $ExpectedDcIp) ===" -ForegroundColor Cyan
Write-Host "Refreshing Group Policy (gpupdate /force)..." -ForegroundColor DarkCyan
gpupdate /force | Out-Null

function Write-Check {
    param([string]$Label, [bool]$Passed, [string]$Detail)
    if ($Passed) {
        Write-Host ("[PASS] {0,-32} {1}" -f $Label, $Detail) -ForegroundColor Green
    } else {
        Write-Host ("[FAIL] {0,-32} {1}" -f $Label, $Detail) -ForegroundColor Red
    }
}

# 1. Domain Membership & Secure Channel
$cs = Get-CimInstance -ClassName Win32_ComputerSystem
$inDomain = [bool]$cs.PartOfDomain
$domainMatches = $inDomain -and ($cs.Domain -ieq $ExpectedDomain)
$trustOk = $false
if ($inDomain) {
    $trustOk = Test-ComputerSecureChannel -ErrorAction SilentlyContinue
}
Write-Check "Domain Membership & Trust" ($domainMatches -and $trustOk) "Domain=$($cs.Domain) (Expected=$ExpectedDomain), SecureChannel=$trustOk"

# 2. SMB Signing
$smb = Get-SmbClientConfiguration -ErrorAction SilentlyContinue
Write-Check "SMB Client Signing" ($null -ne $smb -and $smb.RequireSecuritySignature) "RequireSecuritySignature=$($smb.RequireSecuritySignature)"

# 3. LLMNR Disabled
$llmnr = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -ErrorAction SilentlyContinue).EnableMulticast
Write-Check "LLMNR Disabled" ($llmnr -eq 0) "EnableMulticast=$llmnr"

# 4. Windows Firewall Profiles
$fwOff = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled })
Write-Check "Windows Firewall Profiles" ($fwOff.Count -eq 0) "DisabledProfiles=$($fwOff.Count)"

# 5. Windows LAPS Readiness
$lapsModule = Get-Module -ListAvailable -Name LAPS -ErrorAction SilentlyContinue
$lapsSvc = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS"
Write-Check "Windows LAPS Readiness" ($null -ne $lapsModule -or $lapsSvc) "LapsModule=$($null -ne $lapsModule), RegistryPresent=$lapsSvc"
