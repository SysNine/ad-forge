<#
.SYNOPSIS
    Cleanly disjoins a test Windows 10/11 VM from Active Directory and resets DNS back to DHCP.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ExpectedDomain = "corp.local",
    [string]$DcIp = "192.168.10.10",
    [string]$HomeDrive = "V:",
    [string]$DeptDrive = "S:",
    [string]$WorkgroupName = "WORKGROUP",
    [switch]$NoRebootPrompt
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run Unjoin-Cleanup.ps1 from an elevated Administrator PowerShell prompt."
}

$cs = Get-CimInstance -ClassName Win32_ComputerSystem
if ($cs.PartOfDomain) {
    $cred = Get-Credential -Message "Enter domain credentials authorized to disjoin from $($cs.Domain)"
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Disjoin from $($cs.Domain) to $WorkgroupName")) {
        Remove-Computer -UnjoinDomainCredential $cred -WorkgroupName $WorkgroupName -PassThru -Force | Out-Null
        Write-Host "[OK] Disjoined from $($cs.Domain)" -ForegroundColor Green
    }
} else {
    Write-Host "[INFO] Machine is already in workgroup '$($cs.Workgroup)'." -ForegroundColor Yellow
}

# Reset DNS to DHCP on active adapters
foreach ($nic in (Get-NetAdapter | Where-Object { $_.Status -eq "Up" })) {
    if ($PSCmdlet.ShouldProcess($nic.Name, "Reset DNS servers to DHCP")) {
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses
        Write-Host "[OK] Reset DNS to DHCP on '$($nic.Name)'" -ForegroundColor Green
    }
}

Write-Host "=== AD-Forge Client Unjoin & Cleanup ($ExpectedDomain @ $DcIp) ===" -ForegroundColor Cyan

# Remove mapped home and department drives if present
foreach ($driveLetter in @($HomeDrive, $DeptDrive)) {
    $driveName = $driveLetter.TrimEnd(":")
    if ($driveName -and (Get-PSDrive -Name $driveName -ErrorAction SilentlyContinue)) {
        net use "${driveName}:" /delete /y 2>$null | Out-Null
    }
}

if (-not $NoRebootPrompt) {
    $ans = Read-Host "Reboot now to complete unjoin cleanup? (Y/N)"
    if ($ans -match "^[Yy]") { Restart-Computer -Force }
}
