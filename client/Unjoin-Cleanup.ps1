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

if (-not (Get-Command Test-UnjoinIsElevated -ErrorAction SilentlyContinue)) {
    function Test-UnjoinIsElevated {
        if ($IsWindows -or $PSVersionTable.PSEdition -eq "Desktop") {
            $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
            return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        return $false
    }
}

if (-not (Get-Command Remove-ClientMappedDrive -ErrorAction SilentlyContinue)) {
    function Remove-ClientMappedDrive {
        param([string]$DriveLetter)
        $driveName = $DriveLetter.TrimEnd(":")
        if ($driveName -and (Get-PSDrive -Name $driveName -ErrorAction SilentlyContinue)) {
            if (Get-Command net -ErrorAction SilentlyContinue) {
                net use "${driveName}:" /delete /y 2>$null | Out-Null
            }
        }
    }
}

function Invoke-UnjoinCleanupMain {
    if (-not (Test-UnjoinIsElevated)) {
        throw "Please run Unjoin-Cleanup.ps1 from an elevated Administrator PowerShell prompt."
    }

    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $hostName = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { "CLIENT-VM" }
    if ($cs.PartOfDomain) {
        $cred = Get-Credential -Message "Enter domain credentials authorized to disjoin from $($cs.Domain)"
        if ($PSCmdlet.ShouldProcess($hostName, "Disjoin from $($cs.Domain) to $WorkgroupName")) {
            Remove-Computer -UnjoinDomainCredential $cred -WorkgroupName $WorkgroupName -PassThru -Force | Out-Null
        }
    }

    foreach ($nic in (Get-NetAdapter | Where-Object { $_.Status -eq "Up" })) {
        if ($PSCmdlet.ShouldProcess($nic.Name, "Reset DNS servers to DHCP")) {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses
        }
    }

    foreach ($driveLetter in @($HomeDrive, $DeptDrive)) {
        Remove-ClientMappedDrive -DriveLetter $driveLetter
    }

    if (-not $NoRebootPrompt) {
        $ans = Read-Host "Reboot now to complete unjoin cleanup? (Y/N)"
        if ($ans -match "^[Yy]") { Restart-Computer -Force }
    }
    Write-Output "[OK] Disjoined ($ExpectedDomain @ $DcIp) and reset DNS to DHCP"
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-UnjoinCleanupMain
}
