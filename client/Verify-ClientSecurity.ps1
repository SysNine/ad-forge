# Runs gpupdate /force and checks domain trust, SMB signing, firewall profiles, and LAPS on a Windows 10/11 client.
[CmdletBinding()]
param(
    [string]$ExpectedDomain = "corp.local",
    [string]$ExpectedDcIp = "192.168.10.10"
)

Set-StrictMode -Version Latest

if (-not (Get-Command Invoke-ClientGpUpdate -ErrorAction SilentlyContinue)) {
    function Invoke-ClientGpUpdate {
        if (Get-Command gpupdate -ErrorAction SilentlyContinue) {
            gpupdate /force | Out-Null
        }
    }
}

if (-not (Get-Command Get-ClientRegistryValue -ErrorAction SilentlyContinue)) {
    function Get-ClientRegistryValue {
        param([string]$Path, [string]$Name)
        try {
            $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
            return $item.$Name
        } catch {
            return $null
        }
    }
}

if (-not (Get-Command Test-ClientLapsReady -ErrorAction SilentlyContinue)) {
    function Test-ClientLapsReady {
        $lapsModule = Get-Module -ListAvailable -Name LAPS -ErrorAction SilentlyContinue
        $lapsSvc = if (($PSVersionTable.PSEdition -eq "Desktop") -or ($env:OS -eq "Windows_NT")) {
            Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS"
        } else {
            $false
        }
        return ($null -ne $lapsModule -or $lapsSvc)
    }
}

function Invoke-VerifyClientSecurityMain {
    Invoke-ClientGpUpdate

    $results = New-Object System.Collections.Generic.List[object]
    function Add-ClientCheck {
        param([string]$Name, [bool]$Passed, [string]$Detail)
        $results.Add([pscustomobject]@{ Name = $Name; Passed = $Passed; Detail = $Detail })
    }

    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $inDomain = [bool]$cs.PartOfDomain
    $domainMatches = $inDomain -and ($cs.Domain -ieq $ExpectedDomain)
    $trustOk = if ($inDomain) { [bool](Test-ComputerSecureChannel -ErrorAction SilentlyContinue) } else { $false }
    Add-ClientCheck "Domain Membership & Trust" ($domainMatches -and $trustOk) "Domain=$($cs.Domain) (Expected=$ExpectedDomain), SecureChannel=$trustOk"

    $smb = Get-SmbClientConfiguration -ErrorAction SilentlyContinue
    $smbSig = if ($null -ne $smb) { [bool]$smb.RequireSecuritySignature } else { $false }
    Add-ClientCheck "SMB Client Signing" $smbSig "RequireSecuritySignature=$smbSig"

    $llmnr = Get-ClientRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast"
    Add-ClientCheck "LLMNR Disabled" ($llmnr -eq 0) "EnableMulticast=$llmnr"

    $fwOff = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled })
    Add-ClientCheck "Windows Firewall Profiles" ($fwOff.Count -eq 0) "DisabledProfiles=$($fwOff.Count)"

    $lapsOk = Test-ClientLapsReady
    Add-ClientCheck "Windows LAPS Readiness" $lapsOk "LapsReady=$lapsOk"

    return $results
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-VerifyClientSecurityMain
}
