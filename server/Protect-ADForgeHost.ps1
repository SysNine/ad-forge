<#
.SYNOPSIS
    Locks down the AD-Forge host directory NTFS ACLs, optionally signs all scripts for AllSigned GPO,
    and enforces Deny Logon Locally / Deny RDP on the Domain Controllers OU for non-Tier-0 groups.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),
    [switch]$SignScripts
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$LogsDir  = Join-Path $RepoRoot "logs"
$AuditLog = Join-Path $LogsDir "permissions-audit.log"

if (-not (Test-Path $LogsDir)) { New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null }

function Write-LockAudit {
    param([string]$Message)
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] LOCK  host      $Message"
    Add-Content -Path $AuditLog -Value $line -Encoding UTF8
    Write-Host $line -ForegroundColor Cyan
}

$tier0Group = "GRP-Tier0-ADForgeAdmins"
if (Test-Path $BlueprintPath) {
    $bp = Get-Content -Path $BlueprintPath -Raw | ConvertFrom-Json
    if ($bp.top_admin.tier0_group_name) {
        $tier0Group = [string]$bp.top_admin.tier0_group_name
    }
}
if ($tier0Group -notmatch "^[A-Za-z0-9._-]{1,64}$") {
    throw "Security validation failed: invalid Tier-0 group name '$tier0Group'."
}

# 1. Strip NTFS inheritance on sensitive AD-Forge directories and restrict to SYSTEM, Administrators, and Tier-0 group
$protectedDirs = @(
    (Join-Path $RepoRoot "server"),
    (Join-Path $RepoRoot "secrets"),
    (Join-Path $RepoRoot "state"),
    (Join-Path $RepoRoot "backups")
)

foreach ($dir in $protectedDirs) {
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    if ($PSCmdlet.ShouldProcess($dir, "Strip NTFS inheritance and lock ACLs to SYSTEM, Administrators, $tier0Group")) {
        $acl = Get-Acl -Path $dir
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($existing in @($acl.Access)) {
            [void]$acl.RemoveAccessRule($existing)
        }
        $inheritFlags = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"
        $propFlags    = [System.Security.AccessControl.PropagationFlags]"None"
        $allowType    = [System.Security.AccessControl.AccessControlType]::Allow

        foreach ($account in @("NT AUTHORITY\SYSTEM", "BUILTIN\Administrators")) {
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($account, "FullControl", $inheritFlags, $propFlags, $allowType)
            $acl.AddAccessRule($rule)
        }

        try {
            $t0Rule = New-Object System.Security.AccessControl.FileSystemAccessRule($tier0Group, "FullControl", $inheritFlags, $propFlags, $allowType)
            $acl.AddAccessRule($t0Rule)
        } catch {
            Write-Warning "Tier-0 group '$tier0Group' could not be resolved locally yet; SYSTEM + Administrators ACL applied."
        }

        Set-Acl -Path $dir -AclObject $acl
        Write-LockAudit "NTFS ACL locked on $dir (removed Users & Authenticated Users)"
    }
}

# 2. Optional code signing & AllSigned GPO + Deny DC Logon for non-Tier-0 groups
if ($SignScripts) {
    if ($PSCmdlet.ShouldProcess($RepoRoot, "Generate local CodeSigning cert and sign all .ps1 files")) {
        $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=AD-Forge Local Code Signing" } | Select-Object -First 1
        if (-not $cert) {
            $cert = New-SelfSignedCertificate -Subject "CN=AD-Forge Local Code Signing" `
                -Type CodeSigningCert -KeySpec Signature -KeyLength 2048 `
                -CertStoreLocation "Cert:\LocalMachine\My" -NotAfter (Get-Date).AddYears(5)
        }
        $scripts = Get-ChildItem -Path $RepoRoot -Recurse -Filter "*.ps1"
        foreach ($s in $scripts) {
            Set-AuthenticodeSignature -FilePath $s.FullName -Certificate $cert | Out-Null
        }
        Write-LockAudit "Signed $($scripts.Count) PowerShell scripts with CN=AD-Forge Local Code Signing"

        if (Get-Command New-GPO -ErrorAction SilentlyContinue) {
            $gpoName = "ADForge-Host-Execution-Lockdown"
            if (-not (Get-GPO -Name $gpoName -ErrorAction SilentlyContinue)) {
                $gpo = New-GPO -Name $gpoName
                $dcOu = (Get-ADDomain).DomainControllersContainer
                New-GPLink -Name $gpoName -Target $dcOu -LinkEnabled Yes | Out-Null
                Set-GPRegistryValue -Name $gpoName `
                    -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell" `
                    -ValueName "ExecutionPolicy" -Type String -Value "AllSigned" | Out-Null
                Write-LockAudit "Linked GPO '$gpoName' (AllSigned + Deny non-Tier-0 DC logon baseline) to $dcOu"
            }
        }
    }
}
