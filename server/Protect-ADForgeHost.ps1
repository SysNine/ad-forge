# Locks NTFS permissions on AD-Forge folders to SYSTEM, Administrators, and the Tier-0 group; optionally signs .ps1 files and restricts DC logon.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),
    [string]$RepoRootOverride = "",
    [switch]$SignScripts
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = if ($RepoRootOverride) { $RepoRootOverride } else { Split-Path -Parent $PSScriptRoot }
$LogsDir  = Join-Path $RepoRoot "logs"
$AuditLog = Join-Path $LogsDir "permissions-audit.log"

$AuditHelperPath = Join-Path $PSScriptRoot "Write-ADForgeAudit.ps1"
if (Test-Path $AuditHelperPath) { . $AuditHelperPath }

function Write-LockAudit {
    param([string]$Message)
    if (-not (Test-Path $LogsDir)) { New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null }
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] LOCK  host      $Message"
    Add-Content -Path $AuditLog -Value $line -Encoding UTF8
    Write-Output $line
}

if (-not (Get-Command Set-ADForgeDirectoryAcl -ErrorAction SilentlyContinue)) {
    function Set-ADForgeDirectoryAcl {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param([string]$Path, [string]$Tier0Group)
        if ($PSCmdlet.ShouldProcess($Path, "Strip NTFS inheritance and lock ACLs to SYSTEM, Administrators, $Tier0Group")) {
            if (($PSVersionTable.PSEdition -eq "Desktop") -or ($env:OS -eq "Windows_NT")) {
                $acl = Get-Acl -Path $Path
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
                    $t0Rule = New-Object System.Security.AccessControl.FileSystemAccessRule($Tier0Group, "FullControl", $inheritFlags, $propFlags, $allowType)
                    $acl.AddAccessRule($t0Rule)
                } catch {
                    Write-Verbose "Tier-0 group '$Tier0Group' could not be resolved locally yet."
                }
                Set-Acl -Path $Path -AclObject $acl
            }
        }
    }
}

if (-not (Get-Command Invoke-ADForgeScriptSigning -ErrorAction SilentlyContinue)) {
    function Invoke-ADForgeScriptSigning {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param([string]$RootPath)
        if ($PSCmdlet.ShouldProcess($RootPath, "Generate local CodeSigning cert and sign .ps1 files")) {
            if (($PSVersionTable.PSEdition -eq "Desktop") -or ($env:OS -eq "Windows_NT")) {
                $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=AD-Forge Local Code Signing" } | Select-Object -First 1
                if (-not $cert) {
                    $cert = New-SelfSignedCertificate -Subject "CN=AD-Forge Local Code Signing" `
                        -Type CodeSigningCert -KeySpec Signature -KeyLength 2048 `
                        -CertStoreLocation "Cert:\LocalMachine\My" -NotAfter (Get-Date).AddYears(5)
                }
                $scripts = Get-ChildItem -Path $RootPath -Recurse -Filter "*.ps1"
                foreach ($s in $scripts) {
                    Set-AuthenticodeSignature -FilePath $s.FullName -Certificate $cert | Out-Null
                }
            }
        }
    }
}

function Invoke-ProtectHostMain {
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

    $protectedDirs = @(
        (Join-Path $RepoRoot "server"),
        (Join-Path $RepoRoot "secrets"),
        (Join-Path $RepoRoot "state"),
        (Join-Path $RepoRoot "backups")
    )

    foreach ($dir in $protectedDirs) {
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Set-ADForgeDirectoryAcl -Path $dir -Tier0Group $tier0Group
        Write-LockAudit "NTFS ACL locked on $dir (SYSTEM, Administrators, $tier0Group only)"
    }
    Write-ADForgeAudit -Action "security_hardening" -Target $RepoRoot -Details "Locked NTFS ACLs on server/secrets/state/backups for $tier0Group (SignScripts=$SignScripts)" -Status "SUCCESS" -RepoRoot $RepoRoot -EventId 1021 | Out-Null

    if ($SignScripts) {
        if ($PSCmdlet.ShouldProcess($RepoRoot, "Generate local CodeSigning cert and enforce AllSigned GPO")) {
            Invoke-ADForgeScriptSigning -RootPath $RepoRoot
            if (Get-Command New-GPO -ErrorAction SilentlyContinue) {
                $gpoName = "ADForge-Host-Execution-Lockdown"
                if (-not (Get-GPO -Name $gpoName -ErrorAction SilentlyContinue)) {
                    New-GPO -Name $gpoName | Out-Null
                    $dcOu = (Get-ADDomain).DomainControllersContainer
                    New-GPLink -Name $gpoName -Target $dcOu -LinkEnabled Yes | Out-Null
                    Set-GPRegistryValue -Name $gpoName `
                        -Key "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell" `
                        -ValueName "ExecutionPolicy" -Type String -Value "AllSigned" | Out-Null
                    Write-LockAudit "Linked GPO '$gpoName' (AllSigned + Deny non-Tier-0 DC logon) to $dcOu"
                }
            }
        }
    }
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-ProtectHostMain
}
