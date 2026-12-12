<#
.SYNOPSIS
    Lists or restores pre-change AD-Forge ACL/GPO permission snapshots from backups/.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$SnapshotPath = "",
    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),
    [string]$RepoRootOverride = "",
    [switch]$List
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot   = if ($RepoRootOverride) { $RepoRootOverride } else { Split-Path -Parent $PSScriptRoot }
$BackupsDir = Join-Path $RepoRoot "backups"
$LogsDir    = Join-Path $RepoRoot "logs"
$AuditLog   = Join-Path $LogsDir "permissions-audit.log"

function Invoke-RestoreSnapshotMain {
    if (-not (Test-Path $BackupsDir)) {
        Write-Warning "No backups/ directory exists yet."
        return
    }

    $snapshots = @(Get-ChildItem -Path $BackupsDir -Filter "acl-snapshot-*.json" | Sort-Object LastWriteTime -Descending)
    if ($List -or -not $SnapshotPath) {
        $snapshots | Select-Object Name, LastWriteTime, Length
        if (-not $SnapshotPath) { return }
    }

    $resolvedSnap = $SnapshotPath
    if (-not (Test-Path $resolvedSnap)) {
        $candidate = Join-Path $BackupsDir $SnapshotPath
        if (Test-Path $candidate) { $resolvedSnap = $candidate }
        else { throw "Snapshot file not found: '$SnapshotPath'" }
    }

    $snap = Get-Content -Path $resolvedSnap -Raw | ConvertFrom-Json
    if ($PSCmdlet.ShouldProcess($BlueprintPath, "Restore permission snapshot $resolvedSnap")) {
        if (Test-Path $BlueprintPath) {
            $bp = Get-Content -Path $BlueprintPath -Raw | ConvertFrom-Json
            $bp.permissions = $snap.permissions
            $bp | ConvertTo-Json -Depth 10 | Set-Content -Path $BlueprintPath -Encoding UTF8
        }
        if ($snap.PSObject.Properties["gpo_backup_dir"] -and $snap.gpo_backup_dir -and (Test-Path $snap.gpo_backup_dir) -and (Get-Command Restore-GPO -ErrorAction SilentlyContinue)) {
            Restore-GPO -All -Path $snap.gpo_backup_dir -ErrorAction SilentlyContinue | Out-Null
        }
        if (-not (Test-Path $LogsDir)) { New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null }
        $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        $line = "[$ts] RSTOR snapshot  RESTORED $resolvedSnap ($(@($snap.permissions).Count) rules)"
        Add-Content -Path $AuditLog -Value $line -Encoding UTF8
        Write-Output $line
    }
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-RestoreSnapshotMain
}
