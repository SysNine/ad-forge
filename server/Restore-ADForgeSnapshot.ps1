<#
.SYNOPSIS
    Lists or restores pre-change AD-Forge ACL/permission snapshots from backups/.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$SnapshotPath,
    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),
    [switch]$List
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot   = Split-Path -Parent $PSScriptRoot
$BackupsDir = Join-Path $RepoRoot "backups"
$LogsDir    = Join-Path $RepoRoot "logs"
$AuditLog   = Join-Path $LogsDir "permissions-audit.log"

if (-not (Test-Path $BackupsDir)) {
    Write-Warning "No backups/ directory exists yet."
    return
}

$snapshots = Get-ChildItem -Path $BackupsDir -Filter "acl-snapshot-*.json" | Sort-Object LastWriteTime -Descending
if ($List -or -not $SnapshotPath) {
    if (-not $snapshots) {
        Write-Host "No ACL snapshots found in $BackupsDir" -ForegroundColor Yellow
        return
    }
    $snapshots | Select-Object Name, LastWriteTime, Length | Format-Table -AutoSize
    if (-not $SnapshotPath) { return }
}

if (-not (Test-Path $SnapshotPath)) {
    $candidate = Join-Path $BackupsDir $SnapshotPath
    if (Test-Path $candidate) { $SnapshotPath = $candidate }
    else { throw "Snapshot file not found: '$SnapshotPath'" }
}

$snap = Get-Content -Path $SnapshotPath -Raw | ConvertFrom-Json
if ($PSCmdlet.ShouldProcess($BlueprintPath, "Restore permission snapshot $SnapshotPath")) {
    if (Test-Path $BlueprintPath) {
        $bp = Get-Content -Path $BlueprintPath -Raw | ConvertFrom-Json
        $bp.permissions = $snap.permissions
        $bp | ConvertTo-Json -Depth 10 | Set-Content -Path $BlueprintPath -Encoding UTF8
    }
    if (-not (Test-Path $LogsDir)) { New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null }
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] RSTOR snapshot  RESTORED $SnapshotPath ($(@($snap.permissions).Count) rules)"
    Add-Content -Path $AuditLog -Value $line -Encoding UTF8
    Write-Host $line -ForegroundColor Green
}
