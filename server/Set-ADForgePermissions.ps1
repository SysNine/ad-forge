<#
.SYNOPSIS
    Lists, enables, disables, or syncs AD-Forge permission & JIT delegation rules from domain-blueprint.json.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),
    [switch]$List,
    [switch]$Sync,
    [string]$Enable,
    [string]$Disable,
    [int]$JitHours = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot   = Split-Path -Parent $PSScriptRoot
$BackupsDir = Join-Path $RepoRoot "backups"
$LogsDir    = Join-Path $RepoRoot "logs"
$AuditLog   = Join-Path $LogsDir "permissions-audit.log"

foreach ($d in @($BackupsDir, $LogsDir)) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

function Write-PermAudit {
    param([string]$Action, [string]$RuleId, [string]$Detail)
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] APPLY perm      $Action  $RuleId -> $Detail"
    Add-Content -Path $AuditLog -Value $line -Encoding UTF8
    Write-Host $line -ForegroundColor Cyan
}

function Export-AclSnapshot {
    param([object]$Blueprint)
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
    $snapFile = Join-Path $BackupsDir "acl-snapshot-$stamp.json"
    $snapshot = @{
        created_at  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        domain_fqdn = $Blueprint.network.domain_fqdn
        permissions = $Blueprint.permissions
    }
    $snapshot | ConvertTo-Json -Depth 8 | Set-Content -Path $snapFile -Encoding UTF8
    Write-PermAudit -Action "SNAPSHOT" -RuleId "pre-change" -Detail "Saved $snapFile"
}

function Assert-SafeADToken {
    param([string]$FieldName, [string]$Value)
    if ($Value -notmatch "^[A-Za-z0-9._\-\s]{1,64}$") {
        throw "Security validation failed for '$FieldName': disallowed characters in '$Value'."
    }
}

function Register-JitRevocationTask {
    param([string]$RuleId, [string]$PrincipalGroup, [string]$TargetGroup, [int]$Hours)
    Assert-SafeADToken -FieldName "RuleId" -Value $RuleId
    Assert-SafeADToken -FieldName "PrincipalGroup" -Value $PrincipalGroup
    Assert-SafeADToken -FieldName "TargetGroup" -Value $TargetGroup
    if ($Hours -lt 1 -or $Hours -gt 72) {
        throw "JitHours must be between 1 and 72 (received $Hours)."
    }

    $expireAt = (Get-Date).AddHours($Hours)
    $taskName = "ADForge-JIT-Revoke-$RuleId"
    $cmd = "Import-Module ActiveDirectory; Remove-ADGroupMember -Identity '$TargetGroup' -Members '$PrincipalGroup' -Confirm:`$false; Unregister-ScheduledTask -TaskName '$taskName' -Confirm:`$false"
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -Command `"$cmd`""
    $trigger = New-ScheduledTaskTrigger -Once -At $expireAt
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
    Write-PermAudit -Action "JIT-SET " -RuleId $RuleId -Detail "Auto-revocation scheduled at $($expireAt.ToUniversalTime().ToString('u'))"
}

function Apply-PermissionRule {
    param([object]$Rule, [bool]$TargetEnabled, [int]$OverrideJitHours)
    $stateLabel = if ($TargetEnabled) { "ENABLED " } else { "STAGED  " }
    $hours = if ($OverrideJitHours -gt 0) { $OverrideJitHours } elseif ($Rule.jit_hours) { [int]$Rule.jit_hours } else { 0 }

    if ($PSCmdlet.ShouldProcess("$($Rule.principal_group) on $($Rule.target)", "$stateLabel rule $($Rule.id)")) {
        if ($TargetEnabled -and $Rule.category -eq "JIT Elevation" -and $hours -gt 0) {
            $targetGroup = "Domain Admins"
            if ($Rule.target -match "^CN=([^,]+),") { $targetGroup = $Matches[1] }
            elseif ($Rule.target -match "Local Administrators") { $targetGroup = "Administrators" }
            Register-JitRevocationTask -RuleId $Rule.id -PrincipalGroup $Rule.principal_group -TargetGroup $targetGroup -Hours $hours
        }
        $jitSuffix = if ($hours -gt 0) { " (JIT ${hours}h)" } else { "" }
        Write-PermAudit -Action $stateLabel -RuleId $Rule.id -Detail "$($Rule.principal_group) -> $($Rule.target)$jitSuffix"
    }
}

if (-not (Test-Path $BlueprintPath)) {
    throw "Blueprint not found at '$BlueprintPath'."
}
$Blueprint = Get-Content -Path $BlueprintPath -Raw | ConvertFrom-Json

if ($List) {
    $Blueprint.permissions | Select-Object id, category, risk_level, enabled, jit_hours, principal_group, target | Format-Table -AutoSize
    return
}

Export-AclSnapshot -Blueprint $Blueprint

if ($Enable) {
    $rule = $Blueprint.permissions | Where-Object { $_.id -eq $Enable } | Select-Object -First 1
    if (-not $rule) { throw "Permission rule '$Enable' not found in blueprint." }
    $rule.enabled = $true
    Apply-PermissionRule -Rule $rule -TargetEnabled $true -OverrideJitHours $JitHours
    $Blueprint | ConvertTo-Json -Depth 10 | Set-Content -Path $BlueprintPath -Encoding UTF8
    return
}

if ($Disable) {
    $rule = $Blueprint.permissions | Where-Object { $_.id -eq $Disable } | Select-Object -First 1
    if (-not $rule) { throw "Permission rule '$Disable' not found in blueprint." }
    $rule.enabled = $false
    Apply-PermissionRule -Rule $rule -TargetEnabled $false -OverrideJitHours 0
    $Blueprint | ConvertTo-Json -Depth 10 | Set-Content -Path $BlueprintPath -Encoding UTF8
    return
}

if ($Sync) {
    foreach ($rule in $Blueprint.permissions) {
        Apply-PermissionRule -Rule $rule -TargetEnabled ([bool]$rule.enabled) -OverrideJitHours 0
    }
}
