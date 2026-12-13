# Lists, enables, disables, or syncs permission and JIT elevation rules from domain-blueprint.json.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),
    [string]$RepoRootOverride = "",
    [switch]$List,
    [switch]$Sync,
    [string]$Enable = "",
    [string]$Disable = "",
    [int]$JitHours = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot   = if ($RepoRootOverride) { $RepoRootOverride } else { Split-Path -Parent $PSScriptRoot }
$BackupsDir = Join-Path $RepoRoot "backups"
$LogsDir    = Join-Path $RepoRoot "logs"
$AuditLog   = Join-Path $LogsDir "permissions-audit.log"

$AuditHelperPath = Join-Path $PSScriptRoot "Write-ADForgeAudit.ps1"
if (Test-Path $AuditHelperPath) { . $AuditHelperPath }

function Initialize-PermDirs {
    foreach ($d in @($BackupsDir, $LogsDir)) {
        if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    }
}

function Write-PermAudit {
    param([string]$Action, [string]$RuleId, [string]$Detail)
    Initialize-PermDirs
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] APPLY perm      $Action  $RuleId -> $Detail"
    Add-Content -Path $AuditLog -Value $line -Encoding UTF8
    Write-Output $line
}

function Export-AclSnapshot {
    param([object]$Blueprint)
    Initialize-PermDirs
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss-fff")
    $uid   = ([guid]::NewGuid().ToString("N")).Substring(0, 6)
    $snapFile = Join-Path $BackupsDir "acl-snapshot-$stamp-$uid.json"
    $gpoBackupDir = Join-Path $BackupsDir "gpo-$stamp-$uid"
    if (Get-Command Backup-GPO -ErrorAction SilentlyContinue) {
        if (-not (Test-Path $gpoBackupDir)) { New-Item -ItemType Directory -Path $gpoBackupDir -Force | Out-Null }
        Backup-GPO -All -Path $gpoBackupDir -ErrorAction SilentlyContinue | Out-Null
    }
    $snapshot = @{
        created_at     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        domain_fqdn    = $Blueprint.network.domain_fqdn
        gpo_backup_dir = $gpoBackupDir
        permissions    = $Blueprint.permissions
    }
    $snapshot | ConvertTo-Json -Depth 8 | Set-Content -Path $snapFile -Encoding UTF8
    Write-PermAudit -Action "SNAPSHOT" -RuleId "pre-change" -Detail "Saved $snapFile"
    return $snapFile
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

function Set-PermissionRule {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([object]$Rule, [bool]$TargetEnabled, [int]$OverrideJitHours)
    $stateLabel = if ($TargetEnabled) { "ENABLED " } else { "STAGED  " }
    $hours = if ($OverrideJitHours -gt 0) { $OverrideJitHours } elseif ($Rule.jit_hours) { [int]$Rule.jit_hours } else { 0 }

    if ($PSCmdlet.ShouldProcess("$($Rule.principal_group) on $($Rule.target)", "$stateLabel rule $($Rule.id)")) {
        if ($Rule.category -eq "JIT Elevation") {
            $targetGroup = "Domain Admins"
            if ($Rule.target -match "^CN=([^,]+),") { $targetGroup = $Matches[1] }
            elseif ($Rule.target -match "Local Administrators") { $targetGroup = "Administrators" }

            if ($TargetEnabled) {
                Add-ADGroupMember -Identity $targetGroup -Members $Rule.principal_group -ErrorAction SilentlyContinue
                if ($hours -gt 0) {
                    Register-JitRevocationTask -RuleId $Rule.id -PrincipalGroup $Rule.principal_group -TargetGroup $targetGroup -Hours $hours
                }
            } else {
                Remove-ADGroupMember -Identity $targetGroup -Members $Rule.principal_group -Confirm:$false -ErrorAction SilentlyContinue
                $taskName = "ADForge-JIT-Revoke-$($Rule.id)"
                if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
                    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
                }
            }
        }
        $jitSuffix = if ($hours -gt 0) { " (JIT ${hours}h)" } else { "" }
        Write-PermAudit -Action $stateLabel -RuleId $Rule.id -Detail "$($Rule.principal_group) -> $($Rule.target)$jitSuffix"
        if ($Rule.category -eq "JIT Elevation") {
            $auditAction = if ($TargetEnabled) { "jit_privilege_grant" } else { "jit_privilege_revoke" }
            $evtId = if ($TargetEnabled) { 1030 } else { 1031 }
            Write-ADForgeAudit -Action $auditAction -Target $Rule.target -Details "Rule $($Rule.id): $($Rule.principal_group)$jitSuffix" -Status "SUCCESS" -RepoRoot $RepoRoot -EventId $evtId | Out-Null
        } else {
            $auditAction = if ($TargetEnabled) { "permission_enable" } else { "permission_disable" }
            Write-ADForgeAudit -Action $auditAction -Target $Rule.target -Details "Rule $($Rule.id): $($Rule.principal_group)" -Status "SUCCESS" -RepoRoot $RepoRoot -EventId 1032 | Out-Null
        }
    }
}

function Invoke-ADForgePermissionsMain {
    if (-not (Test-Path $BlueprintPath)) {
        throw "Blueprint not found at '$BlueprintPath'."
    }
    $Blueprint = Get-Content -Path $BlueprintPath -Raw | ConvertFrom-Json

    if ($List) {
        $Blueprint.permissions | Select-Object id, category, risk_level, enabled, jit_hours, principal_group, target
        return
    }

    $null = Export-AclSnapshot -Blueprint $Blueprint

    if ($Enable) {
        $rule = $Blueprint.permissions | Where-Object { $_.id -eq $Enable } | Select-Object -First 1
        if (-not $rule) { throw "Permission rule '$Enable' not found in blueprint." }
        $rule.enabled = $true
        Set-PermissionRule -Rule $rule -TargetEnabled $true -OverrideJitHours $JitHours
        $Blueprint | ConvertTo-Json -Depth 10 | Set-Content -Path $BlueprintPath -Encoding UTF8
        return
    }

    if ($Disable) {
        $rule = $Blueprint.permissions | Where-Object { $_.id -eq $Disable } | Select-Object -First 1
        if (-not $rule) { throw "Permission rule '$Disable' not found in blueprint." }
        $rule.enabled = $false
        Set-PermissionRule -Rule $rule -TargetEnabled $false -OverrideJitHours 0
        $Blueprint | ConvertTo-Json -Depth 10 | Set-Content -Path $BlueprintPath -Encoding UTF8
        return
    }

    if ($Sync) {
        foreach ($rule in $Blueprint.permissions) {
            Set-PermissionRule -Rule $rule -TargetEnabled ([bool]$rule.enabled) -OverrideJitHours 0
        }
    }
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-ADForgePermissionsMain
}
