# Structured JSONL audit logger (logs/audit.jsonl) with best-effort Windows Event Log hook.
Set-StrictMode -Version Latest

function Get-ADForgeAuditActor {
    if (Get-Command Get-ADForgeCurrentUser -ErrorAction SilentlyContinue) {
        $u = Get-ADForgeCurrentUser
        if ($u) { return [string]$u }
    }
    if ($env:USERNAME) { return [string]$env:USERNAME }
    if ($env:USER)     { return [string]$env:USER }
    return "SYSTEM"
}

function Write-ADForgeEventLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet("SUCCESS", "FAILURE")][string]$Status = "SUCCESS",
        [int]$EventId = 1000
    )

    # Skips cleanly on Linux/macOS CI where Write-EventLog does not exist unless mocked in Pester
    if (-not (Get-Command Write-EventLog -ErrorAction SilentlyContinue)) {
        return
    }

    $entryType = if ($Status -eq "FAILURE") { "Warning" } else { "Information" }
    if ($env:OS -eq "Windows_NT") {
        $sourceExists = $false
        try {
            $sourceExists = [System.Diagnostics.EventLog]::SourceExists("AD-Forge")
        } catch {
            $sourceExists = $false
        }
        if (-not $sourceExists -and (Get-Command New-EventLog -ErrorAction SilentlyContinue)) {
            try {
                New-EventLog -LogName Application -Source "AD-Forge" -ErrorAction SilentlyContinue
            } catch {
                Write-Verbose "Windows Event Log source creation skipped: $($_.Exception.Message)"
            }
        }
    }
    try {
        Write-EventLog -LogName Application -Source "AD-Forge" -EventId $EventId -EntryType $entryType -Message $Message -ErrorAction SilentlyContinue
    } catch {
        Write-Verbose "Windows Event Log write skipped: $($_.Exception.Message)"
    }
}

function Write-ADForgeAudit {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Action,
        [Parameter(Mandatory = $true)][string]$Target,
        [string]$Details = "",
        [ValidateSet("SUCCESS", "FAILURE")][string]$Status = "SUCCESS",
        [string]$Actor = "",
        [string]$RepoRoot = "",
        [int]$EventId = 1000
    )

    $root = if ($RepoRoot) { $RepoRoot } else { Split-Path -Parent $PSScriptRoot }
    $logsDir = Join-Path $root "logs"
    if (-not (Test-Path $logsDir)) {
        New-Item -ItemType Directory -Path $logsDir -Force | Out-Null
    }

    $resolvedActor = if ($Actor) { $Actor } else { Get-ADForgeAuditActor }
    $record = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        actor     = $resolvedActor
        action    = $Action
        target    = $Target
        details   = $Details
        status    = $Status
    }

    $jsonLine = $record | ConvertTo-Json -Compress
    $jsonlPath = Join-Path $logsDir "audit.jsonl"
    Add-Content -Path $jsonlPath -Value $jsonLine -Encoding UTF8

    Write-ADForgeEventLog -Message $jsonLine -Status $Status -EventId $EventId
    return $record
}
