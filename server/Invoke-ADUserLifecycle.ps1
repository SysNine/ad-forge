# Onboards (groups + V: home drive) or offboards (disable, scramble password, strip groups, move to OU=_Disabled_Users) AD users.
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("Onboard", "Offboard")]
    [string]$Action = "Onboard",

    [Parameter(Mandatory = $false)]
    [string]$Username = "",

    [string]$DisplayName = "",
    [string]$Department = "Engineering",
    [ValidateSet("tier0_admin", "tier1_server_ops", "tier2_helpdesk", "standard_staff")]
    [string]$Role = "standard_staff",

    [string]$BlueprintPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "exports\domain-blueprint.json"),
    [string]$RepoRootOverride = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = if ($RepoRootOverride) { $RepoRootOverride } else { Split-Path -Parent $PSScriptRoot }
$LogsDir  = Join-Path $RepoRoot "logs"
$AuditLog = Join-Path $LogsDir "permissions-audit.log"

$AuditHelperPath = Join-Path $PSScriptRoot "Write-ADForgeAudit.ps1"
if (Test-Path $AuditHelperPath) { . $AuditHelperPath }

function Write-LifecycleAudit {
    param([string]$Verb, [string]$Message)
    if (-not (Test-Path $LogsDir)) { New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null }
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $line = "[$ts] LIFE  user      $Verb  $Message"
    Add-Content -Path $AuditLog -Value $line -Encoding UTF8
    Write-Output $line
}

function New-LifecycleSecurePassword {
    param([int]$Length = 24)
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*-_=+"
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] $Length
    $rng.GetBytes($bytes)
    $secure = New-Object System.Security.SecureString
    foreach ($b in $bytes) { $secure.AppendChar($chars[$b % $chars.Length]) }
    $secure.MakeReadOnly()
    return $secure
}

function Invoke-ADUserLifecycleMain {
    if ($Username -notmatch "^[A-Za-z0-9._-]{1,64}$") {
        throw "Security validation failed: invalid Username '$Username'."
    }
    if (-not (Test-Path $BlueprintPath)) {
        throw "Blueprint not found at '$BlueprintPath'."
    }

    $Blueprint = Get-Content -Path $BlueprintPath -Raw | ConvertFrom-Json
    $domain = Get-ADDomain
    $dn = $domain.DistinguishedName
    $fqdn = [string]$Blueprint.network.domain_fqdn
    $dcHost = [string]$Blueprint.network.dc_hostname
    $homeDrive = [string]$Blueprint.storage.home_drive_letter
    $tier0Group = [string]$Blueprint.top_admin.tier0_group_name

    if ($Action -eq "Onboard") {
        if ($Department -notmatch "^[A-Za-z0-9._\-\s]{1,64}$") {
            throw "Security validation failed: invalid Department '$Department'."
        }
        $disp = if ($DisplayName) { $DisplayName } else { $Username }
        $targetOu = switch ($Role) {
            "tier0_admin"      { "OU=_Tier0,$dn" }
            "tier1_server_ops" { "OU=_Tier1,$dn" }
            "tier2_helpdesk"   { "OU=_Tier2,$dn" }
            default            { "OU=$Department,OU=Departments,$dn" }
        }

        $existing = Get-ADUser -Identity $Username -ErrorAction SilentlyContinue
        if (-not $existing) {
            $pwSecure = New-LifecycleSecurePassword -Length 20
            if ($PSCmdlet.ShouldProcess($Username, "Create AD user in $targetOu")) {
                New-ADUser -Name $disp -SamAccountName $Username `
                    -UserPrincipalName "$Username@$fqdn" `
                    -Path $targetOu `
                    -AccountPassword $pwSecure `
                    -Enabled $true -ChangePasswordAtLogon $true | Out-Null
            }
        }

        $groupsToAdd = New-Object System.Collections.Generic.List[string]
        switch ($Role) {
            "tier0_admin"      { $groupsToAdd.Add($tier0Group) }
            "tier1_server_ops" { $groupsToAdd.Add("GRP-Tier1-ServerOps") }
            "tier2_helpdesk"   { $groupsToAdd.Add("GRP-Tier2-Helpdesk") }
        }
        if ($Department) { $groupsToAdd.Add("GRP-Dept-$Department") }

        foreach ($grp in $groupsToAdd) {
            if (Get-ADGroup -Identity $grp -ErrorAction SilentlyContinue) {
                Add-ADGroupMember -Identity $grp -Members $Username
            }
        }

        $homeDir = "\\$dcHost\Homes\$Username"
        Set-ADUser -Identity $Username -HomeDrive $homeDrive -HomeDirectory $homeDir
        Write-LifecycleAudit "ONBOARD " "$Username -> $targetOu (Groups: $($groupsToAdd -join ', '), Home: $homeDrive -> $homeDir)"
        Write-ADForgeAudit -Action "ou_user_provision" -Target $Username -Details "Onboarded to $targetOu (Groups: $($groupsToAdd -join ', '), Home: $homeDrive)" -Status "SUCCESS" -RepoRoot $RepoRoot -EventId 1011 | Out-Null
        return
    }

    if ($Action -eq "Offboard") {
        $userObj = Get-ADUser -Identity $Username -Properties MemberOf -ErrorAction Stop
        $disabledOu = "OU=_Disabled_Users,$dn"
        if (-not (Get-ADOrganizationalUnit -LDAPFilter "(ou=_Disabled_Users)" -SearchBase $dn -SearchScope OneLevel -ErrorAction SilentlyContinue)) {
            New-ADOrganizationalUnit -Name "_Disabled_Users" -Path $dn -ProtectedFromAccidentalDeletion $true | Out-Null
        }

        if ($PSCmdlet.ShouldProcess($Username, "Disable, scramble password, strip groups, and move to $disabledOu")) {
            Disable-ADAccount -Identity $Username
            $scrambled = New-LifecycleSecurePassword -Length 32
            Set-ADUser -Identity $Username -AccountPassword $scrambled -Description "Offboarded $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd'))"

            $memberGroups = @()
            if ($userObj.PSObject.Properties["MemberOf"] -and $userObj.MemberOf) {
                $memberGroups = @($userObj.MemberOf)
            }
            foreach ($grp in $memberGroups) {
                if ($grp -ne "Domain Users") {
                    Remove-ADGroupMember -Identity $grp -Members $Username -Confirm:$false
                }
            }

            Move-ADObject -Identity $userObj.DistinguishedName -TargetPath $disabledOu
            Write-LifecycleAudit "OFFBOARD" "$Username disabled, password scrambled, $($memberGroups.Count) group(s) stripped, moved to $disabledOu"
            Write-ADForgeAudit -Action "ou_user_provision" -Target $Username -Details "Offboarded: disabled, password scrambled, $($memberGroups.Count) group(s) stripped, moved to $disabledOu" -Status "SUCCESS" -RepoRoot $RepoRoot -EventId 1012 | Out-Null
        }
    }
}

if ($MyInvocation.InvocationName -ne ".") {
    Invoke-ADUserLifecycleMain
}
