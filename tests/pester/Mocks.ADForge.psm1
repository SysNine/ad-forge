# In-memory AD and Windows Server 2022 cmdlet mocks for running Pester tests off-Windows.
# Uses .ToArray() on generic List[object] collections to avoid PowerShell 7.7 DLR array-coercion errors.

Set-StrictMode -Version Latest

$script:State = $null

function Reset-ADForgeMockState {
    [CmdletBinding()]
    param(
        [string]$DomainFqdn = "corp.local",
        [int]$DomainRole = 3,
        [bool]$IsElevated = $true,
        [string]$CurrentUser = "Administrator"
    )
    $dn = ($DomainFqdn.Split(".") | ForEach-Object { "DC=$_" }) -join ","
    $script:State = [ordered]@{
        DomainFqdn             = $DomainFqdn
        DistinguishedName      = $dn
        DomainRole             = $DomainRole
        PartOfDomain           = ($DomainRole -ge 1)
        IsElevated             = $IsElevated
        CurrentUser            = $CurrentUser
        OSCaption              = "Microsoft Windows Server 2022 Datacenter"
        TotalRamKB             = 8388608
        FreeDiskGB             = 50.0
        InstalledFeatures      = New-Object System.Collections.Generic.List[string]
        ForestPromoted         = ($DomainRole -ge 4)
        ThrowOnForestPromote   = $false
        RebootCount            = 0
        OUs                    = @{}
        Users                  = @{}
        Groups                 = @{
            "Protected Users" = [ordered]@{ Name = "Protected Users"; Path = "CN=Users,$dn"; Members = (New-Object System.Collections.Generic.List[string]) }
            "Domain Admins"   = [ordered]@{ Name = "Domain Admins";   Path = "CN=Users,$dn"; Members = (New-Object System.Collections.Generic.List[string]) }
            "Administrators"  = [ordered]@{ Name = "Administrators";  Path = "CN=Builtin,$dn"; Members = (New-Object System.Collections.Generic.List[string]) }
        }
        GPOs                   = @{}
        GPLinks                = New-Object System.Collections.Generic.List[object]
        GPRegistryValues       = New-Object System.Collections.Generic.List[object]
        GPOBackups             = New-Object System.Collections.Generic.List[string]
        GPORestores            = New-Object System.Collections.Generic.List[string]
        FineGrainedPolicies    = @{}
        LapsSchemaUpdated      = $false
        DnsForwarders          = New-Object System.Collections.Generic.List[string]
        DnsZones               = New-Object System.Collections.Generic.List[string]
        DhcpAuthorizedDCs      = New-Object System.Collections.Generic.List[string]
        DhcpScopes             = @{}
        SmbShares              = @{}
        SmbServerConfig        = [ordered]@{ EnableSMB1Protocol = $true; RequireSecuritySignature = $false; EnableSecuritySignature = $false }
        SmbClientConfig        = [ordered]@{ RequireSecuritySignature = $false; EnableSecuritySignature = $false }
        Registry               = @{}
        Services               = @{ "Spooler" = [ordered]@{ Name = "Spooler"; Status = "Running"; StartType = "Automatic" } }
        FirewallProfiles       = @{
            Domain  = [ordered]@{ Name = "Domain";  Enabled = $false }
            Private = [ordered]@{ Name = "Private"; Enabled = $false }
            Public  = [ordered]@{ Name = "Public";  Enabled = $false }
        }
        AuditSubcategories     = New-Object System.Collections.Generic.List[string]
        LockedDirectories      = @{}
        SignedScripts          = $false
        ScheduledTasks         = @{}
        DomainControllers      = New-Object System.Collections.Generic.List[object]
        ReplicationPartners    = New-Object System.Collections.Generic.List[object]
        ReplicationFailures    = New-Object System.Collections.Generic.List[object]
        NetAdapters            = @(
            [pscustomobject]@{ Name = "Ethernet0"; ifIndex = 12; Status = "Up"; HardwareInterface = $true }
        )
        NetIPAddresses         = New-Object System.Collections.Generic.List[object]
        ClientDnsServers       = @()
        ClientJoinedDomain     = ""
        ClientJoinedOu         = ""
        ClientLapsReady        = $true
        ClientSecureChannel    = $true
        ClientGpUpdated        = $false
        UnreachablePorts       = @()
        EventLogEntries        = New-Object System.Collections.Generic.List[object]
    }
    $script:State.Groups["Domain Admins"].Members.Add("Administrator")
}

function Get-ADForgeMockState {
    [CmdletBinding()]
    param()
    return $script:State
}

function Test-ADForgeIsElevated { [CmdletBinding()] param() return [bool]$script:State.IsElevated }
function Test-ReplicaIsElevated { [CmdletBinding()] param() return [bool]$script:State.IsElevated }
function Test-ClientIsElevated  { [CmdletBinding()] param() return [bool]$script:State.IsElevated }
function Test-UnjoinIsElevated  { [CmdletBinding()] param() return [bool]$script:State.IsElevated }
function Get-ADForgeCurrentUser { [CmdletBinding()] param() return [string]$script:State.CurrentUser }
function Get-ADForgeFreeDiskSpaceGB { [CmdletBinding()] param() return [double]$script:State.FreeDiskGB }

function Set-ADForgeRegistryValue {
    [CmdletBinding()]
    param([string]$Path, [string]$Name, [object]$Value, [string]$Type = "DWord")
    $script:State.Registry["$Path\$Name"] = $Value
}
function Set-ReplicaRegistryValue {
    [CmdletBinding()]
    param([string]$Path, [string]$Name, [object]$Value, [string]$Type = "DWord")
    $script:State.Registry["$Path\$Name"] = $Value
}
function Set-ClientRegistryValue {
    [CmdletBinding()]
    param([string]$Path, [string]$Name, [object]$Value, [string]$Type = "DWord")
    $script:State.Registry["$Path\$Name"] = $Value
}
function Get-ADForgeRegistryValue {
    [CmdletBinding()]
    param([string]$Path, [string]$Name)
    $key = "$Path\$Name"
    if ($script:State.Registry.ContainsKey($key)) { return $script:State.Registry[$key] }
    return $null
}
function Get-ClientRegistryValue {
    [CmdletBinding()]
    param([string]$Path, [string]$Name)
    return Get-ADForgeRegistryValue -Path $Path -Name $Name
}
function Set-ADForgeAuditSubcategory {
    [CmdletBinding()]
    param([string]$Subcategory)
    if ($script:State.AuditSubcategories -notcontains $Subcategory) {
        $script:State.AuditSubcategories.Add($Subcategory)
    }
}
function Set-ADForgeDirectoryAcl {
    [CmdletBinding()]
    param([string]$Path, [string]$Tier0Group)
    $script:State.LockedDirectories[$Path] = @("NT AUTHORITY\SYSTEM", "BUILTIN\Administrators", $Tier0Group)
}
function Invoke-ADForgeScriptSigning {
    [CmdletBinding()]
    param([string]$RootPath)
    $script:State.SignedScripts = $true
}
function Test-ADForgeSecretsAclLocked {
    [CmdletBinding()]
    param([string]$SecretsPath)
    return $script:State.LockedDirectories.ContainsKey($SecretsPath)
}
function Invoke-ClientGpUpdate { [CmdletBinding()] param() $script:State.ClientGpUpdated = $true }
function Test-ClientLapsReady  { [CmdletBinding()] param() return [bool]$script:State.ClientLapsReady }
function Remove-ClientMappedDrive { [CmdletBinding()] param([string]$DriveLetter) }

function Get-CimInstance {
    [CmdletBinding()]
    param([string]$ClassName)
    if ($ClassName -eq "Win32_ComputerSystem") {
        return [pscustomobject]@{
            DomainRole   = $script:State.DomainRole
            PartOfDomain = $script:State.PartOfDomain
            Domain       = if ($script:State.ClientJoinedDomain) { $script:State.ClientJoinedDomain } else { $script:State.DomainFqdn }
            Workgroup    = "WORKGROUP"
        }
    }
    if ($ClassName -eq "Win32_OperatingSystem") {
        return [pscustomobject]@{
            Caption                = $script:State.OSCaption
            TotalVisibleMemorySize = $script:State.TotalRamKB
        }
    }
    return $null
}

function Get-WindowsFeature {
    [CmdletBinding()]
    param([string[]]$Name)
    return $Name | ForEach-Object {
        [pscustomobject]@{ Name = $_; Installed = ($script:State.InstalledFeatures -contains $_) }
    }
}

function Install-WindowsFeature {
    [CmdletBinding()]
    param([string[]]$Name, [switch]$IncludeManagementTools)
    foreach ($f in $Name) {
        if ($script:State.InstalledFeatures -notcontains $f) {
            $script:State.InstalledFeatures.Add($f)
        }
    }
    return [pscustomobject]@{ Success = $true; RestartNeeded = "No" }
}

function Install-ADDSForest {
    [CmdletBinding()]
    param(
        [string]$DomainName,
        [string]$DomainNetbiosName,
        [System.Security.SecureString]$SafeModeAdministratorPassword,
        [bool]$InstallDns = $true,
        [bool]$NoRebootOnCompletion = $true,
        [bool]$Force = $true
    )
    if ($script:State.ThrowOnForestPromote) {
        throw "Simulated ADDS Forest Promotion failure (fault injection)"
    }
    $script:State.DomainFqdn = $DomainName
    $script:State.DistinguishedName = ($DomainName.Split(".") | ForEach-Object { "DC=$_" }) -join ","
    $script:State.DomainRole = 5
    $script:State.PartOfDomain = $true
    $script:State.ForestPromoted = $true
    $script:State.DomainControllers.Add([pscustomobject]@{
        HostName             = "DC01.$DomainName"
        IPv4Address          = "192.168.10.10"
        IsGlobalCatalog      = $true
        Site                 = "Default-First-Site-Name"
        OperationMasterRoles = @("PDCEmulator", "RIDMaster", "InfrastructureMaster", "SchemaMaster", "DomainNamingMaster")
    })
}

function Install-ADDSDomainController {
    [CmdletBinding()]
    param(
        [string]$DomainName,
        [pscredential]$Credential,
        [System.Security.SecureString]$SafeModeAdministratorPassword,
        [bool]$InstallDns = $true,
        [bool]$NoGlobalCatalog = $false,
        [bool]$CreateDnsDelegation = $false,
        [bool]$NoRebootOnCompletion = $true,
        [bool]$Force = $true
    )
    $script:State.DomainRole = 4
    $script:State.DomainControllers.Add([pscustomobject]@{
        HostName             = "DC02.$DomainName"
        IPv4Address          = "192.168.10.11"
        IsGlobalCatalog      = (-not $NoGlobalCatalog)
        Site                 = "Default-First-Site-Name"
        OperationMasterRoles = @()
    })
    $script:State.ReplicationPartners.Add([pscustomobject]@{
        Server                 = "DC02"
        Partner                = "CN=NTDS Settings,CN=DC01,CN=Servers,CN=Default-First-Site-Name"
        Partition              = $script:State.DistinguishedName
        LastReplicationSuccess = (Get-Date).ToUniversalTime()
        LastReplicationResult  = 0
    })
}

function Restart-Computer {
    [CmdletBinding()]
    param([switch]$Force)
    $script:State.RebootCount += 1
}

function Get-ADDomain {
    [CmdletBinding()]
    param()
    return [pscustomobject]@{
        DNSRoot                   = $script:State.DomainFqdn
        DistinguishedName         = $script:State.DistinguishedName
        DomainControllersContainer = "OU=Domain Controllers,$($script:State.DistinguishedName)"
    }
}

function Get-ADDomainController {
    [CmdletBinding()]
    param([string]$Identity, [string]$Filter)
    return $script:State.DomainControllers.ToArray()
}

function Get-ADOrganizationalUnit {
    [CmdletBinding()]
    param([string]$LDAPFilter, [string]$SearchBase, [string]$SearchScope)
    if ($LDAPFilter -match "\(ou=([^)]+)\)") {
        $name = $Matches[1]
        $dn = "OU=$name,$SearchBase"
        if ($script:State.OUs.ContainsKey($dn)) { return $script:State.OUs[$dn] }
    }
    return $null
}

function New-ADOrganizationalUnit {
    [CmdletBinding()]
    param([string]$Name, [string]$Path, [bool]$ProtectedFromAccidentalDeletion = $true)
    $dn = "OU=$Name,$Path"
    if ($script:State.OUs.ContainsKey($dn)) {
        throw "OU '$dn' already exists!"
    }
    $obj = [pscustomobject]@{ Name = $Name; DistinguishedName = $dn; Protected = $ProtectedFromAccidentalDeletion }
    $script:State.OUs[$dn] = $obj
    return $obj
}

function Get-ADGroup {
    [CmdletBinding()]
    param([string]$Identity, [string]$LDAPFilter)
    $name = $Identity
    if (-not $name -and $LDAPFilter -match "\(sAMAccountName=([^)]+)\)") {
        $name = $Matches[1]
    }
    if ($name -and $script:State.Groups.ContainsKey($name)) {
        return [pscustomobject]$script:State.Groups[$name]
    }
    return $null
}

function New-ADGroup {
    [CmdletBinding()]
    param([string]$Name, [string]$GroupScope, [string]$GroupCategory, [string]$Path)
    if ($script:State.Groups.ContainsKey($Name)) {
        throw "Group '$Name' already exists!"
    }
    $script:State.Groups[$Name] = [ordered]@{
        Name    = $Name
        Path    = $Path
        Scope   = $GroupScope
        Members = (New-Object System.Collections.Generic.List[string])
    }
    return [pscustomobject]$script:State.Groups[$Name]
}

function Get-ADGroupMember {
    [CmdletBinding()]
    param([string]$Identity, [switch]$Recursive)
    if (-not $script:State.Groups.ContainsKey($Identity)) { return @() }
    return @($script:State.Groups[$Identity].Members | ForEach-Object {
        [pscustomobject]@{ SamAccountName = $_; Name = $_ }
    })
}

function Add-ADGroupMember {
    [CmdletBinding()]
    param([string]$Identity, [string[]]$Members)
    if (-not $script:State.Groups.ContainsKey($Identity)) {
        throw "Group '$Identity' does not exist."
    }
    foreach ($m in $Members) {
        if ($script:State.Groups[$Identity].Members -notcontains $m) {
            $script:State.Groups[$Identity].Members.Add($m)
        }
        if ($script:State.Users.ContainsKey($m)) {
            if ($script:State.Users[$m].MemberOf -notcontains $Identity) {
                $script:State.Users[$m].MemberOf.Add($Identity)
            }
        }
    }
}

function Remove-ADGroupMember {
    [CmdletBinding()]
    param([string]$Identity, [string[]]$Members, [bool]$Confirm = $false)
    if (-not $script:State.Groups.ContainsKey($Identity)) { return }
    foreach ($m in $Members) {
        [void]$script:State.Groups[$Identity].Members.Remove($m)
        if ($script:State.Users.ContainsKey($m)) {
            [void]$script:State.Users[$m].MemberOf.Remove($Identity)
        }
    }
}

function Get-ADUser {
    [CmdletBinding()]
    param([string]$Identity, [string]$LDAPFilter, [string[]]$Properties)
    $sam = $Identity
    if (-not $sam -and $LDAPFilter -match "\(sAMAccountName=([^)]+)\)") {
        $sam = $Matches[1]
    }
    if ($sam -and $script:State.Users.ContainsKey($sam)) {
        return [pscustomobject]$script:State.Users[$sam]
    }
    return $null
}

function New-ADUser {
    [CmdletBinding()]
    param(
        [string]$Name,
        [string]$SamAccountName,
        [string]$UserPrincipalName,
        [string]$Path,
        [System.Security.SecureString]$AccountPassword,
        [bool]$Enabled = $true,
        [bool]$PasswordNeverExpires = $false,
        [bool]$ChangePasswordAtLogon = $false
    )
    if ($script:State.Users.ContainsKey($SamAccountName)) {
        throw "User '$SamAccountName' already exists!"
    }
    $script:State.Users[$SamAccountName] = [ordered]@{
        Name                  = $Name
        SamAccountName        = $SamAccountName
        UserPrincipalName     = $UserPrincipalName
        DistinguishedName     = "CN=$Name,$Path"
        Path                  = $Path
        Enabled               = $Enabled
        HomeDrive             = ""
        HomeDirectory         = ""
        Description           = ""
        PasswordSetCount      = 1
        MemberOf              = (New-Object System.Collections.Generic.List[string])
    }
    return [pscustomobject]$script:State.Users[$SamAccountName]
}

function Set-ADUser {
    [CmdletBinding()]
    param(
        [string]$Identity,
        [string]$HomeDrive,
        [string]$HomeDirectory,
        [System.Security.SecureString]$AccountPassword,
        [string]$Description
    )
    if (-not $script:State.Users.ContainsKey($Identity)) {
        throw "User '$Identity' not found."
    }
    $u = $script:State.Users[$Identity]
    if ($HomeDrive)          { $u.HomeDrive = $HomeDrive }
    if ($HomeDirectory)      { $u.HomeDirectory = $HomeDirectory }
    if ($AccountPassword)    { $u.PasswordSetCount += 1 }
    if ($Description)        { $u.Description = $Description }
}

function Disable-ADAccount {
    [CmdletBinding()]
    param([string]$Identity)
    if (-not $script:State.Users.ContainsKey($Identity)) { throw "User '$Identity' not found." }
    $script:State.Users[$Identity].Enabled = $false
}

function Move-ADObject {
    [CmdletBinding()]
    param([string]$Identity, [string]$TargetPath)
    foreach ($key in @($script:State.Users.Keys)) {
        $u = $script:State.Users[$key]
        if ($u.DistinguishedName -eq $Identity -or $key -eq $Identity) {
            $u.Path = $TargetPath
            $u.DistinguishedName = "CN=$($u.Name),$TargetPath"
            return
        }
    }
    throw "Object '$Identity' not found to move."
}

function Get-ADFineGrainedPasswordPolicy {
    [CmdletBinding()]
    param([string]$Identity)
    if ($script:State.FineGrainedPolicies.ContainsKey($Identity)) { return $script:State.FineGrainedPolicies[$Identity] }
    return $null
}

function New-ADFineGrainedPasswordPolicy {
    [CmdletBinding()]
    param(
        [string]$Name,
        [int]$Precedence,
        [int]$MinPasswordLength,
        [bool]$ComplexityEnabled,
        [int]$LockoutThreshold,
        [timespan]$LockoutDuration,
        [timespan]$LockoutObservationWindow,
        [int]$PasswordHistoryCount
    )
    $script:State.FineGrainedPolicies[$Name] = [ordered]@{
        Name = $Name; MinPasswordLength = $MinPasswordLength; Subjects = (New-Object System.Collections.Generic.List[string])
    }
}

function Add-ADFineGrainedPasswordPolicySubject {
    [CmdletBinding()]
    param([string]$Identity, [string[]]$Subjects)
    foreach ($s in $Subjects) { $script:State.FineGrainedPolicies[$Identity].Subjects.Add($s) }
}

function Get-ADReplicationPartnerMetadata {
    [CmdletBinding()]
    param([string]$Target, [string]$Scope)
    return $script:State.ReplicationPartners.ToArray()
}

function Get-ADReplicationFailure {
    [CmdletBinding()]
    param([string]$Target, [string]$Scope)
    return $script:State.ReplicationFailures.ToArray()
}

function Get-GPO {
    [CmdletBinding()]
    param([string]$Name)
    if ($script:State.GPOs.ContainsKey($Name)) { return $script:State.GPOs[$Name] }
    return $null
}

function New-GPO {
    [CmdletBinding()]
    param([string]$Name)
    $obj = [pscustomobject]@{ DisplayName = $Name; Id = [guid]::NewGuid().ToString() }
    $script:State.GPOs[$Name] = $obj
    return $obj
}

function New-GPLink {
    [CmdletBinding()]
    param([string]$Name, [string]$Target, [string]$LinkEnabled = "Yes")
    $script:State.GPLinks.Add([pscustomobject]@{ Name = $Name; Target = $Target; Enabled = $LinkEnabled })
}

function Set-GPRegistryValue {
    [CmdletBinding()]
    param([string]$Name, [string]$Key, [string]$ValueName, [string]$Type, [object]$Value)
    $script:State.GPRegistryValues.Add([pscustomobject]@{ GPO = $Name; Key = $Key; ValueName = $ValueName; Value = $Value })
}

function Backup-GPO {
    [CmdletBinding()]
    param([switch]$All, [string]$Path)
    $script:State.GPOBackups.Add($Path)
    return [pscustomobject]@{ BackupDirectory = $Path }
}

function Restore-GPO {
    [CmdletBinding()]
    param([switch]$All, [string]$Path)
    $script:State.GPORestores.Add($Path)
    return [pscustomobject]@{ RestoredFrom = $Path }
}

function Update-LapsADSchema {
    [CmdletBinding()]
    param([bool]$Confirm = $false)
    $script:State.LapsSchemaUpdated = $true
}

function Add-DnsServerForwarder {
    [CmdletBinding()]
    param([string]$IPAddress, [switch]$PassThru)
    if ($script:State.DnsForwarders -notcontains $IPAddress) { $script:State.DnsForwarders.Add($IPAddress) }
}

function Add-DnsServerPrimaryZone {
    [CmdletBinding()]
    param([string]$NetworkID, [string]$ReplicationScope)
    if ($script:State.DnsZones -notcontains $NetworkID) { $script:State.DnsZones.Add($NetworkID) }
}

function Add-DhcpServerInDC {
    [CmdletBinding()]
    param([string]$DnsName, [string]$IPAddress)
    if ($script:State.DhcpAuthorizedDCs -notcontains $DnsName) { $script:State.DhcpAuthorizedDCs.Add($DnsName) }
}

function Add-DhcpServerv4Scope {
    [CmdletBinding()]
    param([string]$Name, [string]$StartRange, [string]$EndRange, [string]$SubnetMask, [string]$State = "Active")
    $script:State.DhcpScopes[$Name] = [ordered]@{ Name = $Name; StartRange = $StartRange; EndRange = $EndRange; SubnetMask = $SubnetMask; State = $State }
}

function Get-SmbShare {
    [CmdletBinding()]
    param([string]$Name)
    if ($script:State.SmbShares.ContainsKey($Name)) { return [pscustomobject]$script:State.SmbShares[$Name] }
    return $null
}

function New-SmbShare {
    [CmdletBinding()]
    param([string]$Name, [string]$Path, [string]$FullAccess, [string]$FolderEnumerationMode = "AccessBased")
    $script:State.SmbShares[$Name] = [ordered]@{ Name = $Name; Path = $Path; FolderEnumerationMode = $FolderEnumerationMode }
    return [pscustomobject]$script:State.SmbShares[$Name]
}

function Get-SmbServerConfiguration { [CmdletBinding()] param() return [pscustomobject]$script:State.SmbServerConfig }
function Set-SmbServerConfiguration {
    [CmdletBinding()]
    param([nullable[bool]]$EnableSMB1Protocol, [nullable[bool]]$RequireSecuritySignature, [nullable[bool]]$EnableSecuritySignature, [switch]$Force)
    if ($null -ne $EnableSMB1Protocol)       { $script:State.SmbServerConfig.EnableSMB1Protocol = $EnableSMB1Protocol }
    if ($null -ne $RequireSecuritySignature) { $script:State.SmbServerConfig.RequireSecuritySignature = $RequireSecuritySignature }
    if ($null -ne $EnableSecuritySignature)  { $script:State.SmbServerConfig.EnableSecuritySignature = $EnableSecuritySignature }
}

function Get-SmbClientConfiguration { [CmdletBinding()] param() return [pscustomobject]$script:State.SmbClientConfig }
function Set-SmbClientConfiguration {
    [CmdletBinding()]
    param([nullable[bool]]$RequireSecuritySignature, [nullable[bool]]$EnableSecuritySignature, [switch]$Force)
    if ($null -ne $RequireSecuritySignature) { $script:State.SmbClientConfig.RequireSecuritySignature = $RequireSecuritySignature }
    if ($null -ne $EnableSecuritySignature)  { $script:State.SmbClientConfig.EnableSecuritySignature = $EnableSecuritySignature }
}

function Get-Service {
    [CmdletBinding()]
    param([string]$Name)
    if ($script:State.Services.ContainsKey($Name)) { return [pscustomobject]$script:State.Services[$Name] }
    return $null
}
function Stop-Service {
    [CmdletBinding()]
    param([string]$Name, [switch]$Force)
    if ($script:State.Services.ContainsKey($Name)) { $script:State.Services[$Name].Status = "Stopped" }
}
function Set-Service {
    [CmdletBinding()]
    param([string]$Name, [string]$StartupType)
    if ($script:State.Services.ContainsKey($Name)) { $script:State.Services[$Name].StartType = $StartupType }
}

function Get-NetFirewallProfile {
    [CmdletBinding()]
    param()
    return @($script:State.FirewallProfiles.Values | ForEach-Object { [pscustomobject]$_ })
}
function Set-NetFirewallProfile {
    [CmdletBinding()]
    param([string[]]$Profile, [bool]$Enabled)
    foreach ($p in $Profile) {
        if ($script:State.FirewallProfiles.ContainsKey($p)) { $script:State.FirewallProfiles[$p].Enabled = $Enabled }
    }
}

function New-ScheduledTaskAction    { [CmdletBinding()] param([string]$Execute, [string]$Argument) return [pscustomobject]@{ Execute = $Execute; Argument = $Argument } }
function New-ScheduledTaskTrigger   { [CmdletBinding()] param([switch]$AtStartup, [switch]$Once, [datetime]$At) return [pscustomobject]@{ AtStartup = [bool]$AtStartup; Once = [bool]$Once; At = $At } }
function New-ScheduledTaskPrincipal { [CmdletBinding()] param([string]$UserId, [string]$LogonType, [string]$RunLevel) return [pscustomobject]@{ UserId = $UserId; RunLevel = $RunLevel } }
function Get-ScheduledTask {
    [CmdletBinding()]
    param([string]$TaskName)
    if ($script:State.ScheduledTasks.ContainsKey($TaskName)) { return $script:State.ScheduledTasks[$TaskName] }
    return $null
}
function Register-ScheduledTask {
    [CmdletBinding()]
    param([string]$TaskName, [object]$Action, [object]$Trigger, [object]$Principal, [switch]$Force)
    $task = [pscustomobject]@{ TaskName = $TaskName; Action = $Action; Trigger = $Trigger; Principal = $Principal }
    $script:State.ScheduledTasks[$TaskName] = $task
    return $task
}
function Unregister-ScheduledTask {
    [CmdletBinding()]
    param([string]$TaskName, [bool]$Confirm = $false)
    if ($script:State.ScheduledTasks.ContainsKey($TaskName)) { $script:State.ScheduledTasks.Remove($TaskName) }
}

function Get-NetAdapter { [CmdletBinding()] param() return @($script:State.NetAdapters) }
function Get-NetIPAddress {
    [CmdletBinding()]
    param([int]$InterfaceIndex, [string]$AddressFamily)
    return $script:State.NetIPAddresses.ToArray()
}
function Remove-NetIPAddress { [CmdletBinding()] param([int]$InterfaceIndex, [string]$AddressFamily, [bool]$Confirm = $false) }
function New-NetIPAddress {
    [CmdletBinding()]
    param([int]$InterfaceIndex, [string]$IPAddress, [int]$PrefixLength, [string]$DefaultGateway)
    $obj = [pscustomobject]@{ InterfaceIndex = $InterfaceIndex; IPAddress = $IPAddress; PrefixLength = $PrefixLength; DefaultGateway = $DefaultGateway }
    $script:State.NetIPAddresses.Add($obj)
    return $obj
}
function Set-DnsClientServerAddress {
    [CmdletBinding()]
    param([int]$InterfaceIndex, [string[]]$ServerAddresses, [switch]$ResetServerAddresses)
    if ($ResetServerAddresses) {
        $script:State.ClientDnsServers = @()
    } else {
        $script:State.ClientDnsServers = @($ServerAddresses)
    }
}
function Clear-DnsClientCache {[CmdletBinding()] param()  }
function Test-NetConnection {
    [CmdletBinding()]
    param([string]$ComputerName, [int]$Port)
    $ok = ($script:State.UnreachablePorts -notcontains "${ComputerName}:${Port}")
    return [pscustomobject]@{ ComputerName = $ComputerName; RemotePort = $Port; TcpTestSucceeded = $ok }
}
function Resolve-DnsName {
    [CmdletBinding()]
    param([string]$Name, [string]$Type, [string]$Server)
    return @([pscustomobject]@{ Name = $Name; NameTarget = "DC01.$($script:State.DomainFqdn)" })
}
function Get-Credential {
    [CmdletBinding()]
    param([string]$Message)
    $sec = New-Object System.Security.SecureString
    foreach ($c in "MockPass!234".ToCharArray()) { $sec.AppendChar($c) }
    $sec.MakeReadOnly()
    return New-Object System.Management.Automation.PSCredential("CORP\adforge-admin", $sec)
}
function Add-Computer {
    [CmdletBinding()]
    param([string]$DomainName, [pscredential]$Credential, [string]$OUPath, [switch]$Force)
    $script:State.PartOfDomain = $true
    $script:State.ClientJoinedDomain = $DomainName
    $script:State.ClientJoinedOu = $OUPath
}
function Remove-Computer {
    [CmdletBinding()]
    param([pscredential]$UnjoinDomainCredential, [string]$WorkgroupName, [switch]$PassThru, [switch]$Force)
    $script:State.PartOfDomain = $false
    $script:State.ClientJoinedDomain = ""
    $script:State.ClientJoinedOu = ""
    return [pscustomobject]@{ HasSucceeded = $true }
}
function Test-ComputerSecureChannel { [CmdletBinding()] param() return [bool]$script:State.ClientSecureChannel }
function Test-Connection { [CmdletBinding()] param([string]$ComputerName, [int]$Count, [switch]$Quiet) return $false }
function Write-EventLog {
    [CmdletBinding()]
    param([string]$LogName, [string]$Source, [int]$EventId, [string]$EntryType, [string]$Message)
    $script:State.EventLogEntries.Add([pscustomobject]@{
        LogName   = $LogName
        Source    = $Source
        EventId   = $EventId
        EntryType = $EntryType
        Message   = $Message
    })
}

Export-ModuleMember -Function *
