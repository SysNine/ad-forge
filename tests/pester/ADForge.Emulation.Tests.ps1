#Requires -Modules Pester

BeforeAll {
    $script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    Import-Module (Join-Path $PSScriptRoot "Mocks.ADForge.psm1") -Force -Global

    function New-TestBlueprintFile {
        param(
            [string]$WorkDir,
            [bool]$EnableSecondaryDc = $true,
            [bool]$EnableDhcp = $true,
            [bool]$AuditFirstMode = $true
        )
        $bp = [ordered]@{
            schema_version    = "1.1.0"
            generated_at      = "2026-12-12T12:00:00Z"
            generated_by      = "SysNine/ad-forge"
            scenario          = "homelab"
            audit_first_mode  = $AuditFirstMode
            top_admin         = [ordered]@{
                username         = "adforge-admin"
                display_name     = "AD-Forge Tier-0 Admin"
                tier0_group_name = "GRP-Tier0-ADForgeAdmins"
                breakglass_admin = $true
            }
            network           = [ordered]@{
                domain_fqdn           = "corp.local"
                netbios_name          = "CORP"
                dc_hostname           = "DC01"
                static_ip             = "192.168.10.10"
                subnet_mask           = "255.255.255.0"
                gateway               = "192.168.10.1"
                reverse_dns_zone      = $true
                dns_forwarders        = @("1.1.1.1", "9.9.9.9")
                enable_secondary_dc   = $EnableSecondaryDc
                secondary_dc_hostname = "DC02"
                secondary_dc_ip       = "192.168.10.11"
                enable_dhcp           = $EnableDhcp
                dhcp_scope            = [ordered]@{
                    name        = "Corp-LAN"
                    start_range = "192.168.10.100"
                    end_range   = "192.168.10.200"
                }
            }
            organization      = [ordered]@{
                departments = @("Infrastructure", "Security", "Engineering")
                users       = @(
                    [ordered]@{ username = "ops-01"; display_name = "Ops 01"; department = "Infrastructure"; role = "tier1_server_ops" },
                    [ordered]@{ username = "hd-01";  display_name = "HD 01";  department = "Security";       role = "tier2_helpdesk" },
                    [ordered]@{ username = "eng-01"; display_name = "Eng 01"; department = "Engineering";    role = "standard_staff" }
                )
            }
            storage           = [ordered]@{
                home_drive_letter        = "V:"
                home_share_root          = "C:\Shares\Homes"
                dept_drive_letter        = "S:"
                dept_share_root          = "C:\Shares\Departments"
                access_based_enumeration = $true
                windows_laps             = $true
                bitlocker_ad_backup      = $true
            }
            permissions       = @(
                [ordered]@{
                    id                   = "perm-helpdesk-pwd-reset"
                    name                 = "Tier-2 Helpdesk Reset"
                    category             = "OU Delegation"
                    principal_group      = "GRP-Tier2-Helpdesk"
                    target               = "OU=Departments,DC=corp,DC=local"
                    access_level         = "Reset Password"
                    risk_level           = "low"
                    enabled              = $true
                    jit_hours            = $null
                    plain_english_impact = "Helpdesk password reset"
                },
                [ordered]@{
                    id                   = "perm-jit-domain-admin"
                    name                 = "JIT Domain Admin"
                    category             = "JIT Elevation"
                    principal_group      = "GRP-Tier0-ADForgeAdmins"
                    target               = "CN=Domain Admins,CN=Users,DC=corp,DC=local"
                    access_level         = "Time-Bound Domain Admin"
                    risk_level           = "high"
                    enabled              = $false
                    jit_hours            = 2
                    plain_english_impact = "JIT Domain Admin elevation"
                }
            )
            hardening_profile = "maximum_hardened"
            password_policy   = [ordered]@{
                admin_min_length     = 18
                staff_min_length     = 14
                lockout_threshold    = 5
                lockout_duration_min = 30
            }
            hardening         = [ordered]@{
                disable_smbv1                        = $true
                enforce_smb_signing                  = $true
                disable_llmnr_netbios_mdns           = $true
                lsa_protection_wdigest_off           = $true
                protected_users_and_aes256_kerberos  = $true
                ldap_signing_and_channel_binding     = $true
                restrict_anonymous_ldap              = $true
                disable_dc_print_spooler             = $true
                fine_grained_password_policies       = $true
                powershell_script_block_logging      = $true
                windows_firewall_lockdown            = $true
                advanced_audit_policy_and_sysmon     = $true
                host_execution_lockdown              = $true
            }
        }
        $bpPath = Join-Path $WorkDir "domain-blueprint.json"
        $bp | ConvertTo-Json -Depth 10 | Set-Content -Path $bpPath -Encoding UTF8
        return $bpPath
    }
}

Describe "AD-Forge Full In-Memory Emulation & Stress Suite" {

    It "Scenario 1: Stage 1 -> Simulated Reboot -> Stage 2 Full Build (Start-ADForge.ps1)" {
        $workDir = Join-Path $TestDrive "sc1"
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        $bpPath = New-TestBlueprintFile -WorkDir $workDir -EnableDhcp $true -AuditFirstMode $true

        Reset-ADForgeMockState -DomainFqdn "corp.local" -DomainRole 3 -IsElevated $true -CurrentUser "Administrator"

        & (Join-Path $script:RepoRoot "server/Start-ADForge.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir
        $st = Get-ADForgeMockState

        $st.ForestPromoted | Should -BeTrue
        $st.RebootCount | Should -Be 1
        $st.ScheduledTasks.ContainsKey("ADForge-Resume") | Should -BeTrue
        Test-Path (Join-Path $workDir "secrets/dsrm-recovery.txt") | Should -BeTrue
        $prog1 = Get-Content (Join-Path $workDir "state/progress.json") -Raw | ConvertFrom-Json
        $prog1.stage | Should -Be "Stage2_ConfigureDomain"

        & (Join-Path $script:RepoRoot "server/Start-ADForge.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir -Resume -SignScripts

        $st.OUs.ContainsKey("OU=_Tier0,DC=corp,DC=local") | Should -BeTrue
        $st.OUs.ContainsKey("OU=_Tier1,DC=corp,DC=local") | Should -BeTrue
        $st.OUs.ContainsKey("OU=_Tier2,DC=corp,DC=local") | Should -BeTrue
        $st.OUs.ContainsKey("OU=Engineering,OU=Departments,DC=corp,DC=local") | Should -BeTrue
        $st.Groups.ContainsKey("GRP-Tier0-ADForgeAdmins") | Should -BeTrue
        $st.Users.ContainsKey("adforge-admin") | Should -BeTrue
        $st.Users.ContainsKey("BreakGlass-Admin") | Should -BeTrue
        $st.Users.ContainsKey("eng-01") | Should -BeTrue
        $st.DhcpScopes.ContainsKey("Corp-LAN") | Should -BeTrue
        $st.SmbShares["Departments"].FolderEnumerationMode | Should -Be "AccessBased"
        $st.GPOs.ContainsKey("ADForge-Security-Baseline") | Should -BeTrue
        $st.LapsSchemaUpdated | Should -BeTrue
        $st.SignedScripts | Should -BeTrue
        $st.Services["Spooler"].StartType | Should -Be "Disabled"
        $st.ScheduledTasks.ContainsKey("ADForge-Resume") | Should -BeFalse
        Test-Path (Join-Path $workDir "secrets/initial-credentials.csv") | Should -BeTrue
        Test-Path (Join-Path $workDir "secrets/break-glass.txt") | Should -BeTrue

        $prog2 = Get-Content (Join-Path $workDir "state/progress.json") -Raw | ConvertFrom-Json
        $prog2.stage | Should -Be "Completed"

        $auditPath = Join-Path $workDir "logs/audit.jsonl"
        Test-Path $auditPath | Should -BeTrue
        $rawAuditLines = @(Get-Content $auditPath | Where-Object { $_.Trim() })
        $entries = @($rawAuditLines | ForEach-Object { $_ | ConvertFrom-Json })
        $entries.Count | Should -BeGreaterOrEqual 3
        foreach ($rawLine in $rawAuditLines) {
            $rawLine | Should -Match '"timestamp":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"'
        }
        foreach ($e in $entries) {
            $e.timestamp | Should -Not -BeNullOrEmpty
            $e.actor | Should -Not -BeNullOrEmpty
            $e.action | Should -Not -BeNullOrEmpty
            $e.target | Should -Not -BeNullOrEmpty
            $e.status | Should -BeIn @("SUCCESS", "FAILURE")
        }
        ($entries | Select-Object -ExpandProperty action) | Should -Contain "ad_domain_init"
        ($entries | Select-Object -ExpandProperty action) | Should -Contain "ou_user_provision"
        ($entries | Select-Object -ExpandProperty action) | Should -Contain "security_hardening"
        @($st.EventLogEntries.ToArray() | Where-Object { $_.Source -eq "AD-Forge" -and $_.LogName -eq "Application" }).Count | Should -BeGreaterOrEqual 3
    }

    It "Scenario 2: Idempotency Re-Run Check (Stage 2 executes cleanly twice)" {
        $workDir = Join-Path $TestDrive "sc2"
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        $bpPath = New-TestBlueprintFile -WorkDir $workDir

        Reset-ADForgeMockState -DomainFqdn "corp.local" -DomainRole 5 -IsElevated $true -CurrentUser "Administrator"
        & (Join-Path $script:RepoRoot "server/Start-ADForge.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir
        $userCountAfterFirst = (Get-ADForgeMockState).Users.Count

        # Second Stage 2 run must skip existing objects instead of throwing "already exists"
        { & (Join-Path $script:RepoRoot "server/Start-ADForge.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir } | Should -Not -Throw
        (Get-ADForgeMockState).Users.Count | Should -Be $userCountAfterFirst
    }

    It "Scenario 3: Secondary Replica DC promotion, dual DNS, and replication health (Add-ReplicaDC.ps1)" {
        $workDir = Join-Path $TestDrive "sc3"
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        $bpPath = New-TestBlueprintFile -WorkDir $workDir -EnableSecondaryDc $true

        Reset-ADForgeMockState -DomainFqdn "corp.local" -DomainRole 3 -IsElevated $true -CurrentUser "Administrator"

        & (Join-Path $script:RepoRoot "server/Add-ReplicaDC.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir
        $st = Get-ADForgeMockState
        $st.RebootCount | Should -Be 1
        $st.ScheduledTasks.ContainsKey("ADForge-Replica-Resume") | Should -BeTrue
        $st.DomainControllers.Count | Should -Be 1

        & (Join-Path $script:RepoRoot "server/Add-ReplicaDC.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir -Resume -SignScripts
        $st.ClientDnsServers | Should -Contain "192.168.10.10"
        $st.ClientDnsServers | Should -Contain "127.0.0.1"
        $st.ScheduledTasks.ContainsKey("ADForge-Replica-Resume") | Should -BeFalse
        $st.ReplicationPartners.Count | Should -BeGreaterOrEqual 1
        $st.ReplicationFailures.Count | Should -Be 0
    }

    It "Scenario 4: Permissions Toggle, JIT Expiration & Snapshot Rollback" {
        $workDir = Join-Path $TestDrive "sc4"
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        $bpPath = New-TestBlueprintFile -WorkDir $workDir

        Reset-ADForgeMockState -DomainFqdn "corp.local" -DomainRole 5 -IsElevated $true
        $st = Get-ADForgeMockState

        & (Join-Path $script:RepoRoot "server/Set-ADForgePermissions.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir -Enable "perm-jit-domain-admin" -JitHours 2
        $st.ScheduledTasks.ContainsKey("ADForge-JIT-Revoke-perm-jit-domain-admin") | Should -BeTrue
        $st.Groups["Domain Admins"].Members | Should -Contain "GRP-Tier0-ADForgeAdmins"

        $snapshots = @(Get-ChildItem (Join-Path $workDir "backups") -Filter "acl-snapshot-*.json" | Sort-Object Name)
        $snapshots.Count | Should -BeGreaterOrEqual 1
        $preEnableSnap = $snapshots[0].FullName

        & (Join-Path $script:RepoRoot "server/Set-ADForgePermissions.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir -Disable "perm-jit-domain-admin"
        $st.ScheduledTasks.ContainsKey("ADForge-JIT-Revoke-perm-jit-domain-admin") | Should -BeFalse
        $st.Groups["Domain Admins"].Members | Should -Not -Contain "GRP-Tier0-ADForgeAdmins"

        # Rapid enable/disable must produce distinct snapshot files rather than overwriting
        $allSnaps = @(Get-ChildItem (Join-Path $workDir "backups") -Filter "acl-snapshot-*.json")
        $allSnaps.Count | Should -BeGreaterOrEqual 2
        & (Join-Path $script:RepoRoot "server/Restore-ADForgeSnapshot.ps1") -SnapshotPath $preEnableSnap -BlueprintPath $bpPath -RepoRootOverride $workDir
        $restoredBp = Get-Content $bpPath -Raw | ConvertFrom-Json
        ($restoredBp.permissions | Where-Object { $_.id -eq "perm-jit-domain-admin" }).enabled | Should -BeFalse
        $st.GPORestores.Count | Should -BeGreaterOrEqual 1

        $auditPath = Join-Path $workDir "logs/audit.jsonl"
        Test-Path $auditPath | Should -BeTrue
        $jitEntries = @(Get-Content $auditPath | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
        @($jitEntries | Where-Object { $_.action -eq "jit_privilege_grant" -and $_.status -eq "SUCCESS" }).Count | Should -BeGreaterOrEqual 1
        @($jitEntries | Where-Object { $_.action -eq "jit_privilege_revoke" -and $_.status -eq "SUCCESS" }).Count | Should -BeGreaterOrEqual 1
    }

    It "Scenario 5: Employee Onboarding & Offboarding Lifecycle (Invoke-ADUserLifecycle.ps1)" {
        $workDir = Join-Path $TestDrive "sc5"
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        $bpPath = New-TestBlueprintFile -WorkDir $workDir

        Reset-ADForgeMockState -DomainFqdn "corp.local" -DomainRole 5 -IsElevated $true
        & (Join-Path $script:RepoRoot "server/Start-ADForge.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir
        $st = Get-ADForgeMockState

        & (Join-Path $script:RepoRoot "server/Invoke-ADUserLifecycle.ps1") -Action Onboard -Username "j.taylor" -DisplayName "Jordan Taylor" -Department "Engineering" -Role "standard_staff" -BlueprintPath $bpPath -RepoRootOverride $workDir
        $st.Users.ContainsKey("j.taylor") | Should -BeTrue
        $st.Users["j.taylor"].Enabled | Should -BeTrue
        $st.Users["j.taylor"].HomeDrive | Should -Be "V:"
        $st.Users["j.taylor"].HomeDirectory | Should -Be "\\DC01\Homes\j.taylor"
        $st.Users["j.taylor"].MemberOf | Should -Contain "GRP-Dept-Engineering"

        & (Join-Path $script:RepoRoot "server/Invoke-ADUserLifecycle.ps1") -Action Offboard -Username "j.taylor" -BlueprintPath $bpPath -RepoRootOverride $workDir
        $st.Users["j.taylor"].Enabled | Should -BeFalse
        $st.Users["j.taylor"].PasswordSetCount | Should -Be 2
        $st.Users["j.taylor"].MemberOf.Count | Should -Be 0
        $st.Users["j.taylor"].Path | Should -Be "OU=_Disabled_Users,DC=corp,DC=local"
    }

    It "Scenario 6: Unauthorized Execution Guard & Install-ADDSForest Fault Injection" {
        $workDir = Join-Path $TestDrive "sc6"
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        $bpPath = New-TestBlueprintFile -WorkDir $workDir

        Reset-ADForgeMockState -DomainFqdn "corp.local" -DomainRole 5 -IsElevated $true -CurrentUser "Administrator"
        & (Join-Path $script:RepoRoot "server/Start-ADForge.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir

        (Get-ADForgeMockState).CurrentUser = "rogue-helpdesk"
        { & (Join-Path $script:RepoRoot "server/Start-ADForge.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir } | Should -Throw "*Access denied*"
        $auditText = Get-Content (Join-Path $workDir "logs/permissions-audit.log") -Raw
        $auditText | Should -Match "DENY\s+auth-guard.*rogue-helpdesk"

        $workDirFault = Join-Path $TestDrive "sc6-fault"
        New-Item -ItemType Directory -Path $workDirFault -Force | Out-Null
        $bpFault = New-TestBlueprintFile -WorkDir $workDirFault
        Reset-ADForgeMockState -DomainFqdn "corp.local" -DomainRole 3 -IsElevated $true -CurrentUser "Administrator"
        (Get-ADForgeMockState).ThrowOnForestPromote = $true

        { & (Join-Path $script:RepoRoot "server/Start-ADForge.ps1") -BlueprintPath $bpFault -RepoRootOverride $workDirFault } | Should -Throw "*fault injection*"
        $prog = Get-Content (Join-Path $workDirFault "state/progress.json") -Raw | ConvertFrom-Json
        $prog.stage | Should -Be "Stage1_Failed"
        (Get-ADForgeMockState).ScheduledTasks.ContainsKey("ADForge-Resume") | Should -BeFalse

        $failEntries = @(Get-Content (Join-Path $workDirFault "logs/audit.jsonl") | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
        @($failEntries | Where-Object { $_.action -eq "ad_domain_init" -and $_.status -eq "FAILURE" }).Count | Should -Be 1
    }

    It "Scenario 7: Posture Audit (90+ Hardened) & Drift Detection (SMBv1 + Unauthorized Domain Admin)" {
        $workDir = Join-Path $TestDrive "sc7"
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        $bpPath = New-TestBlueprintFile -WorkDir $workDir

        Reset-ADForgeMockState -DomainFqdn "corp.local" -DomainRole 3 -IsElevated $true -CurrentUser "Administrator"
        & (Join-Path $script:RepoRoot "server/Start-ADForge.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir
        & (Join-Path $script:RepoRoot "server/Start-ADForge.ps1") -BlueprintPath $bpPath -RepoRootOverride $workDir -Resume
        # Add DC02 replica so HA check passes too
        (Get-ADForgeMockState).DomainControllers.Add([pscustomobject]@{
            HostName = "DC02.corp.local"; IPv4Address = "192.168.10.11"; IsGlobalCatalog = $true; Site = "Default-First-Site-Name"; OperationMasterRoles = @()
        })

        $reportPath = Join-Path $workDir "docs/domain-handover-report.md"
        $jsonClean = & (Join-Path $script:RepoRoot "server/Test-ADSecurityPosture.ps1") -BlueprintPath $bpPath -OutputReportPath $reportPath -RepoRootOverride $workDir
        $postureClean = $jsonClean | ConvertFrom-Json
        $postureClean.score | Should -BeGreaterOrEqual 90

        (Get-ADForgeMockState).SmbServerConfig.EnableSMB1Protocol = $true
        (Get-ADForgeMockState).Groups["Domain Admins"].Members.Add("shadow-user")

        $jsonDrift = & (Join-Path $script:RepoRoot "server/Test-ADSecurityPosture.ps1") -BlueprintPath $bpPath -OutputReportPath $reportPath -RepoRootOverride $workDir
        $postureDrift = $jsonDrift | ConvertFrom-Json
        $postureDrift.score | Should -BeLessThan $postureClean.score

        $reportMd = Get-Content $reportPath -Raw
        $reportMd | Should -Match "Disable SMBv1 Protocol \| \*\*ACTION NEEDED\*\*"
        $reportMd | Should -Match "Unauthorized Domain Admins: shadow-user"
    }

    It "Scenario 8: Client Onboarding (Dual DNS), Security Verification & Clean Unjoin" {
        $workDir = Join-Path $TestDrive "sc8"
        New-Item -ItemType Directory -Path $workDir -Force | Out-Null
        $cfgPath = Join-Path $workDir "client-config.json"
        @{
            domain_fqdn     = "corp.local"
            dc_ip           = "192.168.10.10"
            secondary_dc_ip = "192.168.10.11"
            target_ou       = "OU=Workstations,OU=_Tier2,DC=corp,DC=local"
        } | ConvertTo-Json | Set-Content -Path $cfgPath -Encoding UTF8

        Reset-ADForgeMockState -DomainFqdn "corp.local" -DomainRole 0 -IsElevated $true
        $st = Get-ADForgeMockState

        & (Join-Path $script:RepoRoot "client/Join-Domain.ps1") -ConfigPath $cfgPath -NoRebootPrompt
        $st.PartOfDomain | Should -BeTrue
        $st.ClientJoinedDomain | Should -Be "corp.local"
        $st.ClientDnsServers | Should -Be @("192.168.10.10", "192.168.10.11")
        $st.SmbClientConfig.RequireSecuritySignature | Should -BeTrue

        $checks = & (Join-Path $script:RepoRoot "client/Verify-ClientSecurity.ps1") -ExpectedDomain "corp.local" -ExpectedDcIp "192.168.10.10"
        $st.ClientGpUpdated | Should -BeTrue
        @($checks | Where-Object { -not $_.Passed }).Count | Should -Be 0

        & (Join-Path $script:RepoRoot "client/Unjoin-Cleanup.ps1") -ExpectedDomain "corp.local" -DcIp "192.168.10.10" -NoRebootPrompt
        $st.PartOfDomain | Should -BeFalse
        $st.ClientDnsServers.Count | Should -Be 0
    }
}
