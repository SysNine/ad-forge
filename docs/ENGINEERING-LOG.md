# AD-Forge Engineering, Emulation & Bug-Fix Verification Log

**Repository:** `SysNine/ad-forge` (Public)  
**Maintainer:** `SysNine`  
**Scope:** End-to-end simulation, defensive security audit, visual UI QA, PowerShell Pester v5+/v6 stateful Active Directory emulation, and API fuzzing.

---

## 1. Overview

Before running **AD-Forge** on a live Windows Server 2022 Domain Controller or joining production Windows 10/11 workstations, the entire stack was verified across **four automated testing layers**:

1. **Blueprint Schema & Zero-Dependency Web App Tests (`tests/test_blueprint.py`, `tests/test_server.py`):** Validates all three scenario presets (`homelab`, `small_office`, `zero_trust`), custom Top Admin & Tier-0 groups, custom permission rules with JIT timers, optional High-Availability Secondary DC (`DC02`) dual-DNS injection, strict `127.0.0.1` loopback binding, `X-ADForge-Token` authentication, and `ad-forge-bundle.zip` artifact generation.
2. **API Fuzzing & Defensive Security Suite (`tests/test_fuzz.py`, `bandit -r app/ -ll`):** Stress-tests `app/server.py` against missing/forged session tokens, malformed/wrong-type JSON payloads, encoded/Windows path traversal (`../`, `%2e%2e`, `..\\`, null-byte), XSS payloads inside custom rules, and >1 MiB oversized bodies (`HTTP 413`), alongside Bandit static security scanning (`0` findings across `1,310` LOC).
3. **PowerShell AST & Security Rule Enforcement (`PSScriptAnalyzer` + PowerShell Language Parser):** Parses all `12` PowerShell files (`server/*.ps1`, `client/*.ps1`, `tests/pester/*.ps1`, `tests/pester/*.psm1`) for syntax correctness and enforces zero `Invoke-Expression`, zero `ConvertTo-SecureString -AsPlainText`, zero plaintext password parameters, zero assignments to automatic variables, and zero empty `catch` blocks.
4. **Stateful In-Memory Windows Server 2022 & Active Directory Emulation (`tests/pester/Mocks.ADForge.psm1` & `tests/pester/ADForge.Emulation.Tests.ps1`):** Emulates an entire Active Directory forest in memory—tracking OUs, security groups, users, memberships, GPOs, DNS forwarders/zones, DHCP scopes, SMB shares, NTFS ACL locks, LAPS schema updates, scheduled tasks, registry keys, firewall profiles, services, replication metadata, and reboot triggers in isolated `$TestDrive` workspaces across **8 end-to-end scenarios** (plus **Scenario 9** in `tests/test_fuzz.py`):
   - **Scenario 1:** Stage 1 pre-flight & forest promotion → simulated reboot (`state/progress.json` + `ADForge-Resume` + `secrets/dsrm-recovery.txt`) → Stage 2 domain build (Tier-0/1/2 OUs, custom Top Admin, BreakGlass account, bulk users, ABE SMB shares, DHCP scope, Audit-First mode, 13 hardening controls, `secrets/initial-credentials.csv`, and cleanup of `ADForge-Resume`).
   - **Scenario 2:** Stage 2 idempotency re-run on an already-provisioned domain (verifies zero `"already exists"` exceptions and unchanged object counts).
   - **Scenario 3:** High-Availability Secondary Replica DC (`Add-ReplicaDC.ps1`) promoting `DC02` against `DC01`, configuring dual DNS, locking down the host, and verifying replication health.
   - **Scenario 4:** Permission rule toggling, JIT auto-expiring scheduled task creation, simulated revocation, and pre-change ACL/GPO snapshot restoration (`Set-ADForgePermissions.ps1` + `Restore-ADForgeSnapshot.ps1`).
   - **Scenario 5:** Employee onboarding (group assignment + `V:` home drive) and offboarding (account disabled, RNG password scramble, group strip, move to `OU=_Disabled_Users`) via `Invoke-ADUserLifecycle.ps1`.
   - **Scenario 6:** Unauthorized non-Tier-0 execution block (logged as `ALERT` in `logs/permissions-audit.log`) and `Install-ADDSForest` fault injection (cleanly writes `Stage1_Failed` and removes orphaned `ADForge-Resume`).
   - **Scenario 7:** Security posture audit (`Test-ADSecurityPosture.ps1`) verifying a `90+` score on a hardened DC, followed by live drift injection (re-enabling SMBv1 + adding an unauthorized `Domain Admins` member) and confirming score drop + exact drift reporting in `docs/domain-handover-report.md`.
   - **Scenario 8:** Windows 11 client join (`Join-Domain.ps1` with dual DNS `DC01` + `DC02`), security verification (`Verify-ClientSecurity.ps1`), and clean unjoin (`Unjoin-Cleanup.ps1`).
   - **Scenario 9:** Live HTTP API fuzzing & malformed blueprint resilience (`tests/test_fuzz.py`).

---

## 2. Bugs & Problems Encountered → Root Cause → Fix Applied

Every issue uncovered across initial development, E2E simulation, defensive security auditing, UI screenshot QA, and Pester emulation is logged chronologically below:

| # | Phase | Severity | File / Function | Problem Encountered | Root Cause | Fix Applied | Commit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Initial Validation | Medium | `app/blueprint.py` (`DANGEROUS_SHELL_RE`) | Valid default permission rule descriptions containing `&` or apostrophes (`'`) failed blueprint validation. | A single strict shell-metacharacter regex was applied to both machine identifiers and human-readable prose fields. | Split validation into `DANGEROUS_SHELL_RE` (for identifiers, hostnames, paths, groups) and `PROSE_INJECTION_RE` (for plain-English descriptions). | `2c3c001` |
| 2 | E2E Simulation | High | `app/blueprint.py` (`_render_client_script`), `client/*.ps1` | Exported `ad-forge-bundle.zip` client scripts relied solely on `client-config.json` instead of having the custom domain/IP/OU pre-bound in script defaults. | `export_bundle()` copied raw templates without injecting custom blueprint parameters. | Added `_render_client_script()` to inject custom domain FQDN, DC IP(s), and target OU into `Join-Domain.ps1`, `Verify-ClientSecurity.ps1`, and `Unjoin-Cleanup.ps1` default parameters (verified zero leftover placeholders). | `6a45b47` |
| 3 | E2E Simulation | Medium | `app/server.py` (`_append_audit_file`) | Toggling a permission rule in the Live Admin Console updated in-memory UI state but did not persist entries to `logs/permissions-audit.log`. | `POST /api/permissions/toggle` appended only to `LIVE_STATE["audit_log"]`. | Added `_append_audit_file()` to append timestamped audit lines to `logs/permissions-audit.log` on every toggle. | `6a45b47` |
| 4 | E2E Simulation | High | `server/Start-ADForge.ps1` (`Register-ResumeTask`) | Assigned PowerShell automatic variable `$args` inside `Register-ResumeTask`. | Parameter/local variable name collided with built-in `$args` (`PSAvoidAssignmentToAutomaticVariable`). | Renamed variable to `$taskArgs`. | `6a45b47` |
| 5 | E2E Simulation | High | `server/Start-ADForge.ps1` (`Invoke-Stage1`, `Apply-Hardening`) | Network setup hardcoded `-PrefixLength 24` regardless of subnet mask, and PSO `LockoutDuration "00:$min:00"` threw a `TimeSpan` parse error if `min >= 60`. | Static string interpolation was used instead of real subnet/TimeSpan conversion. | Added `ConvertTo-PrefixLength` and switched PSO durations to `[TimeSpan]::FromMinutes(...)`. | `6a45b47` |
| 6 | E2E Simulation | Medium | `server/Test-ADSecurityPosture.ps1` | Under `Set-StrictMode -Version Latest`, checking `$smbCfg.EnableSMB1Protocol` or `$spooler.StartType` threw null-dereference errors when a cmdlet returned `$null` or scalar. | Properties were accessed without `$null` guards and `.Count` was called on unwrapped pipeline results. | Added explicit `$null` checks and wrapped collection counts in `@(...).Count`. | `6a45b47` |
| 7 | E2E Simulation | High | `server/Set-ADForgePermissions.ps1` (`Register-JitRevocationTask`) | JIT expiration scheduled task hardcoded `"Domain Admins"` as the target group to revoke. | Target group name was not extracted from `$Rule.target`. | Dynamically parsed the target group from `$Rule.target` and validated it via `Assert-SafeADToken`. | `6a45b47` |
| 8 | Security Audit | High | `server/*.ps1`, `client/*.ps1` | Malformed or tampered `domain-blueprint.json` fields interpolated into Scheduled Task `-Command` arguments or AD cmdlets risked argument/command injection. | PowerShell scripts trusted JSON string fields without secondary runtime validation. | Added strict regex guards (`Assert-SafeADToken`, `Assert-BlueprintSafe`, and client FQDN/IP/OU validators) rejecting unsafe characters before execution. | `304dbc7` |
| 9 | Security Audit | Medium | `server/Start-ADForge.ps1`, `server/Add-ReplicaDC.ps1` | 4 occurrences of `ConvertTo-SecureString -AsPlainText` triggered `PSAvoidUsingConvertToSecureStringWithPlainText`. | Generated passwords were built as plaintext strings and converted with `-AsPlainText`. | Replaced all occurrences with `New-RandomSecurePassword` using `System.Security.Cryptography.RandomNumberGenerator` appending directly to `SecureString` and clearing marshaled memory with `ZeroFreeBSTR`. | `304dbc7` |
| 10 | Security Audit | Medium | `app/server.py`, `app/static/app.js` | Missing browser security headers (`CSP`, `X-Frame-Options`, `Referrer-Policy`), unbounded POST body reads, sibling-prefix `.startswith()` check on static paths, and raw `innerHTML` in audit log rendering. | Initial lightweight HTTP handler lacked basic HTTP security headers and strict path/size checks. | Added `_send_security_headers()`, `MAX_BODY_BYTES` (`1 MiB` → `HTTP 413`), `unquote()` + `Path.relative_to()` strict path confinement, `secrets.compare_digest()`, and `textContent` DOM nodes for audit log lines. | `304dbc7` |
| 11 | Visual UI QA | Low | `app/static/styles.css`, `app/static/index.html` | On `1440x900` retina screenshots, Step 4 hardening toggle switches slightly crowded narrow 4-column cards and the Joined Clients table clipped its rightmost `Status` badge. | `.grid-3` used a narrow `260px` column floor and Joined Clients shared a 2-column row. | Widened `.grid-3` minimum column width to `310px` with `min-width: 0; flex: 1;` on `.hardening-head > div`, and promoted Joined Clients to a full-width card. | `5d321f0` |
| 12 | Pester Bug Hunt | High | `server/Start-ADForge.ps1` & `server/Add-ReplicaDC.ps1` (`ConvertTo-PrefixLength`) | Under `Set-StrictMode -Version Latest`, passing `255.255.255.0` threw `PropertyNotFoundException: The property 'Count' cannot be found on this object` on the `0` octet. | `($bin.ToCharArray() \| Where-Object { $_ -eq "1" }).Count` returns `$null` (not an empty array) when zero `"1"` characters match in `255.255.255.0`. | Wrapped the pipeline in `@($bin.ToCharArray() \| Where-Object { $_ -eq "1" }).Count`. | `4eba2e5` |
| 13 | Pester Bug Hunt | High | `server/Set-ADForgePermissions.ps1` (`Export-PreChangeSnapshot`) | Rapid `-Enable` followed by `-Disable` within the same second overwrote the previous pre-change backup file. | Snapshot filenames only used second-level granularity (`acl-snapshot-yyyyMMdd-HHmmss.json`). | Added millisecond precision plus a 6-character random GUID suffix (`yyyyMMdd-HHmmss-fff-<hex>`). | `4eba2e5` |
| 14 | Pester Bug Hunt | High | `server/Start-ADForge.ps1` (`Invoke-Stage1`) | If `Install-ADDSForest` threw an exception, `state/progress.json` already recorded `Stage2_ConfigureDomain` and `ADForge-Resume` remained registered, risking a broken boot loop on next restart. | State save and resume task registration occurred before `Install-ADDSForest` without a `try/catch` rollback handler. | Wrapped `Install-ADDSForest` (and `Install-ADDSDomainController` in `Add-ReplicaDC.ps1`) in `try/catch` that unregisters `ADForge-Resume` and records `Stage1_Failed` with the error message. | `4eba2e5` |
| 15 | Pester Bug Hunt | Medium | `server/Start-ADForge.ps1`, `server/Add-ReplicaDC.ps1`, `client/Join-Domain.ps1` | `Set-NetFirewallProfile -Enabled True` passed the bare string `"True"` instead of boolean `$true`. | PowerShell bareword parameter binding treated `True` as a string, causing strict boolean bindings to fail. | Replaced bare `True` with `-Enabled $true`. | `4eba2e5` |
| 16 | Pester Bug Hunt | Low | `server/Set-ADForgePermissions.ps1`, `server/Protect-ADForgeHost.ps1`, `server/Test-ADSecurityPosture.ps1` | `PSScriptAnalyzer` flagged unapproved verb `Apply-PermissionRule`, unused `$gpo` assignment, and empty `catch {}` blocks. | Style and diagnostic hygiene gaps in early helper functions. | Renamed to `Set-PermissionRuleState`, voided unused return values (`[void]`), and added explicit comments/handling in `catch` blocks. | `4eba2e5` |
| 17 | Pester Bug Hunt | Medium | `tests/pester/Mocks.ADForge.psm1` | Mock cmdlets rejected `-ErrorAction SilentlyContinue` and `@($script:State.NetIPAddresses)` hit a PowerShell 7.7 DLR `PSToObjectArrayBinder` `ArgumentException` on empty `List[object]`. | Mock functions omitted `[CmdletBinding()]` and coerced `List[object]` via `@(...)` instead of `.ToArray()`. | Added `[CmdletBinding()]` to all mock cmdlets and returned `.ToArray()` for generic `List[object]` collections. | `4eba2e5` |

---

## 3. Verifiable Proof & Test Artifacts

All commands below were executed against the repository with zero skipped tests and zero security findings.

### 3.1 Bandit Static Security Scan (`bandit -r app/ -ll`)

```text
Run metrics:
	Total lines of code: 1310
	Total lines skipped (#nosec): 0
	Total issues (by severity):
		Undefined: 0
		Low: 0
		Medium: 0
		High: 0
Test results:
	No issues identified.
```

### 3.2 Pytest Blueprint, Server & Scenario 9 API Fuzzing (`pytest -v`)

```text
collected 32 items

tests/test_blueprint.py::test_all_scenario_presets_pass_schema_and_validator[homelab] PASSED [  3%]
tests/test_blueprint.py::test_all_scenario_presets_pass_schema_and_validator[small_office] PASSED [  6%]
tests/test_blueprint.py::test_all_scenario_presets_pass_schema_and_validator[zero_trust] PASSED [  9%]
tests/test_blueprint.py::test_custom_top_admin_and_custom_permission_rule_with_jit PASSED [ 12%]
tests/test_blueprint.py::test_shell_injection_rejected_and_sanitized PASSED [ 15%]
tests/test_blueprint.py::test_jit_hours_bounds_validated PASSED          [ 18%]
tests/test_blueprint.py::test_export_bundle_and_zip_archive PASSED       [ 21%]
tests/test_blueprint.py::test_secondary_dc_validation_and_dual_dns_client_injection PASSED [ 25%]
tests/test_blueprint.py::test_all_powershell_scripts_present PASSED      [ 28%]
tests/test_fuzz.py::test_all_post_endpoints_block_missing_and_wrong_tokens[/api/blueprint/validate] PASSED [ 31%]
tests/test_fuzz.py::test_all_post_endpoints_block_missing_and_wrong_tokens[/api/blueprint/export] PASSED [ 34%]
tests/test_fuzz.py::test_all_post_endpoints_block_missing_and_wrong_tokens[/api/blueprint/export-zip] PASSED [ 37%]
tests/test_fuzz.py::test_all_post_endpoints_block_missing_and_wrong_tokens[/api/blueprint/generate-permissions] PASSED [ 40%]
tests/test_fuzz.py::test_all_post_endpoints_block_missing_and_wrong_tokens[/api/permissions/toggle] PASSED [ 43%]
tests/test_fuzz.py::test_malformed_json_and_wrong_types_handled_gracefully[{not valid json] PASSED [ 46%]
tests/test_fuzz.py::test_malformed_json_and_wrong_types_handled_gracefully[[1, 2, 3]] PASSED [ 50%]
tests/test_fuzz.py::test_malformed_json_and_wrong_types_handled_gracefully[null] PASSED [ 53%]
tests/test_fuzz.py::test_malformed_json_and_wrong_types_handled_gracefully[{"top_admin": "not-an-object"}] PASSED [ 56%]
tests/test_fuzz.py::test_malformed_json_and_wrong_types_handled_gracefully[] PASSED [ 59%]
tests/test_fuzz.py::test_path_traversal_variants_strictly_blocked[/../../etc/passwd] PASSED [ 62%]
tests/test_fuzz.py::test_path_traversal_variants_strictly_blocked[/../server/Start-ADForge.ps1] PASSED [ 65%]
tests/test_fuzz.py::test_path_traversal_variants_strictly_blocked[/%2e%2e/README.md] PASSED [ 68%]
tests/test_fuzz.py::test_path_traversal_variants_strictly_blocked[/%2e%2e/%2e%2e/etc/hosts] PASSED [ 71%]
tests/test_fuzz.py::test_path_traversal_variants_strictly_blocked[/..\server\Start-ADForge.ps1] PASSED [ 75%]
tests/test_fuzz.py::test_path_traversal_variants_strictly_blocked[/index.html%00.txt] PASSED [ 78%]
tests/test_fuzz.py::test_xss_payloads_in_custom_permission_rule_rejected_or_stripped PASSED [ 81%]
tests/test_fuzz.py::test_oversized_payload_rejected_with_413 PASSED      [ 84%]
tests/test_server.py::test_server_refuses_wildcard_bind PASSED           [ 87%]
tests/test_server.py::test_health_presets_and_injected_token_in_index PASSED [ 90%]
tests/test_server.py::test_post_endpoints_require_valid_session_token PASSED [ 93%]
tests/test_server.py::test_export_zip_and_live_permission_toggle PASSED  [ 96%]
tests/test_server.py::test_security_headers_path_traversal_and_body_size_limit PASSED [100%]

============================== 32 passed in 11.49s ==============================
```

### 3.3 PowerShell AST Parser & `PSScriptAnalyzer` Security Rules

```text
AST OK: client/Join-Domain.ps1 (889 tokens)
AST OK: client/Unjoin-Cleanup.ps1 (402 tokens)
AST OK: client/Verify-ClientSecurity.ps1 (423 tokens)
AST OK: server/Add-ReplicaDC.ps1 (1794 tokens)
AST OK: server/Invoke-ADUserLifecycle.ps1 (820 tokens)
AST OK: server/Protect-ADForgeHost.ps1 (705 tokens)
AST OK: server/Restore-ADForgeSnapshot.ps1 (377 tokens)
AST OK: server/Set-ADForgePermissions.ps1 (1049 tokens)
AST OK: server/Start-ADForge.ps1 (3558 tokens)
AST OK: server/Test-ADSecurityPosture.ps1 (1313 tokens)
AST OK: tests/pester/ADForge.Emulation.Tests.ps1 (2178 tokens)
AST OK: tests/pester/Mocks.ADForge.psm1 (5076 tokens)
AST Errors: 0 | PSScriptAnalyzer Security Rule Findings: 0
```

Rules enforced (`0` findings): `PSAvoidUsingInvokeExpression`, `PSAvoidUsingConvertToSecureStringWithPlainText`, `PSAvoidUsingPlainTextForPassword`, `PSAvoidAssignmentToAutomaticVariable`, `PSAvoidUsingEmptyCatchBlock`, `PSUseApprovedVerbs`.

### 3.4 PowerShell Pester Full In-Memory Emulation Suite (`Invoke-Pester -Output Detailed`)

```text
Pester v6.3.0

Running tests from 1 files.

Running tests from './tests/pester/ADForge.Emulation.Tests.ps1'
Describing AD-Forge Full In-Memory Emulation & Stress Suite
  [+] Scenario 1: Stage 1 -> Simulated Reboot -> Stage 2 Full Build (Start-ADForge.ps1) 532ms
  [+] Scenario 2: Idempotency Re-Run Check (Stage 2 executes cleanly twice) 140ms
  [+] Scenario 3: Secondary Replica DC promotion, dual DNS, and replication health (Add-ReplicaDC.ps1) 100ms
  [+] Scenario 4: Permissions Toggle, JIT Expiration & Snapshot Rollback 86ms
  [+] Scenario 5: Employee Onboarding & Offboarding Lifecycle (Invoke-ADUserLifecycle.ps1) 111ms
  [+] Scenario 6: Unauthorized Execution Guard & Install-ADDSForest Fault Injection 134ms
  [+] Scenario 7: Posture Audit (90+ Hardened) & Drift Detection (SMBv1 + Unauthorized Domain Admin) 179ms
  [+] Scenario 8: Client Onboarding (Dual DNS), Security Verification & Clean Unjoin 126ms
Tests completed in 1.79s
Tests Passed: 8, Failed: 0, Skipped: 0, Inconclusive: 0, NotRun: 0
```

### 3.5 GitHub Actions CI Verification History (`SysNine/ad-forge`)

| Commit | Milestone | CI Run ID | Status |
| --- | --- | --- | --- |
| `2c3c001` | Initial Nord Wizard, Windows Server 2022 Engine & Client Pack | [`49007442356`](https://github.com/SysNine/ad-forge/actions/runs/49007442356) | Passed |
| `6a45b47` | End-to-end simulation fixes (client injection, audit log, PS edge cases) | [`49009316703`](https://github.com/SysNine/ad-forge/actions/runs/49009316703) | Passed |
| `304dbc7` | Defensive security audit hardening (Bandit, CSP, RNG SecureString, regex guards) | [`49010071888`](https://github.com/SysNine/ad-forge/actions/runs/49010071888) | Passed |
| `bbf01b0` | High-Availability Secondary Replica DC (`Add-ReplicaDC.ps1` + dual DNS) | [`49011274301`](https://github.com/SysNine/ad-forge/actions/runs/49011274301) | Passed |
| `5d321f0` | Real 2x retina Nord UI screenshots & Step 4 / Live Console layout polish | [`49011652608`](https://github.com/SysNine/ad-forge/actions/runs/49011652608) | Passed |
| `4eba2e5` | Pester v5+/v6 AD emulation suite, Scenario 9 API fuzzing & bug-fix log | [`49012888947`](https://github.com/SysNine/ad-forge/actions/runs/49012888947) | Passed |
| `ff7ff79` | JSONL audit logger, Event Log hook, Audit Trail UI & CI comment fix | [`49211135038`](https://github.com/SysNine/ad-forge/actions/runs/49211135038) | Passed |
| `0a99415` | Switch CI PowerShell security lint from raw regex to `CommandAst` | [`49310066616`](https://github.com/SysNine/ad-forge/actions/runs/49310066616) | Passed |
| `5967eae` | Windows PowerShell 5.1 Pester v5.7.1 fixes, API validation & Windows CI matrix | [`51811393300`](https://github.com/SysNine/ad-forge/actions/runs/51811393300) | Passed |

---

## 4. Log Entry — 2026-12-14: CI PowerShell Lint Failure & Cross-Platform Audit Hook

- **Issue:** `CI / PowerShell AST, Security Lint & Pester Emulation` failed in 9 seconds on Ubuntu Linux runners with 2 annotations on commits `e0b3fa2` and `e762887` (run [`49168832022`](https://github.com/SysNine/ad-forge/actions/runs/49168832022)) right around adding the JSONL audit logger and Windows Event Log hook.
- **Exact Annotations & Error Output:**
  1. `[failure] .github:35 — Process completed with exit code 1.` triggered by `Write-Error: Security rule violation (AvoidUsingConvertToSecureStringWithPlainText) in server/Start-ADForge.ps1`.
  2. `[warning] .github:2` — non-blocking GitHub Actions warning (`actions/checkout@v4` targeting Node.js 20 forced onto Node.js 24).
- **Root Cause:** The failure was not caused by missing Windows cmdlets on Linux. A comment in `server/Start-ADForge.ps1` explaining why passwords are built char-by-char via RNG literally contained the text `ConvertTo-SecureString -AsPlainText`, which tripped the raw-text regex check in `.github/workflows/ci.yml`.
- **Cross-Platform Audit & Pester Handling:** In `server/Write-ADForgeAudit.ps1`, Windows-only Event Log calls (`Write-EventLog` and `New-EventLog`) are guarded with `Get-Command Write-EventLog -ErrorAction SilentlyContinue`, an `$env:OS -eq "Windows_NT"` check before calling `[System.Diagnostics.EventLog]::SourceExists("AD-Forge")`, and `try/catch` so Linux `pwsh` runners skip them cleanly without failing. `tests/pester/Mocks.ADForge.psm1` defines a mock `Write-EventLog` cmdlet so Pester verifies both `logs/audit.jsonl` output and `Application` / `AD-Forge` Event Log calls on Ubuntu CI as well as Windows.
- **Fix & Verification:** Reworded the comment in `server/Start-ADForge.ps1` (`ff7ff79`) and updated `.github/workflows/ci.yml` (`0a99415`) to check PowerShell `CommandAst` nodes instead of raw file text so comments can never cause false positives again. Confirmed both CI jobs green in run [`49310066616`](https://github.com/SysNine/ad-forge/actions/runs/49310066616) (Python `pytest` + `bandit` and PowerShell AST + Pester 8/8).

---

## 5. Log Entry — 2026-12-25: Final Pre-Release Audit & Windows PowerShell 5.1 Compatibility

- **Windows PowerShell 5.1 Fixes (Pester v5.7.1):**
  - Replaced all 8 occurrences of `$IsWindows` across `server/*.ps1` and `client/*.ps1` with `(($PSVersionTable.PSEdition -eq "Desktop") -or ($env:OS -eq "Windows_NT"))` so `Set-StrictMode -Version Latest` never throws on undefined `$IsWindows` in PS 5.1.
  - Wrapped script signing in `server/Protect-ADForgeHost.ps1` behind `Invoke-ADForgeScriptSigning` (and mocked it in `tests/pester/Mocks.ADForge.psm1`) so Pester runs on Windows never touch `Cert:\LocalMachine\My` or mutate repo `.ps1` files.
  - Wrapped `C:` free-space checks in `server/Start-ADForge.ps1` behind `Get-ADForgeFreeDiskSpaceGB` (with `DriveInfo` fallback + Pester mock) so Pester tests on Windows runners do not fail when `C:` reports `0 GB` free.
  - Wrapped single-object `Where-Object` pipelines in `@(...).Count` in `tests/pester/ADForge.Emulation.Tests.ps1` (PS 5.1 returns `$null` for `.Count` on scalar `PSCustomObject`s) and imported `Mocks.ADForge.psm1` with `-Global`.
  - Isolated `New-EventLog` in its own `try/catch` in `server/Write-ADForgeAudit.ps1` so non-elevated Windows runs still invoke `Write-EventLog` (and Pester mocks capture Event Log entries).
- **Server & Security Polish:** Hardened `/api/permissions/toggle` and `/api/blueprint/generate-permissions` in `app/server.py` against non-object JSON bodies and invalid/out-of-range `jit_hours`, added `/favicon.ico` `204` handling, expanded `.gitignore` (`.env`, `*.log`, `*.tmp`), and added `test_toggle_permission_rejects_invalid_jit_hours_and_non_object_body` (33/33 `pytest`, 0 Bandit findings across 1,394 LOC).
- **CI Verification:** Added `windows-powershell-5-1` (`windows-latest`, `shell: powershell` = PS `5.1.26100`) running AST parse, `PSScriptAnalyzer` (0 findings), Pester v5.7.1 (8/8 passed), and both DryRun + Full Stateful Emulation simulations (100/100 posture score). All 3 CI jobs passed in run [`51811393300`](https://github.com/SysNine/ad-forge/actions/runs/51811393300).

---

## 6. What Still Requires a Real Windows Server 2022 VM Test

While the Pester mock engine validates script control flow, strict-mode safety, idempotency, state-machine recovery, drift math, and security guards, a real Windows Server 2022 + Windows 10/11 lab VM test is still recommended before production use to confirm:

- Live `dcpromo` / ADWS startup timing (`Wait-ForADWS`) and Windows Server OS reboot orchestration via Task Scheduler (`ADForge-Resume`).
- Real Windows LAPS (`Update-LapsADSchema`) Active Directory schema extension and BitLocker GPO application on joined endpoints.
- Physical NIC static IP cutover, real Kerberos/LDAPS/SMB signing negotiation, and live `DC01 <-> DC02` SYSVOL/DFSR replication convergence.
