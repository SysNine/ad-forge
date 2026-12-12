# AD-Forge

<p align="left">
  <img src="https://img.shields.io/badge/Windows_Server-2022-2e3440?style=for-the-badge&logo=windows&logoColor=2e3440&labelColor=88c0d0" alt="Windows Server 2022" />
  <img src="https://img.shields.io/badge/Python_UI-Zero_Dependencies-2e3440?style=for-the-badge&logo=python&logoColor=2e3440&labelColor=81a1c1" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/Hardening-13%2F13_Controls-2e3440?style=for-the-badge&labelColor=a3be8c" alt="13 Hardening Controls" />
  <img src="https://img.shields.io/badge/Theme-Nord-2e3440?style=for-the-badge&labelColor=88c0d0" alt="Nord Theme" />
</p>

**AD-Forge** is a fully blueprint-driven Active Directory deployment wizard, defense-in-depth hardening engine, and live security posture console for **Windows Server 2022** and **Windows 10/11** endpoints.

Every username, Tier-0 admin group, department OU, share drive, permission rule, JIT elevation timer, and hardening toggle is driven dynamically by `domain-blueprint.json` — zero hardcoded accounts or rigid policies.

---

## Architecture Overview

- **Nord Web Wizard & Live Admin Console (`app/`)**
  - Zero-dependency Python 3 `http.server` bound strictly to `127.0.0.1:8443` (never `0.0.0.0`).
  - Protects every state-changing `POST` endpoint with a per-launch random `X-ADForge-Token` header and sanitizes all blueprint fields against shell/PowerShell injection.
  - Top-bar toggle lets you switch instantly between the **5-Step Setup Wizard** and the **Live Admin Console Preview** (`96/100` posture gauge, hardening status cards, Host Lockdown strip, interactive permission switches, OU tree, client inventory, and live `permissions-audit.log`).
  - Exports `domain-blueprint.json`, `client-bundle/`, and a single downloadable `ad-forge-bundle.zip`.
- **Windows Server 2022 Automation Engine (`server/`)**
  - `Start-ADForge.ps1` — Authorization guard, pre-flight validator, two-stage reboot state machine (`state/progress.json` + self-cleaning `ADForge-Resume` scheduled task), Tier-0/1/2 OU & user provisioning, ABE SMB shares (`V:`, `S:`), Windows LAPS & BitLocker GPOs, and defense-in-depth hardening.
  - `Add-ReplicaDC.ps1` — Promotes an optional High-Availability Secondary Domain Controller (`DC02`) via `Install-ADDSDomainController` (Global Catalog + Secondary DNS), applies DC hardening & `Protect-ADForgeHost.ps1`, and verifies inbound/outbound replication (`Get-ADReplicationPartnerMetadata` + `Get-ADReplicationFailure`).
  - `Set-ADForgePermissions.ps1` & `Restore-ADForgeSnapshot.ps1` — Enables/disables built-in or custom permission rules, schedules JIT auto-expiration tasks, saves timestamped pre-change snapshots to `backups/`, and streams audit logs to `logs/permissions-audit.log`.
  - `Invoke-ADUserLifecycle.ps1` — Blueprint-driven employee onboarding (security group assignment + `V:` home drive) and offboarding (account disable, RNG password scramble, group strip, and move to `OU=_Disabled_Users`).
  - `Protect-ADForgeHost.ps1` — Strips NTFS inheritance on `server/`, `secrets/`, `state/`, and `backups/` (restricting Full Control to `SYSTEM`, `Administrators`, and your custom Tier-0 group), signs all `.ps1` scripts with `-SignScripts`, and links an `AllSigned` + Deny Non-Tier-0 DC Logon GPO.
  - `Test-ADSecurityPosture.ps1` — Audits the live DC, writes a `0–100` JSON posture score (`state/posture.json`), and generates `docs/domain-handover-report.md`.
- **Zero-Touch Client Onboarding Pack (`client/`)**
  - `Join-Domain.ps1` — Auto-detects active NIC, configures DC DNS, checks TCP `53, 88, 389, 445` & DNS SRV resolution, joins the domain into the target OU, and applies client hardening (SMBv1/LLMNR off, SMB signing + Defender Firewall/ASR baseline).
  - `Verify-ClientSecurity.ps1` — Runs `gpupdate /force` and prints pass/fail checks for domain trust, SMB signing, firewall profiles, and Windows LAPS readiness.
  - `Unjoin-Cleanup.ps1` — Cleanly disjoins a lab VM and resets DNS to DHCP.

---

## Quick Start: Launch the Nord UI Locally (macOS / Linux / Windows)

```bash
git clone https://github.com/SysNine/ad-forge.git
cd ad-forge
python3 app/server.py
```

Open `http://127.0.0.1:8443` in your browser:
1. Use **Setup Wizard** to choose a Scenario Pack (`Homelab & Home Lab`, `Small Office`, `Strict Zero-Trust Enterprise`), configure your Top Admin & Tier-0 group, build departments & users, customize permissions/JIT rules, pick hardening controls, and download `ad-forge-bundle.zip`.
2. Switch to **Live Admin Console Preview** in the top bar to preview the `96/100` posture gauge, Host Lockdown badges, DC01/DC02 replication topology, OU tree, joined clients, and live permission switches.

---

## UI Walkthrough & Screenshots

### 1. Setup Wizard — Scenario Pack, Custom Top Admin & HA Secondary DC
Choose a Scenario Pack baseline, define your custom Tier-0 administrator & group name, enable an offline `BreakGlass-Admin` account, and configure single-DC or High-Availability Secondary DC (`DC02`) networking.

![Setup Wizard Step 1](docs/screenshots/01-setup-wizard-step1.png)

### 2. Setup Wizard — Departments, Custom User Builder & Storage
Add, rename, or delete Department OUs, build individual or bulk-generated users across Tier-0/1/2 and Staff roles, and toggle `V:` / `S:` ABE shares, Windows LAPS, and BitLocker AD recovery key escrow.

![Setup Wizard Step 2](docs/screenshots/02-setup-wizard-step2.png)

### 3. Setup Wizard — Interactive Permissions, JIT Elevation & Blast Radius
Enable or stage least-privilege delegation rules, add custom permission rules, adjust JIT auto-expiration timers, and inspect plain-English **Who Gets Access** vs. **Who Is Explicitly Denied** impact in the Blast Radius drawer.

![Setup Wizard Step 3](docs/screenshots/03-setup-wizard-step3.png)

### 4. Setup Wizard — Maximum Defense-in-Depth Hardening
Tune Fine-Grained Password Policy (PSO) thresholds and toggle all 13 Windows Server 2022 hardening controls — including SMBv1 removal, SMB/LDAP signing, RunAsPPL, Protected Users, Print Spooler disable, and Host Execution Lockdown.

![Setup Wizard Step 4](docs/screenshots/04-setup-wizard-step4.png)

### 5. Live Admin Console Preview
Post-deployment security console showing the `96/100` Security Posture gauge, Host Lockdown `ENFORCED` status strip, `DC01` + `DC02` High-Availability replication health, live hardening cards, interactive token-authenticated permission switches, Tier-0/1/2 OU tree, joined endpoints, and live `permissions-audit.log` feed.

![Live Admin Console Preview](docs/screenshots/05-live-admin-console.png)

---

## Defense-in-Depth Security Controls

| Control Key | What It Protects Against (Plain English) |
| --- | --- |
| `disable_smbv1` | Eliminates EternalBlue / WannaCry-class SMBv1 lateral movement. |
| `enforce_smb_signing` | Blocks NTLM relay and SMB packet tampering across domain traffic. |
| `disable_llmnr_netbios_mdns` | Stops LAN credential poisoning (`Responder` / `MITM6`) by requiring AD DNS. |
| `lsa_protection_wdigest_off` | Locks LSASS (`RunAsPPL`) and disables cleartext WDigest credential caching. |
| `protected_users_and_aes256_kerberos` | Enrolls Tier-0 admins in Protected Users (disabling NTLM/RC4/DES) with AES-256 Kerberos. |
| `ldap_signing_and_channel_binding` | Blocks LDAP relay privilege escalation via signed binds & channel binding tokens. |
| `restrict_anonymous_ldap` | Prevents unauthenticated enumeration of users, groups, and password policies. |
| `disable_dc_print_spooler` | Stops PrintNightmare and PetitPotam coercion on Domain Controllers. |
| `fine_grained_password_policies` | Applies stricter admin password lengths and rapid lockout thresholds via AD PSOs. |
| `powershell_script_block_logging` | Captures full de-obfuscated PowerShell script blocks (Event ID 4104). |
| `windows_firewall_lockdown` | Enforces Domain/Private/Public Windows Firewall profiles. |
| `advanced_audit_policy_and_sysmon` | Enables high-signal Kerberos/DS-Access audit subcategories + Sysmon telemetry. |
| `host_execution_lockdown` | Locks NTFS ACLs on AD-Forge folders, enforces `AllSigned` GPO, and denies non-Tier-0 DC logon. |

---

## Deploying on Windows Server 2022 & Windows 10/11

### Domain Controller (Windows Server 2022)
1. Copy `ad-forge` and your exported `exports/domain-blueprint.json` onto Windows Server 2022.
2. Open PowerShell as **Administrator** and preview first with `-DryRun`:
   ```powershell
   .\server\Start-ADForge.ps1 -BlueprintPath .\exports\domain-blueprint.json -DryRun
   ```
3. Run the two-stage deployment (automatically promotes AD DS, reboots, resumes via `ADForge-Resume`, hardens, locks down the host, and removes the resume task):
   ```powershell
   .\server\Start-ADForge.ps1 -BlueprintPath .\exports\domain-blueprint.json -SignScripts
   ```
4. Retrieve generated initial credentials from gitignored `secrets/dsrm-recovery.txt`, `secrets/break-glass.txt`, and `secrets/initial-credentials.csv`, and review `docs/domain-handover-report.md`.

### Client Workstation (Windows 10/11)
1. Extract `client-bundle/` from `ad-forge-bundle.zip` onto the client.
2. Run as **Administrator**:
   ```powershell
   .\Join-Domain.ps1
   ```
3. After reboot, verify client hardening:
   ```powershell
   .\Verify-ClientSecurity.ps1
   ```

---

## Testing, Emulation & Bug-Fix Proof

Every layer of AD-Forge is continuously verified in GitHub Actions (`.github/workflows/ci.yml`) and documented with exact CLI outputs, commit hashes, and root-cause fixes in [**`docs/ENGINEERING-LOG.md`**](docs/ENGINEERING-LOG.md) (and visual UI QA screenshots in [**`docs/screenshots/`**](docs/screenshots/)).

| Verification Layer | Tooling / Suite | Result | Details |
| --- | --- | --- | --- |
| **Blueprint, Schema & Server Tests** | `pytest` (`tests/test_blueprint.py`, `tests/test_server.py`) | **14 / 14 Passed** | Presets, custom Top Admin/rules, HA dual-DNS ZIP injection, loopback bind, token auth |
| **API Fuzzing & Resilience (Scenario 9)** | `pytest` (`tests/test_fuzz.py`) | **18 / 18 Passed** | Missing/forged tokens, malformed JSON, traversal (`../`, `%2e%2e`, `%00`), XSS, `413` >1 MiB |
| **Python Static Security Scan** | `bandit -r app/ -ll` | **0 Findings** | `0` High / `0` Medium / `0` Low across `1,310` LOC (`0` `#nosec`) |
| **PowerShell AST & Security Lint** | `Parser::ParseFile` + `PSScriptAnalyzer` | **0 Errors / 0 Findings** | All `12` `.ps1`/`.psm1` files parsed cleanly; zero `IEX`, zero plaintext `SecureString` |
| **In-Memory AD Emulation (Scenarios 1–8)** | `Pester v5+/v6` (`tests/pester/`) | **8 / 8 Passed** | Stage 1→Reboot→Stage 2, Idempotency, Replica DC, JIT/Rollback, User Lifecycle, Fault Injection, Drift Audit, Client Join/Unjoin |
| **Visual UI QA** | Headless Chromium (`1440x900` @ 2x) | **5 / 5 Verified** | Full-page Nord captures in [`docs/screenshots/`](docs/screenshots/) |

### Running Tests Locally

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
bandit -r app/ -ll
pytest -v
```

```powershell
# PowerShell 7+ with Pester v5.5+
Invoke-Pester -Path ./tests/pester/ADForge.Emulation.Tests.ps1 -Output Detailed
```

---

## Disclaimer & Trademark Notice

- **Use at Your Own Risk:** This software is provided **"as is"**, without warranty of any kind, strictly for homelab, educational, and testing purposes. Always take full VM/system snapshots and validate every blueprint in an isolated lab environment before running against any live infrastructure.
- **Trademarks:** Microsoft, Windows, Windows Server, Active Directory, and PowerShell are registered trademarks of Microsoft Corporation. `ad-forge` is an independent open-source project and is not affiliated with, sponsored by, or endorsed by Microsoft.
- **License:** Released under the [MIT License](LICENSE) — Copyright (c) 2026 `SysNine`.
