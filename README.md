# AD-Forge

Active Directory setup and hardening tool for Windows Server 2022 homelabs and Windows 10/11 clients.

You configure your domain, OUs, users, shares, permissions, and hardening toggles in a local web wizard, export a `domain-blueprint.json` + client bundle, and run the PowerShell scripts on Windows Server 2022 to build and lock down the domain. Everything in the web UI uses the Python 3 standard library, so it runs on macOS, Linux, or Windows with no `pip install`.

---

## How It Works

The local web UI exports a single `domain-blueprint.json` and a pre-configured `client-bundle/`. On Windows Server 2022, `server/*.ps1` reads that blueprint to promote AD DS + DNS, build Tier-0/1/2 OUs and shares, apply hardening GPOs, manage time-bound JIT elevation, and log sensitive actions to `logs/audit.jsonl` and the Windows Application Event Log.

See [**docs/ARCHITECTURE.md**](docs/ARCHITECTURE.md) for the full 5-stage deployment workflow and verification commands for each stage.

---

## Quick Start

### 1. Run the local web wizard

```bash
git clone https://github.com/SysNine/ad-forge.git
cd ad-forge
python3 app/server.py   # or: python app/server.py on Windows
```

Open `http://127.0.0.1:8443` (bound to localhost only, with a random per-run `X-ADForge-Token` required on POST routes):

1. Walk through the 5-step **Setup Wizard** to pick a starting preset, customize your Tier-0 admin, OUs, users, shares, permissions, and hardening toggles, then download `ad-forge-bundle.zip` (or write to `exports/`).
2. Switch to **Live Admin Console Preview** in the top bar to inspect how the post-deploy status view, hardening checks, and permission toggles look without needing a live DC running yet.

### 2. Build the Domain Controller (Windows Server 2022)

Copy the repo and your exported `exports/domain-blueprint.json` to your Windows Server 2022 VM, then open an elevated PowerShell prompt:

```powershell
# Preview changes without modifying the server
.\server\Start-ADForge.ps1 -BlueprintPath .\exports\domain-blueprint.json -DryRun

# Run Stage 1 (static IP + AD DS forest promote + reboot) and Stage 2 (OUs, users, GPOs, hardening)
.\server\Start-ADForge.ps1 -BlueprintPath .\exports\domain-blueprint.json -SignScripts
```

Generated passwords are saved locally to gitignored files under `secrets/` (`dsrm-recovery.txt`, `break-glass.txt`, `initial-credentials.csv`). A post-build summary is written to `docs/domain-handover-report.md`.

Optional scripts in `server/`:
- `Add-ReplicaDC.ps1` — Promotes a secondary DC (`DC02`) with Global Catalog + DNS and checks replication.
- `Set-ADForgePermissions.ps1` / `Restore-ADForgeSnapshot.ps1` — Toggles permission rules, schedules JIT auto-revocation tasks, and restores pre-change snapshots from `backups/`.
- `Invoke-ADUserLifecycle.ps1` — Onboards users (groups + `V:` home drive) or offboards them (disables account, scrambles password, strips groups, moves to `OU=_Disabled_Users`).
- `Protect-ADForgeHost.ps1` — Locks NTFS permissions on `server/`, `secrets/`, `state/`, and `backups/` to `SYSTEM`, `Administrators`, and your Tier-0 group; optionally signs `.ps1` files and denies non-Tier-0 DC logon.
- `Test-ADSecurityPosture.ps1` — Checks the live DC against the hardening controls and writes a 0–100 score to `state/posture.json`.

### 3. Join a Windows 10/11 client

Unzip `client-bundle/` from `ad-forge-bundle.zip` onto the client VM and run in an elevated PowerShell window:

```powershell
.\Join-Domain.ps1
```

After rebooting:

```powershell
.\Verify-ClientSecurity.ps1
```

To reset a lab VM back to a workgroup and DHCP DNS, run `.\Unjoin-Cleanup.ps1`.

---

## UI Walkthrough

### Step 1 — Preset, Tier-0 Admin, Network & Optional Secondary DC
Pick a baseline preset, set your Tier-0 admin account/group, enable an offline `BreakGlass-Admin` account, and configure single-DC or dual-DC networking.

![Setup Wizard Step 1](docs/screenshots/01-setup-wizard-step1.png)

### Step 2 — Departments, Users, Shares, LAPS & BitLocker
Add, rename, or remove department OUs, create users individually or in bulk, and configure `V:`/`S:` shares (with Access-Based Enumeration), Windows LAPS, and BitLocker AD key backup.

![Setup Wizard Step 2](docs/screenshots/02-setup-wizard-step2.png)

### Step 3 — Permissions, JIT Timers & Blast Radius
Toggle built-in or custom permission rules between **Enabled** and **Staged (Disabled)**, set JIT expiration timers, and check who gets access vs. who stays blocked in the Blast Radius drawer.

![Setup Wizard Step 3](docs/screenshots/03-setup-wizard-step3.png)

### Step 4 — Hardening Controls & Password Policy
Adjust Fine-Grained Password Policy (PSO) settings and toggle the 13 Windows Server 2022 hardening controls.

![Setup Wizard Step 4](docs/screenshots/04-setup-wizard-step4.png)

### Live Admin Console Preview
Mocked post-deploy view showing the security score, host lockdown checks, `DC01`/`DC02` replication status, hardening cards, permission toggles, OU layout, joined hosts, and `permissions-audit.log`.

![Live Admin Console Preview](docs/screenshots/05-live-admin-console.png)

---

## Hardening Controls

| Control Key | What It Does |
| --- | --- |
| `disable_smbv1` | Disables SMBv1 server/client bindings. |
| `enforce_smb_signing` | Requires SMB signing to block NTLM relay and tampering. |
| `disable_llmnr_netbios_mdns` | Turns off LLMNR/NetBIOS/mDNS to stop LAN poisoning (`Responder`/`MITM6`). |
| `lsa_protection_wdigest_off` | Turns on LSASS `RunAsPPL` and disables cleartext WDigest caching. |
| `protected_users_and_aes256_kerberos` | Adds Tier-0 admins to Protected Users and enforces AES-256 Kerberos. |
| `ldap_signing_and_channel_binding` | Requires signed LDAP binds and channel binding tokens. |
| `restrict_anonymous_ldap` | Blocks unauthenticated LDAP/SAM enumeration. |
| `disable_dc_print_spooler` | Stops and disables the Print Spooler service on Domain Controllers. |
| `fine_grained_password_policies` | Applies separate password lengths and lockout rules for admins and staff via AD PSOs. |
| `powershell_script_block_logging` | Turns on PowerShell Script Block logging (Event ID 4104). |
| `windows_firewall_lockdown` | Enables Domain, Private, and Public Windows Firewall profiles. |
| `advanced_audit_policy_and_sysmon` | Enables Kerberos/Logon/DS-Access audit subcategories (Sysmon optional). |
| `host_execution_lockdown` | Restricts NTFS ACLs on AD-Forge folders, sets `AllSigned` GPO, and blocks non-Tier-0 DC logon. |

---

## Running Tests

Tests run automatically in GitHub Actions (`.github/workflows/ci.yml`), and the full bug-fix history and test outputs are recorded in [docs/ENGINEERING-LOG.md](docs/ENGINEERING-LOG.md).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
bandit -r app/ -ll
pytest -v
```

```powershell
# Windows PowerShell 5.1+ or PowerShell 7+ with Pester v5.5+
Invoke-Pester -Path ./tests/pester/ADForge.Emulation.Tests.ps1 -Output Detailed
```

---

## Known Limitations & TODOs

- **Live Windows Server 2022 VM validation:** All PowerShell scripts are tested against an in-memory Pester mock suite (`tests/pester/`), but live `dcpromo` / `ADForge-Resume` reboot timing, real Windows LAPS schema updates, and `DC01 <-> DC02` DFSR replication still need a full multi-VM test pass before using outside a lab.
- **Live Admin Console telemetry:** On macOS/Linux (or any non-DC host), the Live Admin Console tab uses static mock data. Wiring it up to read live `state/posture.json` output or query a DC over WinRM is still on the TODO list.
- **No AD CS / automated Sysmon install yet:** `advanced_audit_policy_and_sysmon` turns on the Windows audit subcategories, but Sysmon itself and an internal AD CS CA (for LDAPS certificates) are not automated yet.

---

## Disclaimer & Trademark Notice

- **Use at Your Own Risk:** This software is provided **"as is"**, without warranty of any kind, for homelab, educational, and testing purposes. Snapshot your VMs and test in an isolated lab before running against anything you care about.
- **Trademarks:** Microsoft, Windows, Windows Server, Active Directory, and PowerShell are registered trademarks of Microsoft Corporation. `ad-forge` is an independent open-source project and is not affiliated with, sponsored by, or endorsed by Microsoft.
- **License:** [MIT License](LICENSE) — Copyright (c) 2026 `SysNine`.
