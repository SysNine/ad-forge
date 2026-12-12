"""Blueprint generation, presets, sanitization, validation, and ZIP bundle export for AD-Forge.

Uses only the Python standard library so the wizard runs anywhere without pip installs.
"""

from __future__ import annotations

import copy
import io
import json
import re
import shutil
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent

VALID_CATEGORIES = (
    "OU Delegation",
    "SMB File Shares",
    "Remote Access / RDP",
    "Privileged Groups",
    "JIT Elevation",
)
VALID_RISK_LEVELS = ("low", "medium", "high")
VALID_USER_ROLES = ("tier0_admin", "tier1_server_ops", "tier2_helpdesk", "standard_staff")

# Characters disallowed in identifiers/targets written into PowerShell/blueprint templates
DANGEROUS_SHELL_RE = re.compile(r"[;&|`$<>\"'\r\n\x00]")
PROSE_INJECTION_RE = re.compile(r"[;|`$<>\"\r\n\x00]")
PROSE_FIELDS = ("name", "display_name", "plain_english_impact", "explicitly_denied")
SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SAFE_NETBIOS_RE = re.compile(r"^[A-Za-z0-9-]{1,15}$")
SAFE_FQDN_RE = re.compile(r"^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$")
SAFE_DRIVE_RE = re.compile(r"^[A-Za-z]:$")

HARDENING_CONTROLS: List[Dict[str, str]] = [
    {
        "key": "disable_smbv1",
        "label": "Disable SMBv1 Protocol",
        "category": "Network & Transport",
        "severity": "high",
        "tooltip": "Completely removes SMBv1 server/client bindings to eliminate EternalBlue/WannaCry-class lateral movement.",
    },
    {
        "key": "enforce_smb_signing",
        "label": "Enforce SMB Signing",
        "category": "Network & Transport",
        "severity": "high",
        "tooltip": "Requires cryptographic signing on all SMB sessions to block NTLM relay and packet tampering attacks.",
    },
    {
        "key": "disable_llmnr_netbios_mdns",
        "label": "Disable LLMNR, NetBIOS & mDNS",
        "category": "Name Resolution",
        "severity": "high",
        "tooltip": "Stops LAN credential poisoning (Responder/MITM6) by forcing all name lookups through authenticated AD DNS.",
    },
    {
        "key": "lsa_protection_wdigest_off",
        "label": "LSA Protection (RunAsPPL) & WDigest Off",
        "category": "Credential Guard",
        "severity": "high",
        "tooltip": "Locks LSASS memory as Protected Process Light (RunAsPPL) and disables cleartext WDigest credential caching.",
    },
    {
        "key": "protected_users_and_aes256_kerberos",
        "label": "Protected Users & AES-256 Kerberos",
        "category": "Identity & Kerberos",
        "severity": "high",
        "tooltip": "Places Tier-0/1 admins into Protected Users (blocking NTLM and weak RC4/DES) and enforces AES-256 Kerberos.",
    },
    {
        "key": "ldap_signing_and_channel_binding",
        "label": "LDAP Signing & Channel Binding",
        "category": "Directory Services",
        "severity": "high",
        "tooltip": "Enforces signed LDAP binds and TLS channel binding tokens to prevent LDAP relay privilege escalation.",
    },
    {
        "key": "restrict_anonymous_ldap",
        "label": "Restrict Anonymous LDAP / Null Sessions",
        "category": "Directory Services",
        "severity": "high",
        "tooltip": "Blocks unauthenticated LDAP/SAM enumeration of users, groups, and domain password policy.",
    },
    {
        "key": "disable_dc_print_spooler",
        "label": "Disable DC Print Spooler",
        "category": "Attack Surface",
        "severity": "high",
        "tooltip": "Stops and disables the Print Spooler service on Domain Controllers to block PrintNightmare & coercion attacks.",
    },
    {
        "key": "fine_grained_password_policies",
        "label": "Fine-Grained Password Policies (PSO)",
        "category": "Identity & Kerberos",
        "severity": "medium",
        "tooltip": "Applies customizable admin/staff password lengths and rapid account lockout thresholds via AD PSOs.",
    },
    {
        "key": "powershell_script_block_logging",
        "label": "PowerShell Script Block & Module Logging",
        "category": "Detection & Telemetry",
        "severity": "medium",
        "tooltip": "Captures full de-obfuscated PowerShell script blocks (Event ID 4104) for incident forensics and auditing.",
    },
    {
        "key": "windows_firewall_lockdown",
        "label": "Windows Firewall Lockdown",
        "category": "Network & Transport",
        "severity": "high",
        "tooltip": "Enables Domain/Private/Public firewall profiles with least-privilege inbound rules restricted to AD subnets.",
    },
    {
        "key": "advanced_audit_policy_and_sysmon",
        "label": "Advanced Audit Policy & Sysmon Telemetry",
        "category": "Detection & Telemetry",
        "severity": "medium",
        "tooltip": "Enables high-signal Kerberos/Logon/DS-Access Event IDs and optional Sysmon endpoint telemetry.",
    },
    {
        "key": "host_execution_lockdown",
        "label": "Host Execution Lockdown (NTFS, AllSigned, DC Logon)",
        "category": "Host Lockdown",
        "severity": "high",
        "tooltip": "Locks NTFS ACLs on server/secrets/state/backups to SYSTEM & Tier-0, enforces AllSigned GPO, and denies non-Tier-0 DC logon.",
    },
]

HARDENING_KEYS: Tuple[str, ...] = tuple(c["key"] for c in HARDENING_CONTROLS)

HARDENING_PRESETS: Dict[str, Dict[str, bool]] = {
    "maximum_hardened": {k: True for k in HARDENING_KEYS},
    "balanced_homelab": {
        "disable_smbv1": True,
        "enforce_smb_signing": True,
        "disable_llmnr_netbios_mdns": True,
        "lsa_protection_wdigest_off": True,
        "protected_users_and_aes256_kerberos": True,
        "ldap_signing_and_channel_binding": True,
        "restrict_anonymous_ldap": True,
        "disable_dc_print_spooler": True,
        "fine_grained_password_policies": True,
        "powershell_script_block_logging": True,
        "windows_firewall_lockdown": False,
        "advanced_audit_policy_and_sysmon": False,
        "host_execution_lockdown": True,
    },
}

DEFAULT_PASSWORD_POLICY: Dict[str, int] = {
    "admin_min_length": 18,
    "staff_min_length": 14,
    "lockout_threshold": 5,
    "lockout_duration_min": 30,
}

SCENARIO_PACKS: Dict[str, Dict[str, Any]] = {
    "homelab": {
        "id": "homelab",
        "label": "Homelab & Home Lab",
        "tagline": "Fast single-DC lab with Tier-0/1/2 OUs, custom users, ABE shares, LAPS, and strong defaults.",
        "top_admin": {
            "username": "adforge-admin",
            "display_name": "AD-Forge Tier-0 Admin",
            "tier0_group_name": "GRP-Tier0-ADForgeAdmins",
            "breakglass_admin": True,
        },
        "network": {
            "domain_fqdn": "corp.local",
            "netbios_name": "CORP",
            "dc_hostname": "DC01",
            "static_ip": "192.168.10.10",
            "subnet_mask": "255.255.255.0",
            "gateway": "192.168.10.1",
            "reverse_dns_zone": True,
            "dns_forwarders": ["1.1.1.1", "9.9.9.9"],
            "enable_secondary_dc": False,
            "secondary_dc_hostname": "DC02",
            "secondary_dc_ip": "192.168.10.11",
        },
        "organization": {
            "departments": ["Infrastructure", "Security", "Engineering", "Operations"],
            "users": [
                {"username": "ops-01", "display_name": "Server Ops 01", "department": "Infrastructure", "role": "tier1_server_ops"},
                {"username": "hd-01", "display_name": "Helpdesk Tech 01", "department": "Operations", "role": "tier2_helpdesk"},
                {"username": "eng-01", "display_name": "Engineer 01", "department": "Engineering", "role": "standard_staff"},
                {"username": "sec-01", "display_name": "Security Analyst 01", "department": "Security", "role": "standard_staff"},
            ],
        },
        "storage": {
            "home_drive_letter": "V:",
            "home_share_root": "C:\\Shares\\Homes",
            "dept_drive_letter": "S:",
            "dept_share_root": "C:\\Shares\\Departments",
            "access_based_enumeration": True,
            "windows_laps": True,
            "bitlocker_ad_backup": True,
        },
        "hardening_profile": "maximum_hardened",
        "password_policy": copy.deepcopy(DEFAULT_PASSWORD_POLICY),
    },
    "small_office": {
        "id": "small_office",
        "label": "Small Office",
        "tagline": "Multi-department office domain with delegated Helpdesk, ABE shares, Windows LAPS, and BitLocker.",
        "top_admin": {
            "username": "adforge-admin",
            "display_name": "Primary Tier-0 Administrator",
            "tier0_group_name": "GRP-Tier0-ADForgeAdmins",
            "breakglass_admin": True,
        },
        "network": {
            "domain_fqdn": "corp.local",
            "netbios_name": "CORP",
            "dc_hostname": "DC01",
            "static_ip": "10.20.10.10",
            "subnet_mask": "255.255.255.0",
            "gateway": "10.20.10.1",
            "reverse_dns_zone": True,
            "dns_forwarders": ["1.1.1.1", "9.9.9.9"],
            "enable_secondary_dc": True,
            "secondary_dc_hostname": "DC02",
            "secondary_dc_ip": "10.20.10.11",
        },
        "organization": {
            "departments": ["IT", "Finance", "HR", "Engineering", "Sales"],
            "users": [
                {"username": "srvops-01", "display_name": "Server Ops 01", "department": "IT", "role": "tier1_server_ops"},
                {"username": "srvops-02", "display_name": "Server Ops 02", "department": "IT", "role": "tier1_server_ops"},
                {"username": "helpdesk-01", "display_name": "Helpdesk 01", "department": "IT", "role": "tier2_helpdesk"},
                {"username": "fin-01", "display_name": "Finance Lead 01", "department": "Finance", "role": "standard_staff"},
                {"username": "hr-01", "display_name": "HR Specialist 01", "department": "HR", "role": "standard_staff"},
                {"username": "eng-01", "display_name": "Software Engineer 01", "department": "Engineering", "role": "standard_staff"},
            ],
        },
        "storage": {
            "home_drive_letter": "V:",
            "home_share_root": "D:\\Shares\\Homes",
            "dept_drive_letter": "S:",
            "dept_share_root": "D:\\Shares\\Departments",
            "access_based_enumeration": True,
            "windows_laps": True,
            "bitlocker_ad_backup": True,
        },
        "hardening_profile": "maximum_hardened",
        "password_policy": copy.deepcopy(DEFAULT_PASSWORD_POLICY),
    },
    "zero_trust": {
        "id": "zero_trust",
        "label": "Strict Zero-Trust Enterprise",
        "tagline": "Strict Tiered Administration, JIT-only privileged elevation, BreakGlass isolation, and 13/13 hardening.",
        "top_admin": {
            "username": "zt-tier0-admin",
            "display_name": "Zero-Trust Tier-0 Lead",
            "tier0_group_name": "GRP-Tier0-ZeroTrustAdmins",
            "breakglass_admin": True,
        },
        "network": {
            "domain_fqdn": "ad.corp.internal",
            "netbios_name": "CORPZT",
            "dc_hostname": "ZT-DC01",
            "static_ip": "10.0.100.10",
            "subnet_mask": "255.255.255.0",
            "gateway": "10.0.100.1",
            "reverse_dns_zone": True,
            "dns_forwarders": ["9.9.9.9", "1.1.1.1"],
            "enable_secondary_dc": True,
            "secondary_dc_hostname": "ZT-DC02",
            "secondary_dc_ip": "10.0.100.11",
        },
        "organization": {
            "departments": ["SecOps", "Platform", "Identity", "Compliance", "Finance"],
            "users": [
                {"username": "t0-backup", "display_name": "Tier-0 Secondary", "department": "Identity", "role": "tier0_admin"},
                {"username": "t1-plat-01", "display_name": "Platform Ops 01", "department": "Platform", "role": "tier1_server_ops"},
                {"username": "t2-hd-01", "display_name": "Endpoint Helpdesk 01", "department": "SecOps", "role": "tier2_helpdesk"},
                {"username": "sec-01", "display_name": "SecOps Analyst 01", "department": "SecOps", "role": "standard_staff"},
                {"username": "comp-01", "display_name": "Compliance Auditor 01", "department": "Compliance", "role": "standard_staff"},
            ],
        },
        "storage": {
            "home_drive_letter": "V:",
            "home_share_root": "D:\\Shares\\Homes",
            "dept_drive_letter": "S:",
            "dept_share_root": "D:\\Shares\\Departments",
            "access_based_enumeration": True,
            "windows_laps": True,
            "bitlocker_ad_backup": True,
        },
        "hardening_profile": "maximum_hardened",
        "password_policy": {
            "admin_min_length": 20,
            "staff_min_length": 16,
            "lockout_threshold": 4,
            "lockout_duration_min": 45,
        },
    },
}


def sanitize_text(value: Any, max_len: int = 240) -> str:
    """Strip shell/PowerShell metacharacters and control chars to prevent injection."""
    cleaned = DANGEROUS_SHELL_RE.sub("", str(value or ""))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_len]


def sanitize_blueprint(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Return a deeply sanitized copy of a blueprint payload."""
    bp = copy.deepcopy(raw)
    if not isinstance(bp, dict):
        return bp

    bp["schema_version"] = sanitize_text(bp.get("schema_version", "1.1.0"), 24)
    bp["generated_by"] = "SysNine/ad-forge"
    bp["scenario"] = sanitize_text(bp.get("scenario", "homelab"), 40)

    if isinstance(bp.get("top_admin"), dict):
        ta = bp["top_admin"]
        ta["username"] = sanitize_text(ta.get("username", "adforge-admin"), 64)
        ta["display_name"] = sanitize_text(ta.get("display_name", "AD-Forge Tier-0 Admin"), 120)
        ta["tier0_group_name"] = sanitize_text(ta.get("tier0_group_name", "GRP-Tier0-ADForgeAdmins"), 64)
        ta["breakglass_admin"] = bool(ta.get("breakglass_admin", True))

    if isinstance(bp.get("network"), dict):
        net = bp["network"]
        net["domain_fqdn"] = sanitize_text(net.get("domain_fqdn", "corp.local"), 120).lower()
        net["netbios_name"] = sanitize_text(net.get("netbios_name", "CORP"), 15).upper()
        net["dc_hostname"] = sanitize_text(net.get("dc_hostname", "DC01"), 63)
        net["static_ip"] = sanitize_text(net.get("static_ip", ""), 45)
        net["subnet_mask"] = sanitize_text(net.get("subnet_mask", ""), 45)
        net["gateway"] = sanitize_text(net.get("gateway", ""), 45)
        net["reverse_dns_zone"] = bool(net.get("reverse_dns_zone", True))
        net["enable_secondary_dc"] = bool(net.get("enable_secondary_dc", False))
        net["secondary_dc_hostname"] = sanitize_text(net.get("secondary_dc_hostname", "DC02"), 63) or "DC02"
        net["secondary_dc_ip"] = sanitize_text(net.get("secondary_dc_ip", ""), 45)
        if isinstance(net.get("dns_forwarders"), list):
            net["dns_forwarders"] = [sanitize_text(ip, 45) for ip in net["dns_forwarders"] if str(ip).strip()]

    if isinstance(bp.get("organization"), dict):
        org = bp["organization"]
        if isinstance(org.get("departments"), list):
            org["departments"] = [sanitize_text(d, 64) for d in org["departments"] if sanitize_text(d, 64)]
        if isinstance(org.get("users"), list):
            clean_users = []
            for u in org["users"]:
                if not isinstance(u, dict):
                    continue
                uname = sanitize_text(u.get("username", ""), 64)
                if not uname:
                    continue
                clean_users.append(
                    {
                        "username": uname,
                        "display_name": sanitize_text(u.get("display_name", uname), 120),
                        "department": sanitize_text(u.get("department", ""), 64),
                        "role": sanitize_text(u.get("role", "standard_staff"), 32),
                    }
                )
            org["users"] = clean_users

    if isinstance(bp.get("storage"), dict):
        st = bp["storage"]
        st["home_drive_letter"] = sanitize_text(st.get("home_drive_letter", "V:"), 4).upper()
        st["home_share_root"] = sanitize_text(st.get("home_share_root", "C:\\Shares\\Homes"), 160)
        st["dept_drive_letter"] = sanitize_text(st.get("dept_drive_letter", "S:"), 4).upper()
        st["dept_share_root"] = sanitize_text(st.get("dept_share_root", "C:\\Shares\\Departments"), 160)
        st["access_based_enumeration"] = bool(st.get("access_based_enumeration", True))
        st["windows_laps"] = bool(st.get("windows_laps", True))
        st["bitlocker_ad_backup"] = bool(st.get("bitlocker_ad_backup", True))

    if isinstance(bp.get("permissions"), list):
        clean_perms = []
        for rule in bp["permissions"]:
            if not isinstance(rule, dict):
                continue
            jit = rule.get("jit_hours")
            clean_perms.append(
                {
                    "id": sanitize_text(rule.get("id", ""), 80),
                    "name": sanitize_text(rule.get("name", ""), 140),
                    "category": sanitize_text(rule.get("category", ""), 40),
                    "principal_group": sanitize_text(rule.get("principal_group", ""), 120),
                    "target": sanitize_text(rule.get("target", ""), 200),
                    "access_level": sanitize_text(rule.get("access_level", ""), 140),
                    "risk_level": sanitize_text(rule.get("risk_level", "medium"), 16).lower(),
                    "enabled": bool(rule.get("enabled", False)),
                    "jit_hours": int(jit) if isinstance(jit, (int, float)) and jit > 0 else None,
                    "plain_english_impact": sanitize_text(rule.get("plain_english_impact", ""), 400),
                    "explicitly_denied": sanitize_text(rule.get("explicitly_denied", ""), 240),
                    "custom": bool(rule.get("custom", False)),
                }
            )
        bp["permissions"] = clean_perms

    return bp


def generate_default_permissions(
    domain_fqdn: str = "corp.local",
    departments: Optional[List[str]] = None,
    scenario: str = "homelab",
    tier0_group_name: str = "GRP-Tier0-ADForgeAdmins",
    dc_hostname: str = "DC01",
    home_drive: str = "V:",
    dept_drive: str = "S:",
) -> List[Dict[str, Any]]:
    """Build least-privilege permission rules dynamically driven by blueprint settings."""
    dn = ",".join(f"DC={part}" for part in domain_fqdn.split(".") if part)
    dept_list = departments or ["Infrastructure", "Security", "Engineering"]
    primary_dept = dept_list[0] if dept_list else "Engineering"
    strict = scenario == "zero_trust"

    return [
        {
            "id": "perm-helpdesk-pwd-reset",
            "name": "Tier-2 Helpdesk Password Reset & Unlock",
            "category": "OU Delegation",
            "principal_group": "GRP-Tier2-Helpdesk",
            "target": f"OU=Departments,{dn}",
            "access_level": "Reset Password + Unlock Account",
            "risk_level": "low",
            "enabled": True,
            "jit_hours": None,
            "plain_english_impact": (
                "Grants Helpdesk technicians delegated password-reset and unlock rights strictly on "
                "standard department users inside OU=Departments."
            ),
            "explicitly_denied": f"Explicitly denied from modifying {tier0_group_name}, Tier-0, or Tier-1 accounts.",
            "custom": False,
        },
        {
            "id": "perm-tier2-workstation-join",
            "name": "Tier-2 Workstation Domain Join & LAPS Read",
            "category": "OU Delegation",
            "principal_group": "GRP-Tier2-Helpdesk",
            "target": f"OU=Workstations,OU=_Tier2,{dn}",
            "access_level": "Create Computer Objects + Read LAPS Password",
            "risk_level": "medium",
            "enabled": True,
            "jit_hours": None,
            "plain_english_impact": (
                "Allows Helpdesk to join Windows 10/11 endpoints into OU=Workstations and retrieve "
                "encrypted per-machine Windows LAPS local admin passwords."
            ),
            "explicitly_denied": "Cannot join servers, modify GPOs, or read Tier-0/Tier-1 server LAPS secrets.",
            "custom": False,
        },
        {
            "id": "perm-tier1-member-servers",
            "name": "Tier-1 Server Ops Member Server Management",
            "category": "OU Delegation",
            "principal_group": "GRP-Tier1-ServerOps",
            "target": f"OU=MemberServers,OU=_Tier1,{dn}",
            "access_level": "Manage Computer Objects + Link Tier-1 GPOs",
            "risk_level": "medium",
            "enabled": True,
            "jit_hours": None,
            "plain_english_impact": (
                "Delegates member server administration to Tier-1 operators while maintaining strict "
                "isolation between member servers and Domain Controllers."
            ),
            "explicitly_denied": "Explicitly blocked from Domain Controllers OU, Schema, and Tier-0 objects.",
            "custom": False,
        },
        {
            "id": "perm-smb-dept-abe",
            "name": f"Department SMB Shares ({dept_drive} Drive — ABE Enabled for {len(dept_list)} Depts)",
            "category": "SMB File Shares",
            "principal_group": f"GRP-Dept-{primary_dept} (+ per-dept groups)",
            "target": f"\\\\{dc_hostname}\\Departments\\* ({dept_drive})",
            "access_level": "Modify (NTFS) + Access-Based Enumeration",
            "risk_level": "low",
            "enabled": True,
            "jit_hours": None,
            "plain_english_impact": (
                f"Maps {dept_drive} to department folders where users only see and edit folders matching "
                "their own department security group."
            ),
            "explicitly_denied": "Cross-department shares are hidden by ABE and denied at the NTFS ACL layer.",
            "custom": False,
        },
        {
            "id": "perm-smb-home-drives",
            "name": f"Private User Home Drives ({home_drive} Drive)",
            "category": "SMB File Shares",
            "principal_group": "Authenticated Users (Creator-Owner)",
            "target": f"\\\\{dc_hostname}\\Homes\\%USERNAME% ({home_drive})",
            "access_level": "Owner Full Control (Isolated)",
            "risk_level": "low",
            "enabled": True,
            "jit_hours": None,
            "plain_english_impact": (
                f"Provisions a private home directory per user on {home_drive} owned exclusively by the user "
                "and SYSTEM."
            ),
            "explicitly_denied": "Peers and standard users cannot list or read other users' home folders.",
            "custom": False,
        },
        {
            "id": "perm-rdp-tier1-servers",
            "name": "Tier-1 Restricted Admin RDP to Member Servers",
            "category": "Remote Access / RDP",
            "principal_group": "GRP-Tier1-ServerOps",
            "target": "OU=MemberServers (NLA + Restricted Admin)",
            "access_level": "Remote Desktop Users (NLA Enforced)",
            "risk_level": "medium",
            "enabled": not strict,
            "jit_hours": 4 if strict else None,
            "plain_english_impact": (
                "Permits Tier-1 operators to RDP into member servers with Network Level Authentication. "
                "Staged by default in Zero-Trust mode until JIT requested."
            ),
            "explicitly_denied": "Explicitly denied RDP and interactive logon on Domain Controllers.",
            "custom": False,
        },
        {
            "id": "perm-tier0-protected-users",
            "name": f"Tier-0 Protected Users & DC Isolation ({tier0_group_name})",
            "category": "Privileged Groups",
            "principal_group": tier0_group_name,
            "target": f"OU=_Tier0,{dn} + Protected Users",
            "access_level": "Tier-0 Control Plane + Deny Tier-1/2 Logon",
            "risk_level": "high",
            "enabled": True,
            "jit_hours": None,
            "plain_english_impact": (
                f"Enrolls {tier0_group_name} into Protected Users (disabling NTLM/RC4) and enforces "
                "GPO Deny Logon policies on Tier-1 servers and Tier-2 workstations."
            ),
            "explicitly_denied": "Non-Tier-0 groups are denied local and RDP logon on Domain Controllers.",
            "custom": False,
        },
        {
            "id": "perm-jit-domain-admin",
            "name": "Just-In-Time (JIT) Domain Admin Elevation",
            "category": "JIT Elevation",
            "principal_group": tier0_group_name,
            "target": f"CN=Domain Admins,CN=Users,{dn}",
            "access_level": "Time-Bound Domain Admin Membership",
            "risk_level": "high",
            "enabled": False,
            "jit_hours": 2,
            "plain_english_impact": (
                "Keeps Domain Admins empty at rest. When enabled for an incident or schema change, "
                "membership automatically expires after the configured JIT timer."
            ),
            "explicitly_denied": "Tier-1, Tier-2, and Standard Staff are never eligible for Domain Admin elevation.",
            "custom": False,
        },
        {
            "id": "perm-jit-server-maintenance",
            "name": "JIT Tier-1 Emergency Maintenance Window",
            "category": "JIT Elevation",
            "principal_group": "GRP-Tier1-ServerOps",
            "target": "Local Administrators (Member Servers)",
            "access_level": "Time-Bound Local Admin via Auto-Revoke",
            "risk_level": "high",
            "enabled": False,
            "jit_hours": 4,
            "plain_english_impact": (
                "Grants temporary local administrator privileges on member servers during approved "
                "maintenance windows and automatically revokes access when the JIT timer expires."
            ),
            "explicitly_denied": "Never applies to Domain Controllers or Tier-0 infrastructure.",
            "custom": False,
        },
    ]


def build_blueprint(scenario_id: str = "homelab") -> Dict[str, Any]:
    """Generate a complete schema-valid domain blueprint for a Scenario Pack."""
    pack = copy.deepcopy(SCENARIO_PACKS.get(scenario_id, SCENARIO_PACKS["homelab"]))
    hardening_profile = pack["hardening_profile"]
    hardening = copy.deepcopy(
        HARDENING_PRESETS.get(hardening_profile, HARDENING_PRESETS["maximum_hardened"])
    )
    permissions = generate_default_permissions(
        domain_fqdn=pack["network"]["domain_fqdn"],
        departments=pack["organization"]["departments"],
        scenario=pack["id"],
        tier0_group_name=pack["top_admin"]["tier0_group_name"],
        dc_hostname=pack["network"]["dc_hostname"],
        home_drive=pack["storage"]["home_drive_letter"],
        dept_drive=pack["storage"]["dept_drive_letter"],
    )

    return {
        "schema_version": "1.1.0",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generated_by": "SysNine/ad-forge",
        "scenario": pack["id"],
        "top_admin": pack["top_admin"],
        "network": pack["network"],
        "organization": pack["organization"],
        "storage": pack["storage"],
        "permissions": permissions,
        "hardening_profile": hardening_profile,
        "password_policy": pack["password_policy"],
        "hardening": hardening,
    }


def _is_valid_ipv4(value: str) -> bool:
    parts = value.strip().split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit():
            return False
        num = int(p)
        if num < 0 or num > 255:
            return False
    return True


def _contains_shell_injection(obj: Any, path: str = "") -> List[str]:
    """Check raw input strings for disallowed shell/PowerShell metacharacters."""
    findings: List[str] = []
    if isinstance(obj, str):
        leaf = path.rsplit(".", 1)[-1]
        pattern = PROSE_INJECTION_RE if leaf in PROSE_FIELDS else DANGEROUS_SHELL_RE
        if pattern.search(obj):
            findings.append(f"Disallowed shell/control characters in '{path}'")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{path}.{k}" if path else str(k)
            findings.extend(_contains_shell_injection(v, sub))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(_contains_shell_injection(item, f"{path}[{idx}]"))
    return findings


def validate_blueprint(data: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Validate a blueprint dictionary and return (is_valid, error_messages)."""
    errors: List[str] = []

    if not isinstance(data, dict):
        return False, ["Blueprint payload must be a JSON object."]

    missing_keys = [
        req
        for req in (
            "schema_version",
            "scenario",
            "top_admin",
            "network",
            "organization",
            "storage",
            "permissions",
            "password_policy",
            "hardening",
        )
        if req not in data
    ]
    if missing_keys:
        return False, [f"Missing required top-level key: '{k}'" for k in missing_keys]

    errors.extend(_contains_shell_injection(data))

    ta = data["top_admin"]
    if not SAFE_IDENTIFIER_RE.match(str(ta.get("username", ""))):
        errors.append("top_admin.username must be 1-64 safe characters (A-Z, 0-9, ., _, -)")
    if not str(ta.get("display_name", "")).strip():
        errors.append("top_admin.display_name is required")
    if not SAFE_IDENTIFIER_RE.match(str(ta.get("tier0_group_name", ""))):
        errors.append("top_admin.tier0_group_name must be 1-64 safe characters (A-Z, 0-9, ., _, -)")
    if not isinstance(ta.get("breakglass_admin"), bool):
        errors.append("top_admin.breakglass_admin must be a boolean")

    net = data["network"]
    fqdn = str(net.get("domain_fqdn", "")).strip()
    if not SAFE_FQDN_RE.match(fqdn):
        errors.append("network.domain_fqdn must be a valid multi-label FQDN (e.g. corp.local)")
    if not SAFE_NETBIOS_RE.match(str(net.get("netbios_name", "")).strip()):
        errors.append("network.netbios_name must be 1-15 alphanumeric/hyphen characters")
    if not SAFE_IDENTIFIER_RE.match(str(net.get("dc_hostname", "")).strip()):
        errors.append("network.dc_hostname must be a valid hostname")
    for ip_field in ("static_ip", "subnet_mask", "gateway"):
        if not _is_valid_ipv4(str(net.get(ip_field, ""))):
            errors.append(f"network.{ip_field} must be a valid IPv4 address")
    if not isinstance(net.get("reverse_dns_zone"), bool):
        errors.append("network.reverse_dns_zone must be a boolean")
    enable_sec = net.get("enable_secondary_dc", False)
    if not isinstance(enable_sec, bool):
        errors.append("network.enable_secondary_dc must be a boolean")
    elif enable_sec:
        sec_host = str(net.get("secondary_dc_hostname", "")).strip()
        sec_ip = str(net.get("secondary_dc_ip", "")).strip()
        if not SAFE_IDENTIFIER_RE.match(sec_host):
            errors.append("network.secondary_dc_hostname must be a valid hostname when secondary DC is enabled")
        if sec_host.lower() == str(net.get("dc_hostname", "")).strip().lower():
            errors.append("network.secondary_dc_hostname must differ from network.dc_hostname")
        if not _is_valid_ipv4(sec_ip):
            errors.append("network.secondary_dc_ip must be a valid IPv4 address when secondary DC is enabled")
        elif sec_ip == str(net.get("static_ip", "")).strip():
            errors.append("network.secondary_dc_ip must differ from primary network.static_ip")
    forwarders = net.get("dns_forwarders", [])
    if not isinstance(forwarders, list) or not forwarders or not all(_is_valid_ipv4(str(ip)) for ip in forwarders):
        errors.append("network.dns_forwarders must be a non-empty list of valid IPv4 addresses")

    org = data["organization"]
    depts = org.get("departments", [])
    if not isinstance(depts, list) or not depts:
        errors.append("organization.departments must contain at least one department")
    users = org.get("users", [])
    if not isinstance(users, list):
        errors.append("organization.users must be a list")
    else:
        seen_users = set()
        for idx, u in enumerate(users):
            if not isinstance(u, dict):
                errors.append(f"organization.users[{idx}] must be an object")
                continue
            uname = str(u.get("username", "")).strip()
            if not SAFE_IDENTIFIER_RE.match(uname):
                errors.append(f"organization.users[{idx}].username is invalid")
            elif uname.lower() in seen_users:
                errors.append(f"Duplicate username in organization.users: '{uname}'")
            seen_users.add(uname.lower())
            if u.get("role") not in VALID_USER_ROLES:
                errors.append(f"organization.users[{idx}].role must be one of {VALID_USER_ROLES}")

    st = data["storage"]
    if not SAFE_DRIVE_RE.match(str(st.get("home_drive_letter", ""))):
        errors.append("storage.home_drive_letter must be a drive letter like V:")
    if not SAFE_DRIVE_RE.match(str(st.get("dept_drive_letter", ""))):
        errors.append("storage.dept_drive_letter must be a drive letter like S:")

    perms = data["permissions"]
    if not isinstance(perms, list) or not perms:
        errors.append("permissions must be a non-empty list of delegation rules")
    else:
        seen_ids = set()
        for idx, rule in enumerate(perms):
            if not isinstance(rule, dict):
                errors.append(f"permissions[{idx}] must be an object")
                continue
            rid = str(rule.get("id", "")).strip()
            if not SAFE_IDENTIFIER_RE.match(rid):
                errors.append(f"permissions[{idx}].id must be a valid identifier")
            elif rid in seen_ids:
                errors.append(f"Duplicate permission id: '{rid}'")
            seen_ids.add(rid)
            for field in ("name", "principal_group", "target", "access_level", "plain_english_impact"):
                if not str(rule.get(field, "")).strip():
                    errors.append(f"permissions[{idx}].{field} cannot be blank")
            if rule.get("category") not in VALID_CATEGORIES:
                errors.append(f"permissions[{idx}].category must be one of {VALID_CATEGORIES}")
            if rule.get("risk_level") not in VALID_RISK_LEVELS:
                errors.append(f"permissions[{idx}].risk_level must be one of {VALID_RISK_LEVELS}")
            if not isinstance(rule.get("enabled"), bool):
                errors.append(f"permissions[{idx}].enabled must be a boolean")
            jit = rule.get("jit_hours")
            if jit is not None and (not isinstance(jit, (int, float)) or jit <= 0 or jit > 72):
                errors.append(f"permissions[{idx}].jit_hours must be null or between 1 and 72")

    pp = data["password_policy"]
    for key, low, high in (
        ("admin_min_length", 12, 64),
        ("staff_min_length", 8, 64),
        ("lockout_threshold", 3, 20),
        ("lockout_duration_min", 5, 1440),
    ):
        val = pp.get(key)
        if not isinstance(val, int) or val < low or val > high:
            errors.append(f"password_policy.{key} must be an integer between {low} and {high}")

    hardening = data["hardening"]
    if not isinstance(hardening, dict):
        errors.append("hardening must be an object")
    else:
        for key in HARDENING_KEYS:
            if key not in hardening or not isinstance(hardening[key], bool):
                errors.append(f"hardening.{key} must be a boolean")

    return len(errors) == 0, errors


def _build_client_config(blueprint: Dict[str, Any]) -> Dict[str, Any]:
    net = blueprint["network"]
    dn = ",".join(f"DC={part}" for part in net["domain_fqdn"].split(".") if part)
    sec_enabled = bool(net.get("enable_secondary_dc", False))
    sec_ip = str(net.get("secondary_dc_ip", "")).strip() if sec_enabled else ""
    sec_host = str(net.get("secondary_dc_hostname", "DC02")).strip() if sec_enabled else ""
    return {
        "domain_fqdn": net["domain_fqdn"],
        "netbios_name": net["netbios_name"],
        "dc_hostname": net["dc_hostname"],
        "dc_ip": net["static_ip"],
        "enable_secondary_dc": sec_enabled,
        "secondary_dc_hostname": sec_host,
        "secondary_dc_ip": sec_ip,
        "dns_servers": [net["static_ip"], sec_ip] if sec_ip else [net["static_ip"]],
        "target_ou": f"OU=Workstations,OU=_Tier2,{dn}",
        "home_drive": blueprint["storage"]["home_drive_letter"],
        "dept_drive": blueprint["storage"]["dept_drive_letter"],
        "windows_laps": blueprint["storage"]["windows_laps"],
        "harden_client": True,
        "enforce_smb_signing": blueprint["hardening"]["enforce_smb_signing"],
        "disable_smbv1": blueprint["hardening"]["disable_smbv1"],
        "disable_llmnr_netbios_mdns": blueprint["hardening"]["disable_llmnr_netbios_mdns"],
    }


def _client_readme_text(blueprint: Dict[str, Any]) -> str:
    net = blueprint["network"]
    return (
        f"AD-Forge Zero-Touch Client Bundle ({net['domain_fqdn']})\n"
        f"Generated: {blueprint['generated_at']}\n\n"
        f"1. Copy this folder onto a Windows 10/11 client.\n"
        f"2. Run PowerShell as Administrator and execute:\n"
        f"     .\\Join-Domain.ps1\n"
        f"3. After reboot, verify client security posture:\n"
        f"     .\\Verify-ClientSecurity.ps1\n"
    )


def _render_client_script(script_text: str, blueprint: Dict[str, Any]) -> str:
    """Inject custom blueprint domain, DC1/DC2 IPs, target OU, and drive letters into client scripts."""
    cfg = _build_client_config(blueprint)
    replacements = {
        '"corp.local"': f'"{cfg["domain_fqdn"]}"',
        '"192.168.10.10"': f'"{cfg["dc_ip"]}"',
        '[string]$SecondaryDcIp = ""': f'[string]$SecondaryDcIp = "{cfg["secondary_dc_ip"]}"',
        '"OU=Workstations,OU=_Tier2,DC=corp,DC=local"': f'"{cfg["target_ou"]}"',
        '"V:"': f'"{cfg["home_drive"]}"',
        '"S:"': f'"{cfg["dept_drive"]}"',
    }
    rendered = script_text
    for default_token, custom_val in replacements.items():
        rendered = rendered.replace(default_token, custom_val)
    return rendered


def export_bundle(blueprint: Dict[str, Any], export_root: Optional[Path] = None) -> Dict[str, Any]:
    """Validate and write domain-blueprint.json + pre-configured client-bundle/ + ad-forge-bundle.zip."""
    clean = sanitize_blueprint(blueprint)
    ok, errors = validate_blueprint(clean)
    if not ok:
        raise ValueError("; ".join(errors))

    target_dir = (export_root or (PROJECT_ROOT / "exports")).resolve()
    client_bundle_dir = (target_dir / "client-bundle").resolve()
    blueprint_path = (target_dir / "domain-blueprint.json").resolve()
    zip_path = (target_dir / "ad-forge-bundle.zip").resolve()

    # Enforce strict path confinement within target_dir
    for candidate in (client_bundle_dir, blueprint_path, zip_path):
        candidate.relative_to(target_dir)

    target_dir.mkdir(parents=True, exist_ok=True)
    client_bundle_dir.mkdir(parents=True, exist_ok=True)

    clean["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    blueprint_path.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")

    client_cfg = _build_client_config(clean)
    (client_bundle_dir / "client-config.json").write_text(
        json.dumps(client_cfg, indent=2) + "\n", encoding="utf-8"
    )
    (client_bundle_dir / "README.txt").write_text(_client_readme_text(clean), encoding="utf-8")

    copied_scripts: List[str] = []
    client_src = PROJECT_ROOT / "client"
    for script_name in ("Join-Domain.ps1", "Verify-ClientSecurity.ps1", "Unjoin-Cleanup.ps1"):
        src_file = client_src / script_name
        if src_file.exists():
            rendered = _render_client_script(src_file.read_text(encoding="utf-8"), clean)
            (client_bundle_dir / script_name).write_text(rendered, encoding="utf-8")
            copied_scripts.append(script_name)

    zip_bytes = build_bundle_zip_bytes(clean)
    zip_path = target_dir / "ad-forge-bundle.zip"
    zip_path.write_bytes(zip_bytes)

    return {
        "blueprint_path": str(blueprint_path),
        "client_bundle_path": str(client_bundle_dir),
        "zip_path": str(zip_path),
        "files": [
            "domain-blueprint.json",
            "ad-forge-bundle.zip",
            "client-bundle/client-config.json",
            "client-bundle/README.txt",
            *[f"client-bundle/{s}" for s in copied_scripts],
        ],
    }


def build_bundle_zip_bytes(blueprint: Dict[str, Any]) -> bytes:
    """Create an in-memory ad-forge-bundle.zip containing blueprint + pre-configured client-bundle/."""
    clean = sanitize_blueprint(blueprint)
    ok, errors = validate_blueprint(clean)
    if not ok:
        raise ValueError("; ".join(errors))

    clean["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    client_cfg = _build_client_config(clean)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("domain-blueprint.json", json.dumps(clean, indent=2) + "\n")
        zf.writestr("client-bundle/client-config.json", json.dumps(client_cfg, indent=2) + "\n")
        zf.writestr("client-bundle/README.txt", _client_readme_text(clean))
        client_src = PROJECT_ROOT / "client"
        for script_name in ("Join-Domain.ps1", "Verify-ClientSecurity.ps1", "Unjoin-Cleanup.ps1"):
            src_file = client_src / script_name
            if src_file.exists():
                rendered = _render_client_script(src_file.read_text(encoding="utf-8"), clean)
                zf.writestr(f"client-bundle/{script_name}", rendered)
    return buf.getvalue()


def build_live_preview_state() -> Dict[str, Any]:
    """Return a richly populated Live Admin Console preview state (96/100 score)."""
    bp = build_blueprint("homelab")
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")

    controls_status = []
    for ctrl in HARDENING_CONTROLS:
        passing = ctrl["key"] != "advanced_audit_policy_and_sysmon"
        controls_status.append(
            {
                "key": ctrl["key"],
                "label": ctrl["label"],
                "category": ctrl["category"],
                "severity": ctrl["severity"],
                "tooltip": ctrl["tooltip"],
                "status": "pass" if passing else "warn",
                "detail": (
                    "Enforced on DC01 & verified via GPO"
                    if passing
                    else "Audit policies active; Sysmon pending on 1 endpoint (WS-LAB-03)"
                ),
            }
        )

    host_lockdown = {
        "ntfs_acls": {"status": "enforced", "detail": "Inheritance stripped; SYSTEM + Tier-0 only"},
        "dc_logon_lock": {"status": "enforced", "detail": "Deny Local & RDP Logon for non-Tier-0"},
        "script_signing": {"status": "enforced", "detail": "AllSigned GPO + local code-signing cert"},
    }

    dc_topology = {
        "ha_enabled": True,
        "replication_status": "healthy",
        "replication_failures": 0,
        "last_sync": "1m ago",
        "controllers": [
            {
                "hostname": "DC01.corp.local",
                "ip": "192.168.10.10",
                "role": "Primary DC (FSMO Holder + Global Catalog + DNS)",
                "inbound_sync": "Healthy (0 failures)",
                "outbound_sync": "Healthy (0 failures)",
                "status": "online",
            },
            {
                "hostname": "DC02.corp.local",
                "ip": "192.168.10.11",
                "role": "Secondary Replica DC (Global Catalog + Secondary DNS)",
                "inbound_sync": "Healthy (0 failures)",
                "outbound_sync": "Healthy (0 failures)",
                "status": "online",
            },
        ],
    }

    ou_tree = [
        {
            "tier": "Tier-0",
            "ou": "OU=_Tier0,DC=corp,DC=local",
            "description": "Domain Controllers (DC01 + DC02 HA), GRP-Tier0-ADForgeAdmins, Protected Users & BreakGlass-Admin",
            "objects": ["DC01 (Primary FSMO)", "DC02 (HA Replica GC)", "adforge-admin (Protected Users)", "BreakGlass-Admin (Offline/Sealed)"],
        },
        {
            "tier": "Tier-1",
            "ou": "OU=_Tier1,DC=corp,DC=local",
            "description": "Member Servers, File Shares & Tier-1 Server Ops",
            "objects": ["SRV-APP01", "SRV-FILE01 (SMB + ABE)", "ops-01"],
        },
        {
            "tier": "Tier-2",
            "ou": "OU=_Tier2,DC=corp,DC=local",
            "description": "Workstations, Delegated Helpdesk & Windows LAPS Endpoints",
            "objects": ["WS-ENG-01", "WS-SEC-02", "WS-LAB-03", "hd-01"],
        },
        {
            "tier": "Staff",
            "ou": "OU=Departments,DC=corp,DC=local",
            "description": "Standard Department Users (Infrastructure, Security, Engineering, Operations)",
            "objects": ["eng-01", "sec-01", "Mapped V: Home + S: ABE Shares"],
        },
    ]

    joined_clients = [
        {
            "hostname": "DC01.corp.local",
            "role": "Primary DC (Tier-0 FSMO)",
            "os": "Windows Server 2022 Datacenter",
            "ip": "192.168.10.10",
            "laps": "N/A (DC)",
            "bitlocker": "Escrowed",
            "status": "online",
            "last_seen": "Just now",
        },
        {
            "hostname": "DC02.corp.local",
            "role": "Replica DC (Tier-0 HA)",
            "os": "Windows Server 2022 Datacenter",
            "ip": "192.168.10.11",
            "laps": "N/A (DC)",
            "bitlocker": "Escrowed",
            "status": "online",
            "last_seen": "1m ago",
        },
        {
            "hostname": "SRV-APP01.corp.local",
            "role": "Member Server (Tier-1)",
            "os": "Windows Server 2022 Standard",
            "ip": "192.168.10.21",
            "laps": "Rotated (28d)",
            "bitlocker": "Escrowed",
            "status": "online",
            "last_seen": "2m ago",
        },
        {
            "hostname": "WS-ENG-01.corp.local",
            "role": "Workstation (Tier-2)",
            "os": "Windows 11 Pro 24H2",
            "ip": "192.168.10.101",
            "laps": "Active (LAPS)",
            "bitlocker": "Escrowed",
            "status": "online",
            "last_seen": "4m ago",
        },
        {
            "hostname": "WS-SEC-02.corp.local",
            "role": "Workstation (Tier-2)",
            "os": "Windows 11 Enterprise 24H2",
            "ip": "192.168.10.102",
            "laps": "Active (LAPS)",
            "bitlocker": "Escrowed",
            "status": "online",
            "last_seen": "5m ago",
        },
        {
            "hostname": "WS-LAB-03.corp.local",
            "role": "Workstation (Tier-2)",
            "os": "Windows 11 Pro 23H2",
            "ip": "192.168.10.103",
            "laps": "Active (LAPS)",
            "bitlocker": "Escrowed",
            "status": "warn",
            "last_seen": "14m ago",
        },
    ]

    audit_log = [
        f"[{now}] AUTH  guard     VERIFIED adforge-admin membership in GRP-Tier0-ADForgeAdmins",
        f"[{now}] INFO  snapshot  Exported pre-change ACL snapshot backups/acl-20261212-1255.json",
        f"[{now}] APPLY perm      ENABLED  perm-tier0-protected-users -> GRP-Tier0-ADForgeAdmins in Protected Users",
        f"[{now}] APPLY perm      ENABLED  perm-helpdesk-pwd-reset -> Delegated ResetPwd on OU=Departments,DC=corp,DC=local",
        f"[{now}] APPLY perm      ENABLED  perm-smb-dept-abe -> Configured ABE on \\\\DC01\\Departments (4 depts)",
        f"[{now}] STAGE perm      STAGED   perm-jit-domain-admin -> Domain Admins kept empty at rest (JIT 2h ready)",
        f"[{now}] LOCK  host      ENFORCED NTFS ACLs + AllSigned GPO + Deny Non-Tier-0 DC Logon",
        f"[{now}] AUDIT posture   SCORE    Security Posture verified at 96/100 (docs/domain-handover-report.md)",
    ]

    return {
        "domain_fqdn": bp["network"]["domain_fqdn"],
        "dc_hostname": bp["network"]["dc_hostname"],
        "top_admin": bp["top_admin"],
        "posture_score": 96,
        "passing_controls": 12,
        "total_controls": 13,
        "dc_topology": dc_topology,
        "host_lockdown": host_lockdown,
        "controls": controls_status,
        "permissions": bp["permissions"],
        "ou_tree": ou_tree,
        "joined_clients": joined_clients,
        "audit_log": audit_log,
    }
