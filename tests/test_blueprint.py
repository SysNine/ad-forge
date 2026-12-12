from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import jsonschema
import pytest

from app.blueprint import (
    HARDENING_KEYS,
    PROJECT_ROOT,
    SCENARIO_PACKS,
    build_blueprint,
    build_bundle_zip_bytes,
    export_bundle,
    sanitize_blueprint,
    validate_blueprint,
)

SCHEMA_PATH = PROJECT_ROOT / "schema" / "blueprint.schema.json"


def _load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


@pytest.mark.parametrize("scenario_id", list(SCENARIO_PACKS.keys()))
def test_all_scenario_presets_pass_schema_and_validator(scenario_id: str) -> None:
    schema = _load_schema()
    bp = build_blueprint(scenario_id)

    ok, errors = validate_blueprint(bp)
    assert ok, f"Unexpected validation errors for {scenario_id}: {errors}"
    jsonschema.validate(instance=bp, schema=schema)

    # All 13 defense-in-depth hardening controls default to True on Maximum Hardened
    assert bp["hardening_profile"] == "maximum_hardened"
    for key in HARDENING_KEYS:
        assert bp["hardening"][key] is True
    assert bp["hardening"]["host_execution_lockdown"] is True


def test_custom_top_admin_and_custom_permission_rule_with_jit() -> None:
    schema = _load_schema()
    bp = build_blueprint("homelab")
    bp["top_admin"] = {
        "username": "custom-t0-lead",
        "display_name": "Custom Tier-0 Operator",
        "tier0_group_name": "GRP-Tier0-CustomOps",
        "breakglass_admin": True,
    }
    bp["permissions"].append(
        {
            "id": "custom-devops-staging-smb",
            "name": "Custom DevOps Staging Share",
            "category": "SMB File Shares",
            "principal_group": "GRP-Dept-Engineering",
            "target": "\\\\DC01\\Staging",
            "access_level": "Modify (NTFS)",
            "risk_level": "medium",
            "enabled": True,
            "jit_hours": 6,
            "plain_english_impact": "Allows Engineering to deploy artifacts to the Staging share for 6 hours.",
            "explicitly_denied": "Blocked from Tier-0 shares and Domain Controllers.",
            "custom": True,
        }
    )

    ok, errors = validate_blueprint(bp)
    assert ok, errors
    jsonschema.validate(instance=bp, schema=schema)


def test_shell_injection_rejected_and_sanitized() -> None:
    bp = build_blueprint("homelab")
    bp["top_admin"]["username"] = "admin; whoami"
    bp["network"]["dc_hostname"] = "DC01$(calc)"

    ok, errors = validate_blueprint(bp)
    assert not ok
    assert any("Disallowed shell/control characters" in e for e in errors)

    cleaned = sanitize_blueprint(bp)
    assert ";" not in cleaned["top_admin"]["username"]
    assert "$" not in cleaned["network"]["dc_hostname"]


def test_jit_hours_bounds_validated() -> None:
    bp = build_blueprint("zero_trust")
    jit_rule = next(r for r in bp["permissions"] if r["category"] == "JIT Elevation")
    assert jit_rule["enabled"] is False
    assert jit_rule["jit_hours"] >= 1

    jit_rule["jit_hours"] = 999
    ok, errors = validate_blueprint(bp)
    assert not ok
    assert any("jit_hours" in e for e in errors)


def test_export_bundle_and_zip_archive(tmp_path: Path) -> None:
    bp = build_blueprint("small_office")
    bp["network"]["domain_fqdn"] = "lab.sysnine.internal"
    bp["network"]["static_ip"] = "10.44.0.10"
    result = export_bundle(bp, export_root=tmp_path)

    assert Path(result["blueprint_path"]).is_file()
    assert Path(result["zip_path"]).is_file()
    assert (tmp_path / "client-bundle" / "client-config.json").is_file()
    assert (tmp_path / "client-bundle" / "Join-Domain.ps1").is_file()
    assert (tmp_path / "client-bundle" / "Verify-ClientSecurity.ps1").is_file()
    assert (tmp_path / "client-bundle" / "Unjoin-Cleanup.ps1").is_file()

    zip_bytes = build_bundle_zip_bytes(bp)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = set(zf.namelist())
        assert "domain-blueprint.json" in names
        assert "client-bundle/client-config.json" in names
        assert "client-bundle/Join-Domain.ps1" in names
        assert "client-bundle/Verify-ClientSecurity.ps1" in names
        assert "client-bundle/Unjoin-Cleanup.ps1" in names

        cfg = json.loads(zf.read("client-bundle/client-config.json").decode("utf-8"))
        assert cfg["domain_fqdn"] == "lab.sysnine.internal"
        assert cfg["dc_ip"] == "10.44.0.10"

        for script_name in ("Join-Domain.ps1", "Verify-ClientSecurity.ps1", "Unjoin-Cleanup.ps1"):
            script_body = zf.read(f"client-bundle/{script_name}").decode("utf-8")
            assert "lab.sysnine.internal" in script_body
            assert "10.44.0.10" in script_body
            assert "corp.local" not in script_body
            assert "{{" not in script_body


def test_secondary_dc_validation_and_dual_dns_client_injection() -> None:
    schema = _load_schema()
    bp = build_blueprint("homelab")
    bp["network"]["domain_fqdn"] = "ha.sysnine.internal"
    bp["network"]["static_ip"] = "10.0.0.10"
    bp["network"]["enable_secondary_dc"] = True
    bp["network"]["secondary_dc_hostname"] = "DC02"
    bp["network"]["secondary_dc_ip"] = "10.0.0.11"

    ok, errors = validate_blueprint(bp)
    assert ok, errors
    jsonschema.validate(instance=bp, schema=schema)

    # Verify dual-DNS injected into Join-Domain.ps1 & client-config.json
    zip_bytes = build_bundle_zip_bytes(bp)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        cfg = json.loads(zf.read("client-bundle/client-config.json").decode("utf-8"))
        assert cfg["enable_secondary_dc"] is True
        assert cfg["secondary_dc_hostname"] == "DC02"
        assert cfg["secondary_dc_ip"] == "10.0.0.11"
        assert cfg["dns_servers"] == ["10.0.0.10", "10.0.0.11"]

        join_ps = zf.read("client-bundle/Join-Domain.ps1").decode("utf-8")
        assert '[string]$DcIp = "10.0.0.10"' in join_ps
        assert '[string]$SecondaryDcIp = "10.0.0.11"' in join_ps

    # Verify single-DNS when secondary DC disabled
    bp_single = build_blueprint("homelab")
    bp_single["network"]["enable_secondary_dc"] = False
    zip_single = build_bundle_zip_bytes(bp_single)
    with zipfile.ZipFile(io.BytesIO(zip_single), "r") as zf:
        cfg_s = json.loads(zf.read("client-bundle/client-config.json").decode("utf-8"))
        assert cfg_s["enable_secondary_dc"] is False
        assert cfg_s["secondary_dc_ip"] == ""
        assert cfg_s["dns_servers"] == [bp_single["network"]["static_ip"]]
        join_s = zf.read("client-bundle/Join-Domain.ps1").decode("utf-8")
        assert '[string]$SecondaryDcIp = ""' in join_s

    # Duplicate DC1/DC2 IP must be rejected
    bp_dup = build_blueprint("homelab")
    bp_dup["network"]["enable_secondary_dc"] = True
    bp_dup["network"]["secondary_dc_ip"] = bp_dup["network"]["static_ip"]
    ok_dup, err_dup = validate_blueprint(bp_dup)
    assert not ok_dup
    assert any("secondary_dc_ip" in e for e in err_dup)


def test_all_powershell_scripts_present() -> None:
    expected = [
        PROJECT_ROOT / "server" / "Start-ADForge.ps1",
        PROJECT_ROOT / "server" / "Add-ReplicaDC.ps1",
        PROJECT_ROOT / "server" / "Set-ADForgePermissions.ps1",
        PROJECT_ROOT / "server" / "Restore-ADForgeSnapshot.ps1",
        PROJECT_ROOT / "server" / "Protect-ADForgeHost.ps1",
        PROJECT_ROOT / "server" / "Test-ADSecurityPosture.ps1",
        PROJECT_ROOT / "server" / "Invoke-ADUserLifecycle.ps1",
        PROJECT_ROOT / "client" / "Join-Domain.ps1",
        PROJECT_ROOT / "client" / "Verify-ClientSecurity.ps1",
        PROJECT_ROOT / "client" / "Unjoin-Cleanup.ps1",
    ]
    for path in expected:
        assert path.is_file(), f"Missing PowerShell script: {path}"
