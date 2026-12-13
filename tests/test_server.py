from __future__ import annotations

import io
import json
import threading
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Tuple

import pytest

from app.blueprint import build_blueprint
from app.server import AppState, create_server


@pytest.fixture()
def live_server(tmp_path: Path) -> Tuple[str, AppState]:
    audit_log = tmp_path / "logs" / "permissions-audit.log"
    httpd, state = create_server(host="127.0.0.1", port=0, export_dir=tmp_path, audit_log_path=audit_log)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)


def test_server_refuses_wildcard_bind() -> None:
    with pytest.raises(ValueError, match="127.0.0.1"):
        create_server(host="0.0.0.0", port=0)


def test_health_presets_and_injected_token_in_index(live_server: Tuple[str, AppState]) -> None:
    base_url, state = live_server

    with urllib.request.urlopen(f"{base_url}/health") as resp:
        assert resp.status == 200
        body = json.loads(resp.read().decode("utf-8"))
        assert body["status"] == "ok"
        assert body["token_protected"] is True

    with urllib.request.urlopen(f"{base_url}/") as resp:
        html = resp.read().decode("utf-8")
        assert resp.status == 200
        assert f'content="{state.session_token}"' in html
        assert "AD-Forge" in html

    with urllib.request.urlopen(f"{base_url}/api/preview-state") as resp:
        preview = json.loads(resp.read().decode("utf-8"))
        assert preview["posture_score"] == 96
        assert preview["host_lockdown"]["ntfs_acls"]["status"] == "enforced"
        assert preview["dc_topology"]["ha_enabled"] is True
        assert preview["dc_topology"]["replication_failures"] == 0
        dc_hosts = [dc["hostname"] for dc in preview["dc_topology"]["controllers"]]
        assert "DC01.corp.local" in dc_hosts and "DC02.corp.local" in dc_hosts


def test_post_endpoints_require_valid_session_token(live_server: Tuple[str, AppState]) -> None:
    base_url, state = live_server
    bp = build_blueprint("homelab")

    req_no_token = urllib.request.Request(
        f"{base_url}/api/blueprint/validate",
        data=json.dumps(bp).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req_no_token)
    assert exc_info.value.code == 403

    req_ok = urllib.request.Request(
        f"{base_url}/api/blueprint/validate",
        data=json.dumps(bp).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-ADForge-Token": state.session_token,
        },
    )
    with urllib.request.urlopen(req_ok) as resp:
        assert resp.status == 200
        assert json.loads(resp.read().decode("utf-8"))["valid"] is True


def test_export_zip_and_live_permission_toggle(live_server: Tuple[str, AppState]) -> None:
    base_url, state = live_server
    bp = build_blueprint("zero_trust")

    req_zip = urllib.request.Request(
        f"{base_url}/api/blueprint/export-zip",
        data=json.dumps(bp).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-ADForge-Token": state.session_token,
        },
    )
    with urllib.request.urlopen(req_zip) as resp:
        assert resp.status == 200
        assert resp.headers["Content-Type"] == "application/zip"
        with zipfile.ZipFile(io.BytesIO(resp.read()), "r") as zf:
            assert "domain-blueprint.json" in zf.namelist()
            assert "client-bundle/Join-Domain.ps1" in zf.namelist()

    for desired in (True, False):
        req_toggle = urllib.request.Request(
            f"{base_url}/api/permissions/toggle",
            data=json.dumps({"id": "perm-jit-domain-admin", "enabled": desired, "jit_hours": 2}).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-ADForge-Token": state.session_token,
            },
        )
        with urllib.request.urlopen(req_toggle) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["rule"]["enabled"] is desired
            assert "perm-jit-domain-admin" in data["audit_entry"]
            assert data["audit_entry"] == data["audit_log"][-1]

    assert state.audit_log_path.is_file()
    log_text = state.audit_log_path.read_text(encoding="utf-8")
    assert "ENABLED  perm-jit-domain-admin" in log_text
    assert "STAGED   perm-jit-domain-admin" in log_text

    assert state.audit_jsonl_path.is_file()
    jsonl_records = [json.loads(line) for line in state.audit_jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(jsonl_records) == 2
    for rec in jsonl_records:
        assert set(rec.keys()) == {"timestamp", "actor", "action", "target", "details", "status"}
        assert rec["status"] == "SUCCESS"
    assert [r["action"] for r in jsonl_records] == ["jit_privilege_grant", "jit_privilege_revoke"]

    # Seed a failure hardening record and verify /api/audit-trail filtering + last-50 cap
    state.append_audit_jsonl("adforge-admin", "security_hardening", "DC01", "SMBv1 check failed", status="FAILURE")
    with urllib.request.urlopen(f"{base_url}/api/audit-trail?limit=50") as resp:
        trail = json.loads(resp.read().decode("utf-8"))
        assert resp.status == 200
        assert trail["total"] == 3
        assert len(trail["entries"]) == 3
        assert trail["entries"][0]["action"] == "security_hardening"

    with urllib.request.urlopen(f"{base_url}/api/audit-trail?action=jit_privilege_grant") as resp:
        filtered = json.loads(resp.read().decode("utf-8"))
        assert len(filtered["entries"]) == 1
        assert filtered["entries"][0]["action"] == "jit_privilege_grant"

    with urllib.request.urlopen(f"{base_url}/api/audit-trail?status=FAILURE") as resp:
        failed = json.loads(resp.read().decode("utf-8"))
        assert len(failed["entries"]) == 1
        assert failed["entries"][0]["status"] == "FAILURE"


def test_security_headers_path_traversal_and_body_size_limit(live_server: Tuple[str, AppState]) -> None:
    base_url, state = live_server

    with urllib.request.urlopen(f"{base_url}/") as resp:
        assert "default-src 'self'" in resp.headers["Content-Security-Policy"]
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["Referrer-Policy"] == "no-referrer"

    import http.client
    from urllib.parse import urlparse

    parsed = urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port)
    conn.request("GET", "/../server/Start-ADForge.ps1")
    trav_resp = conn.getresponse()
    trav_resp.read()
    assert trav_resp.status in (403, 404)

    conn.request(
        "POST",
        "/api/blueprint/validate",
        body=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(2_000_000),
            "X-ADForge-Token": state.session_token,
        },
    )
    large_resp = conn.getresponse()
    large_resp.read()
    assert large_resp.status == 413
    conn.close()
