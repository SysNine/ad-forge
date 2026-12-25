"""HTTP API fuzz tests for app/server.py (auth, bad JSON, traversal, XSS, size limits)."""

from __future__ import annotations

import http.client
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Tuple
from urllib.parse import urlparse

import pytest

from app.blueprint import build_blueprint
from app.server import AppState, create_server


@pytest.fixture()
def fuzz_server(tmp_path: Path) -> Tuple[str, AppState]:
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


@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/blueprint/validate",
        "/api/blueprint/export",
        "/api/blueprint/export-zip",
        "/api/blueprint/generate-permissions",
        "/api/permissions/toggle",
    ],
)
def test_all_post_endpoints_block_missing_and_wrong_tokens(
    fuzz_server: Tuple[str, AppState], endpoint: str
) -> None:
    base_url, _ = fuzz_server
    for headers in (
        {"Content-Type": "application/json"},
        {"Content-Type": "application/json", "X-ADForge-Token": "forged-token"},
    ):
        req = urllib.request.Request(
            f"{base_url}{endpoint}",
            data=b"{}",
            method="POST",
            headers=headers,
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req)
        assert exc.value.code == 403


@pytest.mark.parametrize(
    "bad_body",
    [
        b"{not valid json",
        b"[1, 2, 3]",
        b"null",
        b'{"top_admin": "not-an-object"}',
        b"",
    ],
)
def test_malformed_json_and_wrong_types_handled_gracefully(
    fuzz_server: Tuple[str, AppState], bad_body: bytes
) -> None:
    base_url, state = fuzz_server
    req = urllib.request.Request(
        f"{base_url}/api/blueprint/validate",
        data=bad_body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-ADForge-Token": state.session_token,
        },
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req)
    assert exc.value.code in (400, 422)


@pytest.mark.parametrize(
    "traversal_path",
    [
        "/../../etc/passwd",
        "/../server/Start-ADForge.ps1",
        "/%2e%2e/README.md",
        "/%2e%2e/%2e%2e/etc/hosts",
        "/..\\server\\Start-ADForge.ps1",
        "/index.html%00.txt",
    ],
)
def test_path_traversal_variants_strictly_blocked(
    fuzz_server: Tuple[str, AppState], traversal_path: str
) -> None:
    base_url, _ = fuzz_server
    parsed = urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port)
    conn.request("GET", traversal_path)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", errors="replace")
    conn.close()
    assert resp.status in (403, 404)
    assert "Start-ADForge" not in body
    assert "root:x:" not in body


def test_xss_payloads_in_custom_permission_rule_rejected_or_stripped(
    fuzz_server: Tuple[str, AppState]
) -> None:
    base_url, state = fuzz_server
    bp = build_blueprint("homelab")
    bp["permissions"].append(
        {
            "id": "custom-xss-test",
            "name": "<script>alert(1)</script> Rule",
            "category": "SMB File Shares",
            "principal_group": "GRP-Dept-Engineering",
            "target": "\\\\DC01\\Apps",
            "access_level": "Read",
            "risk_level": "low",
            "enabled": True,
            "jit_hours": None,
            "plain_english_impact": "<img src=x onerror=alert(1)>",
            "explicitly_denied": "Blocked from Tier-0",
            "custom": True,
        }
    )

    req = urllib.request.Request(
        f"{base_url}/api/blueprint/validate",
        data=json.dumps(bp).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-ADForge-Token": state.session_token,
        },
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req)
    assert exc.value.code == 422


def test_oversized_payload_rejected_with_413(fuzz_server: Tuple[str, AppState]) -> None:
    base_url, state = fuzz_server
    parsed = urlparse(base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port)
    conn.request(
        "POST",
        "/api/blueprint/export",
        body=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(1_500_000),
            "X-ADForge-Token": state.session_token,
        },
    )
    resp = conn.getresponse()
    resp.read()
    conn.close()
    assert resp.status == 413


def test_toggle_permission_rejects_invalid_jit_hours_and_non_object_body(
    fuzz_server: Tuple[str, AppState]
) -> None:
    base_url, state = fuzz_server
    for bad_payload in (
        b'{"id": "perm-jit-domain-admin", "enabled": true, "jit_hours": "abc"}',
        b'{"id": "perm-jit-domain-admin", "enabled": true, "jit_hours": 999}',
        b'{"id": "perm-jit-domain-admin", "enabled": true, "jit_hours": true}',
        b"[1, 2, 3]",
    ):
        req = urllib.request.Request(
            f"{base_url}/api/permissions/toggle",
            data=bad_payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-ADForge-Token": state.session_token,
            },
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req)
        assert exc.value.code == 400
