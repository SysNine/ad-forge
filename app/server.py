#!/usr/bin/env python3
"""Local-only stdlib HTTP server for the AD-Forge web UI (127.0.0.1 + X-ADForge-Token)."""

from __future__ import annotations

import argparse
import json
import mimetypes
import secrets
import sys
import threading
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, unquote, urlparse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.blueprint import (
    HARDENING_CONTROLS,
    HARDENING_PRESETS,
    SCENARIO_PACKS,
    build_blueprint,
    build_bundle_zip_bytes,
    build_live_preview_state,
    export_bundle,
    generate_default_permissions,
    sanitize_blueprint,
    validate_blueprint,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
ALLOWED_LOCAL_HOSTS = ("127.0.0.1", "localhost")
MAX_POST_BODY_BYTES = 1_048_576  # 1 MiB cap to avoid unbounded rfile.read() on POST
CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


class PayloadTooLargeError(ValueError):
    pass


class AppState:
    def __init__(
        self,
        export_dir: Optional[Path] = None,
        session_token: Optional[str] = None,
        audit_log_path: Optional[Path] = None,
    ) -> None:
        self._lock = threading.Lock()
        self.export_dir = export_dir
        self.session_token: str = session_token or secrets.token_urlsafe(32)
        self.audit_log_path: Path = audit_log_path or (PROJECT_ROOT / "logs" / "permissions-audit.log")
        self.audit_jsonl_path: Path = self.audit_log_path.parent / "audit.jsonl"
        self.preview_state: Dict[str, Any] = build_live_preview_state()

    def verify_token(self, provided: Optional[str]) -> bool:
        if not provided:
            return False
        return secrets.compare_digest(provided.strip(), self.session_token)

    def get_preview(self) -> Dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self.preview_state))

    def _append_audit_file(self, entry: str) -> None:
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(entry + "\n")

    def append_audit_jsonl(
        self,
        actor: str,
        action: str,
        target: str,
        details: str,
        status: str = "SUCCESS",
    ) -> Dict[str, str]:
        record = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "actor": actor,
            "action": action,
            "target": target,
            "details": details,
            "status": status if status in ("SUCCESS", "FAILURE") else "SUCCESS",
        }
        self.audit_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, separators=(",", ":")) + "\n")
        return record

    def read_audit_trail(
        self,
        limit: int = 50,
        action_filter: str = "",
        status_filter: str = "",
    ) -> Dict[str, Any]:
        capped = max(1, min(limit, 200))
        all_entries: list[Dict[str, Any]] = []
        actions_seen: set[str] = set()
        if self.audit_jsonl_path.is_file():
            for raw in self.audit_jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(item, dict):
                    continue
                act = str(item.get("action", ""))
                if act:
                    actions_seen.add(act)
                if action_filter and act != action_filter:
                    continue
                if status_filter and str(item.get("status", "")).upper() != status_filter.upper():
                    continue
                all_entries.append(item)
        recent = list(reversed(all_entries[-capped:]))
        return {
            "entries": recent,
            "total": len(all_entries),
            "actions": sorted(actions_seen),
        }

    def toggle_permission(
        self,
        rule_id: str,
        enabled: bool,
        jit_hours: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._lock:
            for rule in self.preview_state["permissions"]:
                if rule["id"] == rule_id:
                    rule["enabled"] = bool(enabled)
                    if jit_hours is not None:
                        rule["jit_hours"] = int(jit_hours)
                    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    action = "ENABLED " if rule["enabled"] else "STAGED  "
                    jit_note = f" (JIT auto-expire: {rule['jit_hours']}h)" if rule.get("jit_hours") else ""
                    entry = f"[{ts}] LIVE  perm      {action} {rule_id} -> {rule['principal_group']}{jit_note}"
                    self._append_audit_file(entry)
                    if rule.get("category") == "JIT Elevation":
                        jsonl_action = "jit_privilege_grant" if rule["enabled"] else "jit_privilege_revoke"
                    else:
                        jsonl_action = "permission_enable" if rule["enabled"] else "permission_disable"
                    actor = str(self.preview_state.get("top_admin", {}).get("username") or "adforge-admin")
                    self.append_audit_jsonl(
                        actor=actor,
                        action=jsonl_action,
                        target=str(rule.get("target", rule_id)),
                        details=f"Rule {rule_id}: {rule['principal_group']}{jit_note}",
                        status="SUCCESS",
                    )
                    self.preview_state["audit_log"].append(entry)
                    self.preview_state["audit_log"] = self.preview_state["audit_log"][-60:]
                    return {
                        "rule": dict(rule),
                        "audit_entry": entry,
                        "audit_log": list(self.preview_state["audit_log"]),
                    }
            return None


def make_handler(app_state: AppState) -> type[BaseHTTPRequestHandler]:
    class ADForgeHandler(BaseHTTPRequestHandler):
        server_version = "AD-Forge/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            print(f"[ad-forge] {self.address_string()} - {format % args}")

        def _send_security_headers(self) -> None:
            self.send_header("Content-Security-Policy", CSP_HEADER)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")

        def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, status_code: int, content_type: str, body: bytes, filename: Optional[str] = None) -> None:
            self.send_response(status_code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0") or "0"
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header") from exc
            if length < 0:
                raise ValueError("Negative Content-Length header")
            if length > MAX_POST_BODY_BYTES:
                raise PayloadTooLargeError(f"Request body exceeds {MAX_POST_BODY_BYTES} byte limit")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def _require_session_token(self) -> bool:
            provided = self.headers.get("X-ADForge-Token")
            if not app_state.verify_token(provided):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Missing or invalid X-ADForge-Token header"},
                )
                return False
            return True

        def _serve_index_with_token(self) -> None:
            index_path = STATIC_DIR / "index.html"
            html = index_path.read_text(encoding="utf-8")
            token_meta = f'<meta name="adforge-token" content="{app_state.session_token}" />'
            html = html.replace("<!-- ADFORGE_TOKEN_META -->", token_meta, 1)
            self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", html.encode("utf-8"))

        def _serve_static(self, rel_path: str) -> None:
            decoded = unquote(rel_path)
            if "\x00" in decoded or "\\" in decoded or ".." in Path(decoded).parts:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid path"})
                return
            safe_rel = decoded.lstrip("/") or "index.html"
            if safe_rel == "index.html":
                self._serve_index_with_token()
                return
            static_root = STATIC_DIR.resolve()
            candidate = (static_root / safe_rel).resolve()
            try:
                candidate.relative_to(static_root)
            except ValueError:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Path traversal blocked"})
                return
            if not candidate.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            mime, _ = mimetypes.guess_type(str(candidate))
            self._send_bytes(HTTPStatus.OK, f"{mime or 'application/octet-stream'}; charset=utf-8", candidate.read_bytes())

        def do_GET(self) -> None:  # noqa: N802
            parsed_url = urlparse(self.path)
            path = parsed_url.path

            if path == "/health":
                self._send_json(
                    HTTPStatus.OK,
                    {"status": "ok", "service": "ad-forge", "bind": "127.0.0.1", "token_protected": True},
                )
                return

            if path == "/api/presets":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "scenarios": SCENARIO_PACKS,
                        "hardening_controls": HARDENING_CONTROLS,
                        "hardening_presets": HARDENING_PRESETS,
                        "default_blueprint": build_blueprint("homelab"),
                    },
                )
                return

            if path == "/api/preview-state":
                self._send_json(HTTPStatus.OK, app_state.get_preview())
                return

            if path == "/api/audit-trail":
                qs = parse_qs(parsed_url.query)
                try:
                    limit = int((qs.get("limit") or ["50"])[0])
                except ValueError:
                    limit = 50
                action_filter = (qs.get("action") or [""])[0].strip()
                status_filter = (qs.get("status") or [""])[0].strip()
                self._send_json(
                    HTTPStatus.OK,
                    app_state.read_audit_trail(
                        limit=limit,
                        action_filter=action_filter,
                        status_filter=status_filter,
                    ),
                )
                return

            if path == "/favicon.ico":
                self.send_response(HTTPStatus.NO_CONTENT)
                self._send_security_headers()
                self.end_headers()
                return

            if path in ("/", "/index.html"):
                self._serve_index_with_token()
                return

            self._serve_static(path)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path

            if not self._require_session_token():
                return

            try:
                body = self._read_json_body()
            except PayloadTooLargeError as exc:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": str(exc)})
                return
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
                return

            if path == "/api/blueprint/generate-permissions":
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Request body must be a JSON object"})
                    return
                rules = generate_default_permissions(
                    domain_fqdn=str(body.get("domain_fqdn", "corp.local")),
                    departments=body.get("departments") or ["Infrastructure"],
                    scenario=str(body.get("scenario", "homelab")),
                    tier0_group_name=str(body.get("tier0_group_name", "GRP-Tier0-ADForgeAdmins")),
                    dc_hostname=str(body.get("dc_hostname", "DC01")),
                    home_drive=str(body.get("home_drive", "V:")),
                    dept_drive=str(body.get("dept_drive", "S:")),
                )
                self._send_json(HTTPStatus.OK, {"permissions": rules})
                return

            if path == "/api/blueprint/validate":
                ok, errors = validate_blueprint(body)
                self._send_json(
                    HTTPStatus.OK if ok else HTTPStatus.UNPROCESSABLE_ENTITY,
                    {"valid": ok, "errors": errors},
                )
                return

            if path == "/api/blueprint/export":
                clean = sanitize_blueprint(body)
                ok, errors = validate_blueprint(clean)
                if not ok:
                    self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"valid": False, "errors": errors})
                    return
                result = export_bundle(clean, export_root=app_state.export_dir)
                self._send_json(HTTPStatus.OK, {"exported": True, **result})
                return

            if path == "/api/blueprint/export-zip":
                clean = sanitize_blueprint(body)
                ok, errors = validate_blueprint(clean)
                if not ok:
                    self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"valid": False, "errors": errors})
                    return
                zip_bytes = build_bundle_zip_bytes(clean)
                self._send_bytes(
                    HTTPStatus.OK,
                    "application/zip",
                    zip_bytes,
                    filename="ad-forge-bundle.zip",
                )
                return

            if path == "/api/permissions/toggle":
                if not isinstance(body, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Request body must be a JSON object"})
                    return
                rule_id = str(body.get("id", "")).strip()
                enabled = bool(body.get("enabled", False))
                jit_hours = body.get("jit_hours")
                if jit_hours is not None:
                    if isinstance(jit_hours, bool):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "jit_hours must be an integer between 1 and 72"})
                        return
                    try:
                        jit_hours = int(jit_hours)
                    except (TypeError, ValueError):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "jit_hours must be an integer between 1 and 72"})
                        return
                    if jit_hours < 1 or jit_hours > 72:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "jit_hours must be between 1 and 72"})
                        return
                updated = app_state.toggle_permission(rule_id, enabled, jit_hours=jit_hours)
                if updated is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown rule id: {rule_id}"})
                    return
                self._send_json(HTTPStatus.OK, updated)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})

    return ADForgeHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8443,
    export_dir: Optional[Path] = None,
    session_token: Optional[str] = None,
    audit_log_path: Optional[Path] = None,
) -> tuple[ThreadingHTTPServer, AppState]:
    if host not in ALLOWED_LOCAL_HOSTS:
        raise ValueError("AD-Forge strictly binds to localhost (127.0.0.1) only; 0.0.0.0 is forbidden.")
    state = AppState(export_dir=export_dir, session_token=session_token, audit_log_path=audit_log_path)
    handler = make_handler(state)
    return ThreadingHTTPServer((host, port), handler), state


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the local AD-Forge web UI.")
    parser.add_argument("--port", type=int, default=8443, help="Local port on 127.0.0.1 (default: 8443)")
    args = parser.parse_args()

    httpd, state = create_server(host="127.0.0.1", port=args.port)
    print(f"AD-Forge UI running at http://127.0.0.1:{args.port} (localhost only)")
    print(f"One-time session token: {state.session_token}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down AD-Forge server...")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
