"""Integration tests for the hardened nh-panel HTTP server & API endpoints."""
from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "nh-panel"))

import app as panel_app  # noqa: E402


def _req(url: str, method: str = "GET", payload: dict | None = None, token: str = "") -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def test_panel_loopback_api_and_guardrails(tmp_path: Path) -> None:
    srv = panel_app.create_server("127.0.0.1", 0, audit_log_path=tmp_path / "audit.jsonl")
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        code, health = _req(f"{base}/api/health")
        assert code == 200
        assert health["ok"] is True

        # Any valid target (no allowlist gate) returns 200 dry-run preview
        code, remote_preview = _req(
            f"{base}/api/checks/run",
            method="POST",
            payload={"check_id": "tls_audit", "target": "8.8.8.8", "dry_run": True},
        )
        assert code == 200
        assert remote_preview["dry_run"] is True
        assert "[DRY-RUN]" in remote_preview["output"]

        # Shell metacharacters / invalid target syntax must still be blocked with 400
        code, blocked = _req(
            f"{base}/api/checks/run",
            method="POST",
            payload={"check_id": "tls_audit", "target": "8.8.8.8;id", "dry_run": True},
        )
        assert code == 400
        assert blocked["audit_entry"]["decision"] == "BLOCKED"

        # Loopback target in dry-run returns 200 preview
        code, preview = _req(
            f"{base}/api/checks/run",
            method="POST",
            payload={"check_id": "tls_audit", "target": "127.0.0.1", "dry_run": True},
        )
        assert code == 200
        assert preview["dry_run"] is True
        assert "[DRY-RUN]" in preview["output"]

        # NetHunter suite checks and 1-tap service/KeX toggles
        code, tools_res = _req(
            f"{base}/api/checks/run",
            method="POST",
            payload={"check_id": "nh_tools_inventory", "target": "127.0.0.1", "dry_run": False},
        )
        assert code == 200
        assert "tools" in json.loads(tools_res["output"])

        code, svc_res = _req(f"{base}/api/services/toggle", method="POST", payload={"action": "status"})
        assert code == 200
        assert svc_res["action"] == "status"

        code, kex_res = _req(f"{base}/api/kex/toggle", method="POST", payload={"action": "status"})
        assert code == 200
        assert kex_res["action"] == "status"

        # Pipeline endpoint normalizes Nmap XML to SARIF
        xml = (ROOT / "tests" / "fixtures" / "nmap_sample.xml").read_text(encoding="utf-8")
        code, pipe = _req(
            f"{base}/api/pipeline/run",
            method="POST",
            payload={"format": "sarif", "nmap_xml": xml},
        )
        assert code == 200
        sarif = json.loads(pipe["exported"])
        assert sarif["version"] == "2.1.0"

        code, audit = _req(f"{base}/api/audit-log")
        assert code == 200
        assert len(audit["entries"]) >= 3
    finally:
        srv.shutdown()
        srv.server_close()


def test_non_loopback_requires_token() -> None:
    try:
        panel_app.create_server("0.0.0.0", 0, auth_token="")
        assert False, "Expected RuntimeError when binding 0.0.0.0 without token"
    except RuntimeError:
        pass
