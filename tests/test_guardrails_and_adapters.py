"""Tests for allowlist enforcement, audit logging, and pinned adapter SHA-256 checks."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "nh-panel"))

from adapters import check_adapters, sha256_file  # noqa: E402
from guardrails import AuditLogger, TargetAllowlist  # noqa: E402
from models import AllowlistRule, AuditDecision, ExecutionMode  # noqa: E402


def test_allowlist_blocks_out_of_scope_and_metacharacters() -> None:
    al = TargetAllowlist([AllowlistRule("192.168.10.0/24", "lab-lan")])
    ok, _ = al.is_allowed("192.168.10.55")
    assert ok

    bad, msg = al.is_allowed("192.168.11.55")
    assert not bad
    assert "outside" in msg.lower()

    inj, _ = al.is_allowed("192.168.10.5;whoami")
    assert not inj


def test_audit_logger_persists_jsonl(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_file)
    logger.record("tls_audit", "10.0.0.9", ExecutionMode.DRY_RUN, AuditDecision.BLOCKED, "blocked", "none")
    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    assert "BLOCKED" in lines[0]


def test_adapter_manifest_verification_and_fallback(tmp_path: Path) -> None:
    fake_bin = tmp_path / "nmap.tar.bz2"
    fake_bin.write_bytes(b"tampered-payload")
    assert len(sha256_file(fake_bin)) == 64

    statuses = check_adapters(
        manifest_path=ROOT / "adapters" / "manifest.json",
        staged_archives={"nmap-defensive": fake_bin},
        which_fn=lambda _name: None,
    )
    by_id = {s.id: s for s in statuses}
    assert by_id["nmap-defensive"].state == "CHECKSUM_MISMATCH"
    assert by_id["lynis-audit"].state == "FALLBACK_ACTIVE"
