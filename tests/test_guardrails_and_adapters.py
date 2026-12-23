"""Tests for target syntax validation, audit logging, and pinned adapter SHA-256 checks."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "nh-panel"))

from adapters import check_adapters, sha256_file  # noqa: E402
from guardrails import AuditLogger, validate_target_syntax  # noqa: E402
from models import AuditDecision, ExecutionMode  # noqa: E402


def test_validate_target_syntax_accepts_any_valid_target_and_blocks_metacharacters() -> None:
    assert validate_target_syntax("192.168.10.55") == "192.168.10.55"
    assert validate_target_syntax("8.8.8.8") == "8.8.8.8"
    assert validate_target_syntax("10.0.0.0/24") == "10.0.0.0/24"
    assert validate_target_syntax("Example.COM") == "example.com"

    with pytest.raises(ValueError):
        validate_target_syntax("192.168.10.5;whoami")

    with pytest.raises(ValueError):
        validate_target_syntax("")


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
