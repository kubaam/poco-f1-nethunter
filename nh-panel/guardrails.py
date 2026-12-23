"""Defensive guardrails: target syntax validation and UTC audit logging."""
from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from models import AuditDecision, AuditLogEntry, ExecutionMode

_SHELL_META_RE = re.compile(r"[;&|`$><\\\n\r\t\x00'\"\(\)\{\}\[\]*?~!]")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_target_syntax(raw: str) -> str:
    """Validate that a target is a clean IPv4/IPv6, CIDR, or RFC-1123 hostname."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Target must not be empty.")
    if _SHELL_META_RE.search(cleaned) or " " in cleaned:
        raise ValueError("Target contains disallowed whitespace or shell metacharacters.")
    try:
        ipaddress.ip_network(cleaned, strict=False)
        return cleaned
    except ValueError:
        pass
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass
    if _HOSTNAME_RE.fullmatch(cleaned):
        return cleaned.lower()
    raise ValueError(f"Invalid IP, CIDR, or hostname format: '{cleaned}'.")


class AuditLogger:
    """Structured UTC audit ledger persisted to JSONL when a path is provided."""

    def __init__(self, log_path: Path | None = None, max_entries: int = 500) -> None:
        self._log_path = log_path
        self._max_entries = max_entries
        self._entries: list[AuditLogEntry] = []

    def record(
        self,
        action_id: str,
        target: str,
        mode: ExecutionMode,
        decision: AuditDecision,
        summary: str,
        rollback_hint: str,
    ) -> AuditLogEntry:
        entry = AuditLogEntry(
            id=uuid.uuid4().hex[:12],
            timestamp_utc=utc_now_iso(),
            action_id=action_id,
            target=target,
            mode=mode,
            decision=decision,
            summary=summary,
            rollback_hint=rollback_hint,
        )
        self._entries.append(entry)
        if len(self._entries) > self._max_entries:
            self._entries = self._entries[-self._max_entries:]
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry.to_dict()) + "\n")
        return entry

    def list_entries(self) -> list[AuditLogEntry]:
        return list(reversed(self._entries))
