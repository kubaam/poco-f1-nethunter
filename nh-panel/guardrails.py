"""Defensive guardrails: explicit target allowlist validation and UTC audit logging."""
from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from models import AllowlistRule, AuditDecision, AuditLogEntry, ExecutionMode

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


class TargetAllowlist:
    """Explicit target scope gate. Blocks any target not explicitly allowlisted."""

    def __init__(self, initial_rules: list[AllowlistRule] | None = None) -> None:
        self._rules: dict[str, AllowlistRule] = {}
        defaults = initial_rules or [
            AllowlistRule("127.0.0.1/32", "local-loopback-v4", utc_now_iso()),
            AllowlistRule("::1/128", "local-loopback-v6", utc_now_iso()),
            AllowlistRule("localhost", "local-host", utc_now_iso()),
        ]
        for r in defaults:
            self.add(r.value, r.label, r.added_utc or utc_now_iso())

    def add(self, value: str, label: str = "lab-target", added_utc: str = "") -> AllowlistRule:
        norm = validate_target_syntax(value)
        rule = AllowlistRule(value=norm, label=label.strip() or "lab-target", added_utc=added_utc or utc_now_iso())
        self._rules[norm] = rule
        return rule

    def remove(self, value: str) -> bool:
        norm = validate_target_syntax(value)
        return self._rules.pop(norm, None) is not None

    def list_rules(self) -> list[AllowlistRule]:
        return list(self._rules.values())

    def is_allowed(self, target: str) -> tuple[bool, str]:
        try:
            norm = validate_target_syntax(target)
        except ValueError as exc:
            return False, str(exc)

        if norm in self._rules:
            return True, f"Matched exact allowlist rule '{norm}'."

        # Check IP / CIDR containment against all network rules.
        try:
            cand_net = ipaddress.ip_network(norm, strict=False)
            for rule_val in self._rules:
                try:
                    allowed_net = ipaddress.ip_network(rule_val, strict=False)
                except ValueError:
                    continue
                if cand_net.version == allowed_net.version and cand_net.subnet_of(allowed_net):
                    return True, f"Target {norm} is within allowlisted scope {rule_val}."
        except ValueError:
            pass

        return False, (
            f"Target '{norm}' is outside the explicit lab allowlist. "
            "Add it to the allowlist before running any active check."
        )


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
