"""Shared typed data models for the NH Commander defensive companion panel & pipeline."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]


class ExecutionMode(str, Enum):
    DRY_RUN = "DRY_RUN"
    LIVE = "LIVE"
    MOCKED = "MOCKED"


class AuditDecision(str, Enum):
    ALLOWED = "ALLOWED"
    BLOCKED = "BLOCKED"
    PREVIEWED = "PREVIEWED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class AllowlistRule:
    value: str
    label: str = "lab-target"
    added_utc: str = ""


@dataclass(frozen=True)
class DeviceInventory:
    kernel: str
    crypto_state: str
    selinux_mode: str
    wlan_ip: str
    external_adapter: str | None
    chroot_present: bool
    gpt_healthy: bool | None
    ssh_password_auth: str
    services: dict[str, bool] = field(default_factory=dict)
    listening_ports: list[str] = field(default_factory=list)
    provenance: str = "MOCKED_FIXTURE"


@dataclass(frozen=True)
class Finding:
    fingerprint: str
    rule_id: str
    title: str
    severity: Severity
    category: str
    asset: str
    evidence: str
    what_it_checks: str
    risk_context: str
    remediation: str
    safe_rollback: str
    source_tool: str
    confidence: float = 0.9
    sources: tuple[str, ...] = ()
    duplicate_count: int = 1
    port: int | None = None

    def priority_score(self) -> float:
        sev_weight = {
            Severity.CRITICAL: 100.0,
            Severity.HIGH: 75.0,
            Severity.MEDIUM: 45.0,
            Severity.LOW: 20.0,
            Severity.INFO: 5.0,
        }[self.severity]
        return round(sev_weight * max(0.1, min(1.0, self.confidence)), 2)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["priority_score"] = self.priority_score()
        d["sources"] = list(self.sources or (self.source_tool,))
        return d


@dataclass(frozen=True)
class PipelineStageResult:
    stage: str
    status: str
    input_count: int
    output_count: int
    notes: str


@dataclass(frozen=True)
class PipelineReport:
    generated_utc: str
    provenance: str
    inventory: DeviceInventory
    stages: list[PipelineStageResult]
    findings: list[Finding]
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_utc": self.generated_utc,
            "provenance": self.provenance,
            "inventory": asdict(self.inventory),
            "stages": [asdict(s) for s in self.stages],
            "metrics": self.metrics,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class AuditLogEntry:
    id: str
    timestamp_utc: str
    action_id: str
    target: str
    mode: ExecutionMode
    decision: AuditDecision
    summary: str
    rollback_hint: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp_utc": self.timestamp_utc,
            "action_id": self.action_id,
            "target": self.target,
            "mode": self.mode.value,
            "decision": self.decision.value,
            "summary": self.summary,
            "rollback_hint": self.rollback_hint,
        }


@dataclass(frozen=True)
class AdapterStatus:
    id: str
    name: str
    version: str
    required_binary: str
    expected_sha256: str
    license: str
    binary_found: bool
    binary_path: str | None
    checksum_verified: bool | None
    state: str
    what_it_checks: str
    fallback_behavior: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
