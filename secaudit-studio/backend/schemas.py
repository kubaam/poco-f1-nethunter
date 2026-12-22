from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


TransportType = Literal["wifi", "ble", "lan", "web", "rf"]
PostureType = Literal["pass", "warn", "fail", "unsupported"]
DiffStatusType = Literal["new", "unchanged", "drifted", "missing"]
ScopeTagType = Literal["VERIFIED_SCOPE_NOTE", "WARN_UNVERIFIED_SCOPE"]
WizardStateType = Literal["TARGET", "PREFLIGHT", "RUNNING", "PARSED_OUTPUT", "REMEDIATION"]
JobStatusType = Literal["queued", "running", "completed", "failed", "aborted", "unsupported"]

WsEventType = Literal[
    "job.queued",
    "job.started",
    "job.log",
    "job.progress",
    "job.completed",
    "job.error",
    "inventory.diff",
    "preflight.status",
    "rf.capabilities",
]


class NormalizedAsset(BaseModel):
    asset_id: str
    authorization_note_id: str | None = None
    transport: TransportType
    identifier: str
    first_seen_utc: str
    last_seen_utc: str
    security_posture: PostureType
    diff_status: DiffStatusType
    evidence_sha256: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class RemediationItem(BaseModel):
    remediation_id: str
    title: str
    transport: TransportType
    severity: Literal["critical", "high", "medium", "low", "info"]
    cvss_score: float = Field(ge=0.0, le=10.0)
    cvss_vector_summary: str
    badge: Literal["PASS", "WARN", "FAIL", "UNSUPPORTED"]
    plain_english: str
    technical_detail: str
    fix_steps: list[str]
    evidence_sha256: str
    asset_identifier: str


class CommandTrace(BaseModel):
    argv: list[str]
    return_code: int | None
    duration_ms: int
    attempts: int
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""
    timed_out: bool = False
    error: str | None = None


class RfAdapterCapability(BaseModel):
    interface: str
    phy: str
    transport: Literal["wifi", "ble"]
    driver: str
    bus_id: str
    bus_type: str
    chipset: str
    bands_ghz: list[str] = Field(default_factory=list)
    tx_chains: int | None = None
    rx_chains: int | None = None
    ht_supported: bool = False
    vht_supported: bool = False
    he_supported: bool = False
    dfs_supported: bool = False
    monitor_mode_supported: bool = False
    monitor_active: bool = False
    tx_power_dbm: float | None = None
    injection_capable: bool | None = None
    injection_reason: str = "UNSUPPORTED"
    channel_switch_latency_ms: float | None = None
    supported_modes: list[str] = Field(default_factory=list)
    rfkill_blocked: bool = False
    circuit_breaker_open: bool = False
    consecutive_faults: int = 0
    posture: PostureType = "unsupported"
    remediation: str | None = None


class PreflightToolStatus(BaseModel):
    name: str
    available: bool
    path: str | None = None
    version: str | None = None
    required_for: str


class RfSelfTestResult(BaseModel):
    timestamp_utc: str
    platform: str
    os_release: str
    privilege_mode: str
    capabilities_net_raw: bool
    capabilities_net_admin: bool
    regulatory_domain: str
    adapters: list[RfAdapterCapability] = Field(default_factory=list)
    tools: list[PreflightToolStatus] = Field(default_factory=list)
    overall_posture: PostureType = "warn"
    notes: list[str] = Field(default_factory=list)


class ScopeNoteIn(BaseModel):
    operator_name: str = Field(min_length=1, max_length=120)
    engagement_label: str = Field(min_length=1, max_length=160)
    authorized_targets: str = Field(min_length=1, max_length=500)
    ticket_or_reference: str = Field(default="", max_length=160)
    notes: str = Field(default="", max_length=2000)


class ScopeNoteOut(ScopeNoteIn):
    note_id: str
    created_utc: str


class ScanJobRequest(BaseModel):
    module: Literal["rf_selftest", "wifi", "ble", "lan", "web", "lab_rf", "report"]
    target: str = Field(default="auto", max_length=512)
    interface: str = Field(default="auto", max_length=32)
    authorization_note_id: str | None = None
    opt_in_active_rf: bool = False
    max_packets: int = Field(default=10, ge=1, le=20)
    max_duration_sec: int = Field(default=5, ge=1, le=10)
    channel: int | None = None


class ScanJobRecord(BaseModel):
    job_id: str
    module: str
    target: str
    interface: str
    mutex_key: str
    status: JobStatusType
    progress: float = Field(default=0.0, ge=0.0, le=1.0)
    scope_tag: ScopeTagType = "WARN_UNVERIFIED_SCOPE"
    authorization_note_id: str | None = None
    created_utc: str
    started_utc: str | None = None
    finished_utc: str | None = None
    summary: str = ""
    error: str | None = None
    traces: list[CommandTrace] = Field(default_factory=list)
    remediations: list[RemediationItem] = Field(default_factory=list)
    assets_count: int = 0
    diff_counts: dict[str, int] = Field(default_factory=dict)


class AutoQueueConfig(BaseModel):
    cadence_sec: int = Field(default=45, ge=10, le=3600)
    jitter_sec: int = Field(default=5, ge=0, le=60)
    wifi_interface: str = Field(default="auto", max_length=32)
    ble_interface: str = Field(default="auto", max_length=32)
    lan_target: str = Field(default="auto", max_length=128)
    web_targets: list[str] = Field(default_factory=list)
    authorization_note_id: str | None = None
    include_lab_rf: bool = False


class AutoQueueStatus(BaseModel):
    running: bool
    cycle_count: int
    current_stage: str | None = None
    last_cycle_utc: str | None = None
    next_cycle_utc: str | None = None
    config: AutoQueueConfig


class ReportSummary(BaseModel):
    report_id: str
    created_utc: str
    scope_tag: ScopeTagType
    authorization_note_id: str | None = None
    total_assets: int
    diff_counts: dict[str, int]
    posture_counts: dict[str, int]
    remediation_count: int
    evidence_sha256: str
    remediations: list[RemediationItem] = Field(default_factory=list)
    assets: list[NormalizedAsset] = Field(default_factory=list)


class WsEvent(BaseModel):
    event: WsEventType
    timestamp_utc: str
    job_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
