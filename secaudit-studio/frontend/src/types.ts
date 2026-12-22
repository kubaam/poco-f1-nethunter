export type TransportType = "wifi" | "ble" | "lan" | "web" | "rf";
export type PostureType = "pass" | "warn" | "fail" | "unsupported";
export type DiffStatusType = "new" | "unchanged" | "drifted" | "missing";
export type WizardStateType = "TARGET" | "PREFLIGHT" | "RUNNING" | "PARSED_OUTPUT" | "REMEDIATION";
export type ModuleType = "rf_selftest" | "wifi" | "ble" | "lan" | "web" | "lab_rf" | "report";
export type UiMode = "beginner" | "expert";

export interface NormalizedAsset {
  asset_id: string;
  authorization_note_id: string | null;
  transport: TransportType;
  identifier: string;
  first_seen_utc: string;
  last_seen_utc: string;
  security_posture: PostureType;
  diff_status: DiffStatusType;
  evidence_sha256: string;
  metadata: Record<string, unknown>;
}

export interface RemediationItem {
  remediation_id: string;
  title: string;
  transport: TransportType;
  severity: "critical" | "high" | "medium" | "low" | "info";
  cvss_score: number;
  cvss_vector_summary: string;
  badge: "PASS" | "WARN" | "FAIL" | "UNSUPPORTED";
  plain_english: string;
  technical_detail: string;
  fix_steps: string[];
  evidence_sha256: string;
  asset_identifier: string;
}

export interface CommandTrace {
  argv: string[];
  return_code: number | null;
  duration_ms: number;
  attempts: number;
  stdout_excerpt: string;
  stderr_excerpt: string;
  timed_out: boolean;
  error: string | null;
}

export interface RfAdapterCapability {
  interface: string;
  phy: string;
  transport: "wifi" | "ble";
  driver: string;
  bus_id: string;
  bus_type: string;
  chipset: string;
  bands_ghz: string[];
  tx_chains: number | null;
  rx_chains: number | null;
  ht_supported: boolean;
  vht_supported: boolean;
  he_supported: boolean;
  dfs_supported: boolean;
  monitor_mode_supported: boolean;
  monitor_active: boolean;
  tx_power_dbm: number | null;
  injection_capable: boolean | null;
  injection_reason: string;
  channel_switch_latency_ms: number | null;
  supported_modes: string[];
  rfkill_blocked: boolean;
  circuit_breaker_open: boolean;
  consecutive_faults: number;
  posture: PostureType;
  remediation: string | null;
}

export interface PreflightToolStatus {
  name: string;
  available: boolean;
  path: string | null;
  version: string | null;
  required_for: string;
}

export interface RfSelfTestResult {
  timestamp_utc: string;
  platform: string;
  os_release: string;
  privilege_mode: string;
  capabilities_net_raw: boolean;
  capabilities_net_admin: boolean;
  regulatory_domain: string;
  adapters: RfAdapterCapability[];
  tools: PreflightToolStatus[];
  overall_posture: PostureType;
  notes: string[];
}

export interface ScopeNoteOut {
  note_id: string;
  operator_name: string;
  engagement_label: string;
  authorized_targets: string;
  ticket_or_reference: string;
  notes: string;
  created_utc: string;
}

export interface ScanJobRecord {
  job_id: string;
  module: ModuleType;
  target: string;
  interface: string;
  mutex_key: string;
  status: "queued" | "running" | "completed" | "failed" | "aborted" | "unsupported";
  progress: number;
  scope_tag: "VERIFIED_SCOPE_NOTE" | "WARN_UNVERIFIED_SCOPE";
  authorization_note_id: string | null;
  created_utc: string;
  started_utc: string | null;
  finished_utc: string | null;
  summary: string;
  error: string | null;
  traces: CommandTrace[];
  remediations: RemediationItem[];
  assets_count: number;
  diff_counts: Record<string, number>;
}

export interface AutoQueueStatus {
  running: boolean;
  cycle_count: number;
  current_stage: string | null;
  last_cycle_utc: string | null;
  next_cycle_utc: string | null;
  config: {
    cadence_sec: number;
    jitter_sec: number;
    wifi_interface: string;
    ble_interface: string;
    lan_target: string;
    web_targets: string[];
    authorization_note_id: string | null;
    include_lab_rf: boolean;
  };
}

export interface ReportSummary {
  report_id: string;
  created_utc: string;
  scope_tag: "VERIFIED_SCOPE_NOTE" | "WARN_UNVERIFIED_SCOPE";
  authorization_note_id: string | null;
  total_assets: number;
  diff_counts: Record<string, number>;
  posture_counts: Record<string, number>;
  remediation_count: number;
  evidence_sha256: string;
  remediations: RemediationItem[];
  assets: NormalizedAsset[];
}

export interface WsEvent {
  event:
    | "job.queued"
    | "job.started"
    | "job.log"
    | "job.progress"
    | "job.completed"
    | "job.error"
    | "inventory.diff"
    | "preflight.status"
    | "rf.capabilities";
  timestamp_utc: string;
  job_id: string | null;
  payload: Record<string, unknown>;
}
