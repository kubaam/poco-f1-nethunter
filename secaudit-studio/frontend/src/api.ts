import type {
  AutoQueueStatus,
  NormalizedAsset,
  ReportSummary,
  RfSelfTestResult,
  ScanJobRecord,
  ScopeNoteOut,
  WsEvent,
} from "./types";

async function apiJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!res.ok) {
    const body = await res.text();
    throw new Error(`HTTP ${res.status}: ${body}`);
  }
  return (await res.json()) as T;
}

export const api = {
  getPreflight: () => apiJson<{ preflight: RfSelfTestResult }>("/api/preflight"),
  getScopeNotes: () => apiJson<ScopeNoteOut[]>("/api/scope-notes"),
  createScopeNote: (note: {
    operator_name: string;
    engagement_label: string;
    authorized_targets: string;
    ticket_or_reference: string;
    notes: string;
  }) => apiJson<ScopeNoteOut>("/api/scope-notes", { method: "POST", body: JSON.stringify(note) }),

  runJob: (req: {
    module: string;
    target: string;
    interface: string;
    authorization_note_id: string | null;
    opt_in_active_rf?: boolean;
    max_packets?: number;
    max_duration_sec?: number;
    channel?: number | null;
  }) => apiJson<ScanJobRecord>("/api/jobs/run", { method: "POST", body: JSON.stringify(req) }),

  getJobs: () => apiJson<ScanJobRecord[]>("/api/jobs?limit=30"),
  getJob: (jobId: string) => apiJson<{ job: ScanJobRecord; logs: Array<{ timestamp_utc: string; level: string; message: string }> }>(`/api/jobs/${jobId}`),
  abortJob: (jobId: string) => apiJson<ScanJobRecord>(`/api/jobs/${jobId}/abort`, { method: "POST" }),

  softResetInterface: (iface: string) =>
    apiJson<{ ok: boolean; message: string }>(`/api/rf/soft-reset/${encodeURIComponent(iface)}`, { method: "POST" }),

  getAutoStatus: () => apiJson<AutoQueueStatus>("/api/auto/status"),
  startAuto: (cfg: AutoQueueStatus["config"]) =>
    apiJson<AutoQueueStatus>("/api/auto/start", { method: "POST", body: JSON.stringify(cfg) }),
  stopAuto: () => apiJson<AutoQueueStatus>("/api/auto/stop", { method: "POST" }),

  getInventory: (params: { transport?: string; diff_status?: string; posture?: string }) => {
    const qs = new URLSearchParams();
    if (params.transport && params.transport !== "all") qs.set("transport", params.transport);
    if (params.diff_status) qs.set("diff_status", params.diff_status);
    if (params.posture && params.posture !== "all") qs.set("posture", params.posture);
    return apiJson<{ count: number; assets: NormalizedAsset[] }>(`/api/inventory?${qs.toString()}`);
  },

  generateReport: (noteId: string | null) =>
    apiJson<ReportSummary>(
      noteId ? `/api/reports/generate?authorization_note_id=${encodeURIComponent(noteId)}` : "/api/reports/generate",
      { method: "POST" }
    ),
  listReports: () => apiJson<ReportSummary[]>("/api/reports"),
};

export function connectEventSocket(onEvent: (ev: WsEvent) => void): () => void {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const url = `${proto}//${window.location.host}/ws`;
  let closed = false;
  let ws: WebSocket | null = null;
  let retryTimer: number | undefined;

  const openSocket = () => {
    if (closed) return;
    ws = new WebSocket(url);
    ws.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data) as WsEvent;
        onEvent(parsed);
      } catch {
        // Ignore malformed frame
      }
    };
    ws.onclose = () => {
      if (!closed) {
        retryTimer = window.setTimeout(openSocket, 2000);
      }
    };
  };

  openSocket();
  return () => {
    closed = true;
    if (retryTimer !== undefined) window.clearTimeout(retryTimer);
    if (ws) ws.close();
  };
}
