import { useCallback, useEffect, useState } from "react";
import { api, connectEventSocket } from "./api";
import { InventoryDiffView } from "./components/InventoryDiffView";
import { LiveLogDrawer } from "./components/LiveLogDrawer";
import { ReportViewer } from "./components/ReportViewer";
import { RfAntennaPanel } from "./components/RfAntennaPanel";
import { WizardView } from "./components/WizardView";
import type {
  AutoQueueStatus,
  ModuleType,
  NormalizedAsset,
  ReportSummary,
  RfSelfTestResult,
  ScanJobRecord,
  ScopeNoteOut,
  UiMode,
  WizardStateType,
  WsEvent,
} from "./types";

export default function App() {
  const [uiMode, setUiMode] = useState<UiMode>("beginner");
  const [wizardStep, setWizardStep] = useState<WizardStateType>("TARGET");
  const [preflight, setPreflight] = useState<RfSelfTestResult | null>(null);
  const [preflightLoading, setPreflightLoading] = useState(false);
  const [scopeNotes, setScopeNotes] = useState<ScopeNoteOut[]>([]);
  const [selectedScopeId, setSelectedScopeId] = useState<string | null>(null);
  const [activeJob, setActiveJob] = useState<ScanJobRecord | null>(null);
  const [assets, setAssets] = useState<NormalizedAsset[]>([]);
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [autoStatus, setAutoStatus] = useState<AutoQueueStatus | null>(null);
  const [events, setEvents] = useState<WsEvent[]>([]);
  const [generatingReport, setGeneratingReport] = useState(false);
  const [banner, setBanner] = useState<string | null>(null);

  const loadPreflight = useCallback(async () => {
    setPreflightLoading(true);
    try {
      const res = await api.getPreflight();
      setPreflight(res.preflight);
    } catch (err) {
      setBanner(`Preflight error: ${String(err)}`);
    } finally {
      setPreflightLoading(false);
    }
  }, []);

  const refreshInventory = useCallback(
    async (filters: { transport?: string; diff_status?: string; posture?: string } = { diff_status: "new,drifted" }) => {
      try {
        const res = await api.getInventory(filters);
        setAssets(res.assets);
      } catch {
        // Ignore transient startup failure
      }
    },
    []
  );

  const refreshReports = useCallback(async () => {
    try {
      setReports(await api.listReports());
    } catch {
      // Ignore
    }
  }, []);

  useEffect(() => {
    void loadPreflight();
    void refreshInventory({ diff_status: "new,drifted" });
    void refreshReports();
    void api.getScopeNotes().then(setScopeNotes).catch(() => {});
    void api.getAutoStatus().then(setAutoStatus).catch(() => {});

    const disconnect = connectEventSocket((ev) => {
      setEvents((prev) => [...prev.slice(-99), ev]);
      if (ev.job_id && (ev.event === "job.completed" || ev.event === "job.error" || ev.event === "job.started" || ev.event === "job.progress")) {
        void api.getJob(ev.job_id).then((res) => {
          setActiveJob(res.job);
          if (res.job.status === "completed") {
            setWizardStep((cur) => (cur === "RUNNING" ? "PARSED_OUTPUT" : cur));
            void refreshInventory({ diff_status: "new,drifted" });
            void refreshReports();
          }
        }).catch(() => {});
      }
      if (ev.event === "inventory.diff") {
        void refreshInventory({ diff_status: "new,drifted" });
      }
    });
    return disconnect;
  }, [loadPreflight, refreshInventory, refreshReports]);

  const handleLaunchJob = async (req: {
    module: ModuleType;
    target: string;
    interface: string;
    authorization_note_id: string | null;
    opt_in_active_rf?: boolean;
    max_packets?: number;
    max_duration_sec?: number;
  }) => {
    try {
      const job = await api.runJob(req);
      setActiveJob(job);
      setBanner(null);
    } catch (err) {
      setBanner(`Failed to enqueue job: ${String(err)}`);
    }
  };

  const handleToggleAuto = async () => {
    try {
      if (autoStatus?.running) {
        setAutoStatus(await api.stopAuto());
      } else {
        setAutoStatus(
          await api.startAuto({
            cadence_sec: 45,
            jitter_sec: 5,
            wifi_interface: "auto",
            ble_interface: "auto",
            lan_target: "auto",
            web_targets: ["http://127.0.0.1:8788/api/health"],
            authorization_note_id: selectedScopeId,
            include_lab_rf: false,
          })
        );
      }
    } catch (err) {
      setBanner(`Auto-orchestrator error: ${String(err)}`);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div>
            <h1 className="text-lg font-bold tracking-tight text-white">SecAudit Studio</h1>
            <p className="text-xs text-slate-400">
              Authorized Security Auditing, Self-Healing RF Engine &amp; Diff-First Inventory
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-xs">
              <button
                onClick={() => setUiMode("beginner")}
                className={`rounded-md px-2.5 py-1 font-medium ${uiMode === "beginner" ? "bg-indigo-600 text-white" : "text-slate-400"}`}
              >
                Beginner Mode
              </button>
              <button
                onClick={() => setUiMode("expert")}
                className={`rounded-md px-2.5 py-1 font-medium ${uiMode === "expert" ? "bg-indigo-600 text-white" : "text-slate-400"}`}
              >
                Expert Mode
              </button>
            </div>

            <button
              onClick={handleToggleAuto}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold text-white ${
                autoStatus?.running ? "bg-rose-600 hover:bg-rose-500" : "bg-emerald-600 hover:bg-emerald-500"
              }`}
            >
              {autoStatus?.running
                ? `Stop Auto-Queue (cycle #${autoStatus.cycle_count}: ${autoStatus.current_stage ?? "active"})`
                : "Start 1-by-1 Auto-Orchestrator"}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-4 py-5">
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          Authorized Lab &amp; White-Hat Auditing Notice: No HTTP 403 gating is enforced. Operator verifies authorization and local RF compliance for every target.
        </div>

        {banner && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            {banner}
          </div>
        )}

        <WizardView
          uiMode={uiMode}
          wizardStep={wizardStep}
          setWizardStep={setWizardStep}
          preflight={preflight}
          scopeNotes={scopeNotes}
          selectedScopeId={selectedScopeId}
          onSelectScopeId={setSelectedScopeId}
          onCreateScopeNote={async (note) => {
            const saved = await api.createScopeNote(note);
            setScopeNotes((prev) => [saved, ...prev]);
            setSelectedScopeId(saved.note_id);
          }}
          onLaunchJob={handleLaunchJob}
          activeJob={activeJob}
          onAbortJob={(id) => {
            void api.abortJob(id).then(setActiveJob);
          }}
        />

        <RfAntennaPanel
          preflight={preflight}
          loading={preflightLoading}
          onRefresh={() => void loadPreflight()}
          onSoftReset={(iface) => {
            void api.softResetInterface(iface).then((res) => setBanner(res.message));
          }}
        />

        <InventoryDiffView assets={assets} onRefresh={(f) => void refreshInventory(f)} />

        <ReportViewer
          reports={reports}
          generating={generatingReport}
          onGenerate={() => {
            setGeneratingReport(true);
            void api
              .generateReport(selectedScopeId)
              .then(() => refreshReports())
              .finally(() => setGeneratingReport(false));
          }}
        />

        <LiveLogDrawer
          events={events}
          activeJob={activeJob}
          onAbortJob={(id) => {
            void api.abortJob(id).then(setActiveJob);
          }}
          onClearEvents={() => setEvents([])}
        />
      </main>
    </div>
  );
}
