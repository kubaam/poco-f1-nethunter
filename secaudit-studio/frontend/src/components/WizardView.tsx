import React, { useState } from "react";
import type {
  ModuleType,
  RfSelfTestResult,
  ScanJobRecord,
  ScopeNoteOut,
  UiMode,
  WizardStateType,
} from "../types";

interface Props {
  uiMode: UiMode;
  wizardStep: WizardStateType;
  setWizardStep: (step: WizardStateType) => void;
  preflight: RfSelfTestResult | null;
  scopeNotes: ScopeNoteOut[];
  selectedScopeId: string | null;
  onSelectScopeId: (id: string | null) => void;
  onCreateScopeNote: (note: {
    operator_name: string;
    engagement_label: string;
    authorized_targets: string;
    ticket_or_reference: string;
    notes: string;
  }) => Promise<void>;
  onLaunchJob: (req: {
    module: ModuleType;
    target: string;
    interface: string;
    authorization_note_id: string | null;
    opt_in_active_rf?: boolean;
    max_packets?: number;
    max_duration_sec?: number;
  }) => Promise<void>;
  activeJob: ScanJobRecord | null;
  onAbortJob: (jobId: string) => void;
}

const STEPS: WizardStateType[] = ["TARGET", "PREFLIGHT", "RUNNING", "PARSED_OUTPUT", "REMEDIATION"];

export const WizardView: React.FC<Props> = ({
  uiMode,
  wizardStep,
  setWizardStep,
  preflight,
  scopeNotes,
  selectedScopeId,
  onSelectScopeId,
  onCreateScopeNote,
  onLaunchJob,
  activeJob,
  onAbortJob,
}) => {
  const [module, setModule] = useState<ModuleType>("wifi");
  const [target, setTarget] = useState<string>("auto");
  const [iface, setIface] = useState<string>("auto");
  const [optInLabRf, setOptInLabRf] = useState<boolean>(false);
  const [maxPackets, setMaxPackets] = useState<number>(10);

  // Optional scope form
  const [showScopeForm, setShowScopeForm] = useState<boolean>(false);
  const [opName, setOpName] = useState("");
  const [engLabel, setEngLabel] = useState("");
  const [authTargets, setAuthTargets] = useState("");
  const [ticketRef, setTicketRef] = useState("");

  const handleSaveScope = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!opName.trim() || !engLabel.trim() || !authTargets.trim()) return;
    await onCreateScopeNote({
      operator_name: opName.trim(),
      engagement_label: engLabel.trim(),
      authorized_targets: authTargets.trim(),
      ticket_or_reference: ticketRef.trim(),
      notes: "Saved from SecAudit Studio Wizard",
    });
    setShowScopeForm(false);
    setOpName("");
    setEngLabel("");
    setAuthTargets("");
    setTicketRef("");
  };

  const runPreset = async (presetModule: ModuleType, presetTarget = "auto") => {
    setModule(presetModule);
    setTarget(presetTarget);
    setWizardStep("RUNNING");
    await onLaunchJob({
      module: presetModule,
      target: presetTarget,
      interface: iface,
      authorization_note_id: selectedScopeId,
      opt_in_active_rf: presetModule === "lab_rf" ? true : optInLabRf,
      max_packets: maxPackets,
    });
  };

  const badgeStyle = (badge: string) => {
    switch (badge) {
      case "PASS":
        return "bg-emerald-500/20 text-emerald-300 border-emerald-500/40";
      case "WARN":
        return "bg-amber-500/20 text-amber-300 border-amber-500/40";
      case "FAIL":
        return "bg-rose-500/20 text-rose-300 border-rose-500/40";
      default:
        return "bg-slate-700/60 text-slate-300 border-slate-600";
    }
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-white">Guided Assessment Wizard ({uiMode === "beginner" ? "Beginner" : "Expert"} Mode)</h2>
          <p className="text-xs text-slate-400">
            Sequential state machine: TARGET → PREFLIGHT → RUNNING → PARSED_OUTPUT → REMEDIATION
          </p>
        </div>
        <div className="flex flex-wrap gap-1">
          {STEPS.map((st, idx) => (
            <button
              key={st}
              onClick={() => setWizardStep(st)}
              className={`rounded-md px-2 py-1 text-[11px] font-mono border ${
                wizardStep === st
                  ? "bg-indigo-600 border-indigo-500 text-white"
                  : "border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200"
              }`}
            >
              {idx + 1}. {st}
            </button>
          ))}
        </div>
      </div>

      {/* Step 1: TARGET & SCOPE */}
      {wizardStep === "TARGET" && (
        <div className="space-y-4">
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs">
                <span className="font-semibold text-slate-200">Optional Authorization Scope Note: </span>
                <span className={selectedScopeId ? "text-emerald-300" : "text-amber-300"}>
                  {selectedScopeId ? `VERIFIED_SCOPE_NOTE (${selectedScopeId})` : "None selected (runs with WARN_UNVERIFIED_SCOPE tag)"}
                </span>
              </div>
              <button
                onClick={() => setShowScopeForm(!showScopeForm)}
                className="rounded border border-slate-700 hover:bg-slate-800 px-2.5 py-1 text-xs text-slate-200"
              >
                {showScopeForm ? "Close Form" : "+ Record Scope Note"}
              </button>
            </div>
            {scopeNotes.length > 0 && (
              <select
                value={selectedScopeId || ""}
                onChange={(e) => onSelectScopeId(e.target.value || null)}
                className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">No scope note (run immediately with WARN_UNVERIFIED_SCOPE)</option>
                {scopeNotes.map((n) => (
                  <option key={n.note_id} value={n.note_id}>
                    {n.engagement_label} — {n.operator_name} ({n.authorized_targets})
                  </option>
                ))}
              </select>
            )}
            {showScopeForm && (
              <form onSubmit={handleSaveScope} className="grid gap-2 sm:grid-cols-2 pt-2">
                <input
                  value={opName}
                  onChange={(e) => setOpName(e.target.value)}
                  placeholder="Operator Name"
                  className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                  required
                />
                <input
                  value={engLabel}
                  onChange={(e) => setEngLabel(e.target.value)}
                  placeholder="Engagement / Lab Label"
                  className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                  required
                />
                <input
                  value={authTargets}
                  onChange={(e) => setAuthTargets(e.target.value)}
                  placeholder="Authorized CIDRs / SSIDs / URLs"
                  className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                  required
                />
                <input
                  value={ticketRef}
                  onChange={(e) => setTicketRef(e.target.value)}
                  placeholder="Ticket / Approval Reference (optional)"
                  className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                />
                <button type="submit" className="sm:col-span-2 rounded bg-emerald-600 hover:bg-emerald-500 py-1.5 text-xs font-semibold text-white">
                  Persist Scope Note to SQLite WAL
                </button>
              </form>
            )}
          </div>

          {uiMode === "beginner" ? (
            <div className="space-y-3">
              <div className="text-xs text-slate-300">One-Click Presets (no command flags needed):</div>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                <button
                  onClick={() => runPreset("rf_selftest")}
                  className="rounded-lg border border-indigo-500/40 bg-indigo-950/40 hover:bg-indigo-900/50 p-3 text-left"
                >
                  <div className="text-sm font-semibold text-white">1. Probe Radios &amp; Antennas</div>
                  <div className="text-xs text-slate-400 mt-1">Detects Wi-Fi/BLE adapters, bands, monitor/injection flags &amp; tools.</div>
                </button>
                <button
                  onClick={() => runPreset("wifi")}
                  className="rounded-lg border border-sky-500/40 bg-sky-950/40 hover:bg-sky-900/50 p-3 text-left"
                >
                  <div className="text-sm font-semibold text-white">2. Wi-Fi (WPA2/WPA3) Audit</div>
                  <div className="text-xs text-slate-400 mt-1">Checks encryption ciphers, PMF, WPS, congestion &amp; rogue AP drift.</div>
                </button>
                <button
                  onClick={() => runPreset("lan", "auto")}
                  className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 hover:bg-emerald-900/50 p-3 text-left"
                >
                  <div className="text-sm font-semibold text-white">3. Local LAN &amp; Router Check</div>
                  <div className="text-xs text-slate-400 mt-1">Audits local ARP neighbors and top exposed TCP ports safely.</div>
                </button>
                <button
                  onClick={() => runPreset("ble")}
                  className="rounded-lg border border-purple-500/40 bg-purple-950/40 hover:bg-purple-900/50 p-3 text-left"
                >
                  <div className="text-sm font-semibold text-white">4. Read-Only BLE Audit</div>
                  <div className="text-xs text-slate-400 mt-1">Inspects nearby Bluetooth LE peripherals &amp; pairing modes (Linux BlueZ).</div>
                </button>
                <button
                  onClick={() => runPreset("web", "http://127.0.0.1:8788/api/health")}
                  className="rounded-lg border border-amber-500/40 bg-amber-950/40 hover:bg-amber-900/50 p-3 text-left"
                >
                  <div className="text-sm font-semibold text-white">5. Web &amp; TLS Hygiene</div>
                  <div className="text-xs text-slate-400 mt-1">Evaluates TLS version, HSTS/CSP headers, CORS &amp; debug endpoints.</div>
                </button>
                <button
                  onClick={() => setWizardStep("PREFLIGHT")}
                  className="rounded-lg border border-slate-700 bg-slate-950 hover:bg-slate-800 p-3 text-left"
                >
                  <div className="text-sm font-semibold text-white">Custom / Review Preflight →</div>
                  <div className="text-xs text-slate-400 mt-1">Inspect OS capabilities before running custom target.</div>
                </button>
              </div>
            </div>
          ) : (
            <div className="grid gap-3 sm:grid-cols-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Module</label>
                <select
                  value={module}
                  onChange={(e) => setModule(e.target.value as ModuleType)}
                  className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-white"
                >
                  <option value="rf_selftest">rf_selftest (Hardware + Tools)</option>
                  <option value="wifi">wifi (WPA2/WPA3/PMF/WPS/Drift)</option>
                  <option value="lab_rf">lab_rf (Opt-In Active RF Verify)</option>
                  <option value="ble">ble (Read-Only BlueZ GATT/Pairing)</option>
                  <option value="lan">lan (ARP + Bounded Nmap/TCP)</option>
                  <option value="web">web (TLS + Headers + CORS + Paths)</option>
                </select>
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Interface (phyX / wlanX / hciX / auto)</label>
                <input
                  value={iface}
                  onChange={(e) => setIface(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-white"
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1">Target (CIDR / IP / URL / auto)</label>
                <input
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-white"
                />
              </div>
              {module === "lab_rf" && (
                <div className="flex items-center gap-3 pt-4">
                  <label className="flex items-center gap-1.5 text-amber-300">
                    <input type="checkbox" checked={optInLabRf} onChange={(e) => setOptInLabRf(e.target.checked)} />
                    Opt-in Lab Active Check (cap={maxPackets} pkts)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={20}
                    value={maxPackets}
                    onChange={(e) => setMaxPackets(Number(e.target.value))}
                    className="w-16 rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-white"
                  />
                </div>
              )}
              <div className="sm:col-span-2 flex justify-end gap-2">
                <button
                  onClick={() => setWizardStep("PREFLIGHT")}
                  className="rounded border border-slate-700 hover:bg-slate-800 px-3 py-1.5 text-slate-200"
                >
                  Next: Preflight →
                </button>
                <button
                  onClick={() => runPreset(module, target)}
                  className="rounded bg-indigo-600 hover:bg-indigo-500 px-4 py-1.5 font-semibold text-white"
                >
                  Execute Immediately
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Step 2: PREFLIGHT */}
      {wizardStep === "PREFLIGHT" && (
        <div className="space-y-3 text-xs">
          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 space-y-2">
            <div className="font-semibold text-white">Pre-Flight Check</div>
            <div>
              Platform: <span className="font-mono text-sky-300">{preflight?.platform ?? "unknown"}</span> · Overall:{" "}
              <span className="font-mono uppercase text-amber-300">{preflight?.overall_posture ?? "pending"}</span>
            </div>
            <div>Target Module: <span className="font-mono text-white">{module}</span> · Target: <span className="font-mono text-white">{target}</span></div>
          </div>
          <div className="flex justify-between">
            <button onClick={() => setWizardStep("TARGET")} className="rounded border border-slate-700 px-3 py-1.5 text-slate-300">
              ← Back to Target
            </button>
            <button
              onClick={() => runPreset(module, target)}
              className="rounded bg-indigo-600 hover:bg-indigo-500 px-4 py-1.5 font-semibold text-white"
            >
              Launch Scan Job
            </button>
          </div>
        </div>
      )}

      {/* Step 3: RUNNING */}
      {wizardStep === "RUNNING" && (
        <div className="space-y-3 text-xs">
          {activeJob ? (
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-2">
              <div className="flex justify-between font-mono">
                <span className="text-white">{activeJob.job_id} · {activeJob.module}</span>
                <span className="uppercase text-sky-300">{activeJob.status}</span>
              </div>
              <div className="text-slate-400">Mutex: {activeJob.mutex_key} · Scope: {activeJob.scope_tag}</div>
              <div className="text-slate-200">{activeJob.summary || "Executing module checks..."}</div>
              {(activeJob.status === "queued" || activeJob.status === "running") ? (
                <button
                  onClick={() => onAbortJob(activeJob.job_id)}
                  className="rounded bg-rose-600 hover:bg-rose-500 px-3 py-1 font-semibold text-white"
                >
                  Instant Abort
                </button>
              ) : (
                <button
                  onClick={() => setWizardStep("PARSED_OUTPUT")}
                  className="rounded bg-indigo-600 hover:bg-indigo-500 px-3 py-1 font-semibold text-white"
                >
                  View Parsed Output →
                </button>
              )}
            </div>
          ) : (
            <div className="text-slate-400">No job launched yet. Go to TARGET to run one.</div>
          )}
        </div>
      )}

      {/* Step 4: PARSED_OUTPUT */}
      {wizardStep === "PARSED_OUTPUT" && (
        <div className="space-y-3 text-xs">
          {activeJob ? (
            <>
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-1">
                <div className="font-semibold text-white">{activeJob.summary}</div>
                <div className="font-mono text-slate-400">
                  Assets observed: {activeJob.assets_count} · Diff: {JSON.stringify(activeJob.diff_counts)}
                </div>
              </div>
              {uiMode === "expert" && activeJob.traces.length > 0 && (
                <div className="space-y-2">
                  <div className="font-semibold text-slate-300">Parameterized Subprocess Trace (shell=False):</div>
                  {activeJob.traces.map((tr, i) => (
                    <div key={i} className="rounded border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-300">
                      <div>argv: {JSON.stringify(tr.argv)}</div>
                      <div className="text-slate-400">
                        rc={String(tr.return_code)} · duration={tr.duration_ms}ms · attempts={tr.attempts}
                        {tr.error ? ` · error=${tr.error}` : ""}
                      </div>
                    </div>
                  ))}
                </div>
              )}
              <div className="flex justify-end">
                <button
                  onClick={() => setWizardStep("REMEDIATION")}
                  className="rounded bg-emerald-600 hover:bg-emerald-500 px-4 py-1.5 font-semibold text-white"
                >
                  Review Plain-English Fixes →
                </button>
              </div>
            </>
          ) : (
            <div className="text-slate-400">Run a job first to inspect parsed output.</div>
          )}
        </div>
      )}

      {/* Step 5: REMEDIATION */}
      {wizardStep === "REMEDIATION" && (
        <div className="space-y-3 text-xs">
          {activeJob && activeJob.remediations.length > 0 ? (
            activeJob.remediations.map((r) => (
              <div key={r.remediation_id} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-white">{r.title}</span>
                  <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${badgeStyle(r.badge)}`}>
                    {r.badge} · CVSS {r.cvss_score.toFixed(1)}
                  </span>
                </div>
                <div className="text-slate-200">{r.plain_english}</div>
                {uiMode === "expert" && <div className="font-mono text-slate-400">{r.technical_detail}</div>}
                <ul className="list-disc pl-4 text-emerald-300 space-y-0.5">
                  {r.fix_steps.map((s, idx) => (
                    <li key={idx}>{s}</li>
                  ))}
                </ul>
              </div>
            ))
          ) : (
            <div className="rounded-lg border border-emerald-700/40 bg-emerald-950/30 p-3 text-emerald-200">
              No warnings or failures emitted by the latest job.
            </div>
          )}
        </div>
      )}
    </section>
  );
};
