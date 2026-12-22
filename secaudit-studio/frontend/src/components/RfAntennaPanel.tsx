import React from "react";
import type { RfSelfTestResult } from "../types";

interface Props {
  preflight: RfSelfTestResult | null;
  loading: boolean;
  onRefresh: () => void;
  onSoftReset: (iface: string) => void;
}

export const RfAntennaPanel: React.FC<Props> = ({ preflight, loading, onRefresh, onSoftReset }) => {
  const badgeColor = (posture: string) => {
    switch (posture) {
      case "pass":
        return "bg-emerald-500/20 text-emerald-300 border-emerald-500/40";
      case "warn":
        return "bg-amber-500/20 text-amber-300 border-amber-500/40";
      case "fail":
        return "bg-rose-500/20 text-rose-300 border-rose-500/40";
      default:
        return "bg-slate-700/60 text-slate-300 border-slate-600";
    }
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-white">RF, Antenna &amp; Driver Readiness</h2>
          <p className="text-xs text-slate-400">
            Real OS hardware capabilities — unsupported kernel/driver features are marked explicitly as UNSUPPORTED.
          </p>
        </div>
        <button
          onClick={onRefresh}
          disabled={loading}
          className="rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-3 py-1.5 text-xs font-medium text-white"
        >
          {loading ? "Probing Hardware..." : "Re-Probe RF & Tools"}
        </button>
      </div>

      {preflight && (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">OS / Privilege</div>
              <div className="font-mono text-slate-100 mt-0.5">{preflight.platform} ({preflight.privilege_mode})</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">CAP_NET_RAW / ADMIN</div>
              <div className="font-mono text-slate-100 mt-0.5">
                {preflight.capabilities_net_raw ? "RAW:YES" : "RAW:NO"} · {preflight.capabilities_net_admin ? "ADMIN:YES" : "ADMIN:NO"}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Regulatory Domain</div>
              <div className="font-mono text-slate-100 mt-0.5">{preflight.regulatory_domain}</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
              <div className="text-slate-400">Detected Radios</div>
              <div className="font-mono text-slate-100 mt-0.5">{preflight.adapters.length} adapter(s)</div>
            </div>
          </div>

          {preflight.notes.length > 0 && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200 space-y-1">
              {preflight.notes.map((n, idx) => (
                <div key={idx}>• {n}</div>
              ))}
            </div>
          )}

          <div className="grid gap-3 md:grid-cols-2">
            {preflight.adapters.map((a) => (
              <div key={`${a.interface}-${a.phy}`} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <span className="font-mono text-sm font-bold text-white">{a.interface}</span>
                    <span className="ml-2 text-xs text-slate-400">{a.phy} · {a.bus_type}</span>
                  </div>
                  <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase ${badgeColor(a.posture)}`}>
                    {a.posture}
                  </span>
                </div>
                <div className="text-xs text-slate-300">
                  Driver: <span className="font-mono text-slate-100">{a.driver}</span> · Bands:{" "}
                  <span className="font-mono">{a.bands_ghz.join("/") || "N/A"} GHz</span>
                  {a.tx_chains !== null && ` · Chains: ${a.tx_chains}T${a.rx_chains}R`}
                </div>
                <div className="flex flex-wrap gap-1.5 text-[11px] font-mono">
                  <span className={`px-2 py-0.5 rounded ${a.monitor_mode_supported ? "bg-emerald-950 text-emerald-300" : "bg-slate-800 text-slate-400"}`}>
                    Monitor: {a.monitor_mode_supported ? (a.monitor_active ? "ACTIVE" : "SUPPORTED") : "UNSUPPORTED"}
                  </span>
                  <span className={`px-2 py-0.5 rounded ${a.injection_capable ? "bg-emerald-950 text-emerald-300" : "bg-slate-800 text-slate-400"}`}>
                    Injection: {a.injection_capable ? "CAPABLE" : "UNSUPPORTED"}
                  </span>
                  {a.ht_supported && <span className="px-2 py-0.5 rounded bg-slate-800 text-sky-300">HT</span>}
                  {a.vht_supported && <span className="px-2 py-0.5 rounded bg-slate-800 text-sky-300">VHT</span>}
                  {a.he_supported && <span className="px-2 py-0.5 rounded bg-slate-800 text-sky-300">HE</span>}
                  {a.dfs_supported && <span className="px-2 py-0.5 rounded bg-slate-800 text-sky-300">DFS</span>}
                </div>
                <div className="text-[11px] text-slate-400">{a.injection_reason}</div>
                {a.remediation && <div className="text-[11px] text-amber-300">Fix: {a.remediation}</div>}
                <div className="flex items-center justify-between pt-1">
                  <span className="text-[11px] font-mono text-slate-500">
                    Breaker: {a.circuit_breaker_open ? "OPEN" : "CLOSED"} (faults={a.consecutive_faults})
                  </span>
                  <button
                    onClick={() => onSoftReset(a.interface)}
                    className="rounded border border-slate-700 hover:bg-slate-800 px-2 py-1 text-[11px] text-slate-200"
                  >
                    Soft-Reset Radio
                  </button>
                </div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap gap-1.5 pt-1">
            {preflight.tools.map((t) => (
              <span
                key={t.name}
                title={t.required_for}
                className={`rounded-md border px-2 py-0.5 text-[11px] font-mono ${
                  t.available ? "border-emerald-700/50 bg-emerald-950/50 text-emerald-300" : "border-slate-800 bg-slate-900 text-slate-500"
                }`}
              >
                {t.name}: {t.available ? "OK" : "MISSING"}
              </span>
            ))}
          </div>
        </>
      )}
    </section>
  );
};
