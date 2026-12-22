import React, { useState } from "react";
import type { NormalizedAsset } from "../types";

interface Props {
  assets: NormalizedAsset[];
  onRefresh: (filters: { transport: string; diff_status: string; posture: string }) => void;
}

export const InventoryDiffView: React.FC<Props> = ({ assets, onRefresh }) => {
  // Diff-first view defaults to new + drifted assets
  const [diffMode, setDiffMode] = useState<"diff_first" | "all">("diff_first");
  const [transport, setTransport] = useState<string>("all");
  const [posture, setPosture] = useState<string>("all");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const applyFilter = (nextDiff: "diff_first" | "all", nextTr: string, nextPos: string) => {
    setDiffMode(nextDiff);
    setTransport(nextTr);
    setPosture(nextPos);
    onRefresh({
      transport: nextTr,
      diff_status: nextDiff === "diff_first" ? "new,drifted" : "",
      posture: nextPos,
    });
  };

  const badgeClass = (val: string) => {
    switch (val) {
      case "new":
        return "bg-sky-500/20 text-sky-300";
      case "drifted":
        return "bg-amber-500/20 text-amber-300";
      case "missing":
        return "bg-rose-500/20 text-rose-300";
      case "fail":
        return "bg-rose-500/20 text-rose-300";
      case "warn":
        return "bg-amber-500/20 text-amber-300";
      case "pass":
        return "bg-emerald-500/20 text-emerald-300";
      default:
        return "bg-slate-800 text-slate-300";
    }
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-white">Diff-First Asset Inventory ({assets.length})</h2>
          <p className="text-xs text-slate-400">
            SQLite WAL deduplicated baseline — defaults to <span className="text-sky-300 font-semibold">new</span> &amp;{" "}
            <span className="text-amber-300 font-semibold">drifted</span> observations.
          </p>
        </div>
        <div className="flex flex-wrap gap-2 text-xs">
          <button
            onClick={() => applyFilter("diff_first", transport, posture)}
            className={`rounded-lg px-2.5 py-1 border ${
              diffMode === "diff_first" ? "bg-indigo-600 border-indigo-500 text-white" : "border-slate-700 text-slate-300"
            }`}
          >
            New &amp; Drifted First
          </button>
          <button
            onClick={() => applyFilter("all", transport, posture)}
            className={`rounded-lg px-2.5 py-1 border ${
              diffMode === "all" ? "bg-indigo-600 border-indigo-500 text-white" : "border-slate-700 text-slate-300"
            }`}
          >
            All Assets
          </button>
          <select
            value={transport}
            onChange={(e) => applyFilter(diffMode, e.target.value, posture)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-200"
          >
            <option value="all">All Transports</option>
            <option value="wifi">Wi-Fi</option>
            <option value="ble">BLE</option>
            <option value="lan">LAN</option>
            <option value="web">Web</option>
            <option value="rf">RF</option>
          </select>
          <select
            value={posture}
            onChange={(e) => applyFilter(diffMode, transport, e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-200"
          >
            <option value="all">All Postures</option>
            <option value="fail">FAIL</option>
            <option value="warn">WARN</option>
            <option value="pass">PASS</option>
            <option value="unsupported">UNSUPPORTED</option>
          </select>
        </div>
      </div>

      {assets.length === 0 ? (
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-xs text-slate-400">
          No matching assets yet. Run a scan preset in the Wizard above or switch to &quot;All Assets&quot;.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="py-2 pr-3">Transport</th>
                <th className="py-2 pr-3">Identifier</th>
                <th className="py-2 pr-3">Diff</th>
                <th className="py-2 pr-3">Posture</th>
                <th className="py-2 pr-3">Evidence SHA-256</th>
                <th className="py-2">Last Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {assets.map((a) => (
                <React.Fragment key={a.asset_id}>
                  <tr
                    onClick={() => setExpandedId(expandedId === a.asset_id ? null : a.asset_id)}
                    className="cursor-pointer hover:bg-slate-800/40"
                  >
                    <td className="py-2 pr-3 font-mono uppercase text-slate-300">{a.transport}</td>
                    <td className="py-2 pr-3 font-mono text-white">{a.identifier}</td>
                    <td className="py-2 pr-3">
                      <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${badgeClass(a.diff_status)}`}>
                        {a.diff_status}
                      </span>
                    </td>
                    <td className="py-2 pr-3">
                      <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${badgeClass(a.security_posture)}`}>
                        {a.security_posture}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono text-slate-400">{a.evidence_sha256.slice(0, 14)}…</td>
                    <td className="py-2 font-mono text-slate-400">{a.last_seen_utc}</td>
                  </tr>
                  {expandedId === a.asset_id && (
                    <tr>
                      <td colSpan={6} className="bg-slate-950 p-3">
                        <div className="text-[11px] font-mono text-slate-300 whitespace-pre-wrap">
                          {JSON.stringify(a.metadata, null, 2)}
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};
