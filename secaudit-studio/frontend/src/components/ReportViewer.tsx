import React from "react";
import type { ReportSummary } from "../types";

interface Props {
  reports: ReportSummary[];
  onGenerate: () => void;
  generating: boolean;
}

export const ReportViewer: React.FC<Props> = ({ reports, onGenerate, generating }) => {
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-white">Deterministic Reports (JSON + Print-Ready HTML/PDF)</h2>
          <p className="text-xs text-slate-400">
            Includes CVSS v3.1-style ratings, SHA-256 evidence hashes, and scope attestation tag.
          </p>
        </div>
        <button
          onClick={onGenerate}
          disabled={generating}
          className="rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-3 py-1.5 text-xs font-semibold text-white"
        >
          {generating ? "Generating..." : "Generate Snapshot Report"}
        </button>
      </div>

      {reports.length === 0 ? (
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-xs text-slate-400">
          No reports generated yet. Click &quot;Generate Snapshot Report&quot; after running a scan.
        </div>
      ) : (
        <div className="space-y-2">
          {reports.map((r) => (
            <div
              key={r.report_id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs"
            >
              <div className="space-y-0.5">
                <div className="font-mono font-semibold text-white">
                  {r.report_id}{" "}
                  <span
                    className={`ml-2 rounded px-1.5 py-0.5 text-[10px] ${
                      r.scope_tag === "VERIFIED_SCOPE_NOTE"
                        ? "bg-emerald-500/20 text-emerald-300"
                        : "bg-amber-500/20 text-amber-300"
                    }`}
                  >
                    {r.scope_tag}
                  </span>
                </div>
                <div className="text-slate-400 font-mono">
                  Assets: {r.total_assets} · Remediations: {r.remediation_count} · SHA-256: {r.evidence_sha256.slice(0, 16)}…
                </div>
              </div>
              <div className="flex gap-2">
                <a
                  href={`/api/reports/${r.report_id}/html`}
                  target="_blank"
                  rel="noreferrer"
                  className="rounded border border-slate-700 hover:bg-slate-800 px-2.5 py-1 text-slate-200"
                >
                  Open Print-Ready HTML / PDF
                </a>
                <a
                  href={`/api/reports/${r.report_id}/json`}
                  target="_blank"
                  rel="noreferrer"
                  className="rounded border border-slate-700 hover:bg-slate-800 px-2.5 py-1 text-slate-200"
                >
                  Download JSON
                </a>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
};
