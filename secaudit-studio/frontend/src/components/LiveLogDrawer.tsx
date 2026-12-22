import React from "react";
import type { ScanJobRecord, WsEvent } from "../types";

interface Props {
  events: WsEvent[];
  activeJob: ScanJobRecord | null;
  onAbortJob: (jobId: string) => void;
  onClearEvents: () => void;
}

export const LiveLogDrawer: React.FC<Props> = ({ events, activeJob, onAbortJob, onClearEvents }) => {
  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-white">Live Telemetry &amp; WebSocket Stream</h2>
          <p className="text-xs text-slate-400">
            Real-time mutex events, command completions, and inventory drift updates.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {activeJob && (activeJob.status === "running" || activeJob.status === "queued") && (
            <button
              onClick={() => onAbortJob(activeJob.job_id)}
              className="rounded-lg bg-rose-600 hover:bg-rose-500 px-3 py-1 text-xs font-semibold text-white"
            >
              Abort {activeJob.module}
            </button>
          )}
          <button
            onClick={onClearEvents}
            className="rounded-lg border border-slate-700 hover:bg-slate-800 px-2.5 py-1 text-xs text-slate-300"
          >
            Clear
          </button>
        </div>
      </div>

      {activeJob && (
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-xs space-y-1">
          <div className="flex justify-between font-mono">
            <span className="text-indigo-300">
              {activeJob.job_id} ({activeJob.module} · mutex={activeJob.mutex_key})
            </span>
            <span className="uppercase text-slate-200">{activeJob.status}</span>
          </div>
          <div className="h-1.5 w-full rounded bg-slate-800 overflow-hidden">
            <div
              className="h-full bg-indigo-500 transition-all"
              style={{ width: `${Math.round((activeJob.progress || 0) * 100)}%` }}
            />
          </div>
        </div>
      )}

      <div className="max-h-56 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] space-y-1">
        {events.length === 0 ? (
          <div className="text-slate-500">Waiting for WebSocket events...</div>
        ) : (
          events
            .slice()
            .reverse()
            .map((ev, idx) => (
              <div key={idx} className="text-slate-300">
                <span className="text-slate-500">[{ev.timestamp_utc}]</span>{" "}
                <span className="text-sky-400 font-semibold">{ev.event}</span>{" "}
                {ev.job_id && <span className="text-indigo-300">({ev.job_id})</span>}{" "}
                <span className="text-slate-400">{JSON.stringify(ev.payload)}</span>
              </div>
            ))
        )}
      </div>
    </section>
  );
};
