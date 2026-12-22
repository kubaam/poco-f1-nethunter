from __future__ import annotations

import asyncio
import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from .db import StudioDatabase, utc_now_iso
from .modules.ble_audit import run_ble_audit
from .modules.lab_rf_verify import run_lab_rf_verification
from .modules.lan_audit import run_lan_audit
from .modules.reporting import generate_report
from .modules.web_audit import run_web_audit
from .modules.wifi_audit import run_wifi_audit
from .rf_engine import RfEngine
from .schemas import AutoQueueConfig, AutoQueueStatus, RemediationItem, ScanJobRecord, ScanJobRequest
from .validation import validate_interface_name
from .ws_hub import WsEventHub


class InterfaceMutexManager:
    """Strict per-interface asyncio mutexes preventing concurrent contention on radios/adapters."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}

    def lock_for(self, mutex_key: str) -> asyncio.Lock:
        if mutex_key not in self._locks:
            self._locks[mutex_key] = asyncio.Lock()
        return self._locks[mutex_key]


class AutoOrchestrator:
    """Single-threaded sequential scheduler rotating rf_selftest -> wifi -> ble -> lan -> web -> report."""

    def __init__(self, db: StudioDatabase, hub: WsEventHub, rf_engine: RfEngine | None = None) -> None:
        self.db = db
        self.hub = hub
        self.rf_engine = rf_engine or RfEngine()
        self.mutexes = InterfaceMutexManager()
        self._running_tasks: dict[str, asyncio.Task[Any]] = {}
        self._remediations_cache: list[RemediationItem] = []

        self._auto_config = AutoQueueConfig()
        self._auto_task: asyncio.Task[None] | None = None
        self._auto_running = False
        self._cycle_count = 0
        self._current_stage: str | None = None
        self._last_cycle_utc: str | None = None
        self._next_cycle_utc: str | None = None

    @staticmethod
    def _mutex_key_for(req: ScanJobRequest) -> str:
        iface = validate_interface_name(req.interface)
        if req.module in {"wifi", "lab_rf", "rf_selftest"}:
            return f"phy:{iface}"
        if req.module == "ble":
            return f"hci:{iface}"
        if req.module == "lan":
            return "lan_default"
        if req.module == "web":
            return "web_default"
        return "report_default"

    async def _log(self, job_id: str, level: str, message: str) -> None:
        ts = self.db.append_job_log(job_id, level, message)
        await self.hub.emit("job.log", {"timestamp_utc": ts, "level": level, "message": message}, job_id=job_id)

    async def enqueue_job(self, req: ScanJobRequest) -> ScanJobRecord:
        job_id = f"job-{uuid.uuid4().hex[:10]}"
        mutex_key = self._mutex_key_for(req)
        scope_tag = self.db.resolve_scope_tag(req.authorization_note_id)
        job = ScanJobRecord(
            job_id=job_id,
            module=req.module,
            target=req.target,
            interface=req.interface,
            mutex_key=mutex_key,
            status="queued",
            progress=0.0,
            scope_tag=scope_tag,
            authorization_note_id=req.authorization_note_id,
            created_utc=utc_now_iso(),
        )
        self.db.save_job(job)
        await self.hub.emit(
            "job.queued",
            {
                "module": job.module,
                "target": job.target,
                "mutex_key": job.mutex_key,
                "scope_tag": job.scope_tag,
            },
            job_id=job_id,
        )
        task = asyncio.create_task(self._execute_job(job_id, req))
        self._running_tasks[job_id] = task
        return job

    async def abort_job(self, job_id: str) -> ScanJobRecord | None:
        task = self._running_tasks.get(job_id)
        if task is not None and not task.done():
            task.cancel()
        job = self.db.get_job(job_id)
        if job is not None and job.status in {"queued", "running"}:
            job.status = "aborted"
            job.finished_utc = utc_now_iso()
            job.summary = "Aborted by operator."
            self.db.save_job(job)
            await self.hub.emit("job.error", {"status": "aborted", "message": job.summary}, job_id=job_id)
        return job

    async def _execute_job(self, job_id: str, req: ScanJobRequest) -> None:
        job = self.db.get_job(job_id)
        if job is None:
            return
        lock = self.mutexes.lock_for(job.mutex_key)
        try:
            async with lock:
                job.status = "running"
                job.started_utc = utc_now_iso()
                job.progress = 0.1
                self.db.save_job(job)
                await self.hub.emit("job.started", {"module": req.module, "mutex_key": job.mutex_key}, job_id=job_id)
                await self._log(job_id, "INFO", f"Acquired mutex {job.mutex_key} (scope={job.scope_tag})")
                await self.hub.emit("job.progress", {"progress": 0.25}, job_id=job_id)

                result = await self._run_module(job_id, req)
                observations = result.get("observations", [])
                remediations: list[RemediationItem] = result.get("remediations", [])
                traces = result.get("traces", [])

                self._remediations_cache.extend(remediations)
                # Keep cache bounded
                if len(self._remediations_cache) > 500:
                    self._remediations_cache = self._remediations_cache[-500:]

                diff_counts: dict[str, int] = {}
                transport = self._transport_for_module(req.module)
                if observations and transport is not None:
                    assets, diff_counts = self.db.upsert_transport_observation(
                        transport=transport,  # type: ignore[arg-type]
                        observations=observations,
                        authorization_note_id=req.authorization_note_id,
                        mark_missing=(req.module in {"wifi", "lan"}),
                    )
                    await self.hub.emit(
                        "inventory.diff",
                        {"transport": transport, "diff_counts": diff_counts, "total": len(assets)},
                        job_id=job_id,
                    )

                job.status = "completed"
                job.progress = 1.0
                job.finished_utc = utc_now_iso()
                job.summary = str(result.get("summary", "Completed"))
                job.traces = traces
                job.remediations = remediations
                job.assets_count = len(observations)
                job.diff_counts = diff_counts
                self.db.save_job(job)
                await self._log(job_id, "INFO", job.summary)
                await self.hub.emit(
                    "job.completed",
                    {"summary": job.summary, "diff_counts": diff_counts, "remediation_count": len(remediations)},
                    job_id=job_id,
                )
        except asyncio.CancelledError:
            job.status = "aborted"
            job.finished_utc = utc_now_iso()
            job.summary = "Job cancelled immediately by operator."
            self.db.save_job(job)
            await self.hub.emit("job.error", {"status": "aborted", "message": job.summary}, job_id=job_id)
        except Exception as exc:
            job.status = "failed"
            job.finished_utc = utc_now_iso()
            job.error = str(exc)
            job.summary = f"Module {req.module} failed: {exc}"
            self.db.save_job(job)
            await self._log(job_id, "ERROR", job.summary)
            await self.hub.emit("job.error", {"status": "failed", "error": str(exc)}, job_id=job_id)
        finally:
            self._running_tasks.pop(job_id, None)

    @staticmethod
    def _transport_for_module(module: str) -> str | None:
        return {
            "wifi": "wifi",
            "ble": "ble",
            "lan": "lan",
            "web": "web",
            "rf_selftest": "rf",
            "lab_rf": "rf",
        }.get(module)

    async def _run_module(self, job_id: str, req: ScanJobRequest) -> dict[str, Any]:
        if req.module == "rf_selftest":
            res, traces = await self.rf_engine.discover_capabilities()
            await self.hub.emit("rf.capabilities", res.model_dump(), job_id=job_id)
            await self.hub.emit("preflight.status", {"overall": res.overall_posture, "platform": res.platform}, job_id=job_id)
            obs = [
                {
                    "identifier": f"{a.interface} ({a.phy})",
                    "security_posture": a.posture,
                    "metadata": a.model_dump(),
                }
                for a in res.adapters
            ]
            return {
                "observations": obs,
                "remediations": [],
                "traces": traces,
                "summary": f"RF self-test on {res.platform}: {len(res.adapters)} adapter(s), regdom={res.regulatory_domain}.",
            }

        if req.module == "wifi":
            # Build baseline BSSID map per SSID from previous observations
            prev_wifi = self.db.list_assets(transport="wifi", limit=500)
            baseline: dict[str, set[str]] = {}
            for a in prev_wifi:
                ssid = str(a.metadata.get("ssid", ""))
                bssid = str(a.metadata.get("bssid", ""))
                if ssid and bssid:
                    baseline.setdefault(ssid, set()).add(bssid)
            return await run_wifi_audit(interface=req.interface, baseline_bssids_by_ssid=baseline)

        if req.module == "lab_rf":
            return await run_lab_rf_verification(
                rf_engine=self.rf_engine,
                interface=req.interface,
                opt_in_active_rf=req.opt_in_active_rf,
                channel=req.channel,
                max_packets=req.max_packets,
                max_duration_sec=req.max_duration_sec,
            )

        if req.module == "ble":
            return await run_ble_audit(interface=req.interface)

        if req.module == "lan":
            return await run_lan_audit(target=req.target)

        if req.module == "web":
            return await run_web_audit(target=req.target)

        if req.module == "report":
            summary, html_doc = self.create_report(req.authorization_note_id)
            return {
                "observations": [],
                "remediations": [],
                "traces": [],
                "summary": f"Generated deterministic report {summary.report_id} ({summary.total_assets} assets, {summary.remediation_count} remediations).",
            }

        raise ValueError(f"Unknown module: {req.module}")

    def create_report(self, authorization_note_id: str | None) -> tuple[Any, str]:
        assets = self.db.list_assets(limit=1000)
        scope_tag = self.db.resolve_scope_tag(authorization_note_id)
        summary, html_doc = generate_report(
            assets=assets,
            remediations=self._remediations_cache,
            scope_tag=scope_tag,
            authorization_note_id=authorization_note_id,
        )
        self.db.save_report(summary, html_doc)
        return summary, html_doc

    # --- Sequential Auto-Orchestrator Loop ---
    async def start_auto_loop(self, cfg: AutoQueueConfig) -> AutoQueueStatus:
        if self._auto_running:
            return self.auto_status()
        self._auto_config = cfg
        self._auto_running = True
        self._auto_task = asyncio.create_task(self._auto_loop_worker())
        return self.auto_status()

    async def stop_auto_loop(self) -> AutoQueueStatus:
        self._auto_running = False
        if self._auto_task is not None and not self._auto_task.done():
            self._auto_task.cancel()
        for job_id in list(self._running_tasks.keys()):
            await self.abort_job(job_id)
        self._current_stage = None
        return self.auto_status()

    def auto_status(self) -> AutoQueueStatus:
        return AutoQueueStatus(
            running=self._auto_running,
            cycle_count=self._cycle_count,
            current_stage=self._current_stage,
            last_cycle_utc=self._last_cycle_utc,
            next_cycle_utc=self._next_cycle_utc,
            config=self._auto_config,
        )

    async def _auto_loop_worker(self) -> None:
        stages: list[tuple[str, str, str]] = [
            ("rf_selftest", self._auto_config.wifi_interface, "auto"),
            ("wifi", self._auto_config.wifi_interface, "auto"),
            ("ble", self._auto_config.ble_interface, "auto"),
            ("lan", "auto", self._auto_config.lan_target),
        ]
        if self._auto_config.include_lab_rf:
            stages.insert(2, ("lab_rf", self._auto_config.wifi_interface, "auto"))

        try:
            while self._auto_running:
                self._cycle_count += 1
                self._last_cycle_utc = utc_now_iso()
                for mod, iface, target in stages:
                    if not self._auto_running:
                        break
                    self._current_stage = mod
                    job = await self.enqueue_job(
                        ScanJobRequest(
                            module=mod,  # type: ignore[arg-type]
                            interface=iface,
                            target=target,
                            authorization_note_id=self._auto_config.authorization_note_id,
                            opt_in_active_rf=(mod == "lab_rf"),
                        )
                    )
                    task = self._running_tasks.get(job.job_id)
                    if task is not None:
                        await task

                for web_url in self._auto_config.web_targets:
                    if not self._auto_running:
                        break
                    self._current_stage = f"web:{web_url}"
                    job = await self.enqueue_job(
                        ScanJobRequest(
                            module="web",
                            target=web_url,
                            authorization_note_id=self._auto_config.authorization_note_id,
                        )
                    )
                    task = self._running_tasks.get(job.job_id)
                    if task is not None:
                        await task

                if self._auto_running:
                    self._current_stage = "report"
                    rep_job = await self.enqueue_job(
                        ScanJobRequest(
                            module="report",
                            authorization_note_id=self._auto_config.authorization_note_id,
                        )
                    )
                    rep_task = self._running_tasks.get(rep_job.job_id)
                    if rep_task is not None:
                        await rep_task

                self._current_stage = "sleeping"
                delay = self._auto_config.cadence_sec + random.uniform(0, float(self._auto_config.jitter_sec))
                next_dt = datetime.now(timezone.utc) + timedelta(seconds=delay)
                self._next_cycle_utc = next_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                await asyncio.sleep(delay)
        except asyncio.CancelledError:
            self._auto_running = False
            self._current_stage = None
