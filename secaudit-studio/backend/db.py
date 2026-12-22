from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .schemas import (
    DiffStatusType,
    NormalizedAsset,
    PostureType,
    ReportSummary,
    ScanJobRecord,
    ScopeNoteIn,
    ScopeNoteOut,
    ScopeTagType,
    TransportType,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_evidence_sha256(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_asset_id(transport: str, identifier: str) -> str:
    return hashlib.sha256(f"{transport}:{identifier.lower()}".encode("utf-8")).hexdigest()[:16]


_MIGRATION_V1_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_notes (
    note_id TEXT PRIMARY KEY,
    operator_name TEXT NOT NULL,
    engagement_label TEXT NOT NULL,
    authorized_targets TEXT NOT NULL,
    ticket_or_reference TEXT NOT NULL,
    notes TEXT NOT NULL,
    created_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    authorization_note_id TEXT,
    transport TEXT NOT NULL,
    identifier TEXT NOT NULL,
    first_seen_utc TEXT NOT NULL,
    last_seen_utc TEXT NOT NULL,
    security_posture TEXT NOT NULL,
    diff_status TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    posture_fingerprint TEXT NOT NULL,
    FOREIGN KEY (authorization_note_id) REFERENCES scope_notes(note_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_assets_transport_diff ON assets(transport, diff_status);

CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    module TEXT NOT NULL,
    target TEXT NOT NULL,
    interface TEXT NOT NULL,
    mutex_key TEXT NOT NULL,
    status TEXT NOT NULL,
    progress REAL NOT NULL,
    scope_tag TEXT NOT NULL,
    authorization_note_id TEXT,
    created_utc TEXT NOT NULL,
    started_utc TEXT,
    finished_utc TEXT,
    summary TEXT NOT NULL,
    error TEXT,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS job_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    FOREIGN KEY (job_id) REFERENCES jobs(job_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    created_utc TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    authorization_note_id TEXT,
    evidence_sha256 TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    html_body TEXT NOT NULL
);
"""


class StudioDatabase:
    """Thread-safe SQLite WAL repository with versioned migrations and drift diffing."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._apply_migrations()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _apply_migrations(self) -> None:
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_utc TEXT NOT NULL);"
        )
        cur = self._conn.execute("SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations;")
        current_version = int(cur.fetchone()["v"])
        if current_version < 1:
            self._conn.executescript(_MIGRATION_V1_SQL)
            self._conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_utc) VALUES (?, ?)",
                (1, utc_now_iso()),
            )
            self._conn.commit()

    def schema_version(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations;").fetchone()
            return int(row["v"])

    # --- Scope Notes ---
    def create_scope_note(self, data: ScopeNoteIn) -> ScopeNoteOut:
        note_id = f"scope-{uuid.uuid4().hex[:12]}"
        created = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO scope_notes (note_id, operator_name, engagement_label, authorized_targets, ticket_or_reference, notes, created_utc)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    note_id,
                    data.operator_name,
                    data.engagement_label,
                    data.authorized_targets,
                    data.ticket_or_reference,
                    data.notes,
                    created,
                ),
            )
            self._conn.commit()
        return ScopeNoteOut(note_id=note_id, created_utc=created, **data.model_dump())

    def get_scope_note(self, note_id: str | None) -> ScopeNoteOut | None:
        if not note_id:
            return None
        with self._lock:
            row = self._conn.execute("SELECT * FROM scope_notes WHERE note_id = ?", (note_id,)).fetchone()
            if row is None:
                return None
            return ScopeNoteOut(**dict(row))

    def list_scope_notes(self, limit: int = 50) -> list[ScopeNoteOut]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scope_notes ORDER BY created_utc DESC LIMIT ?", (limit,)
            ).fetchall()
            return [ScopeNoteOut(**dict(r)) for r in rows]

    # --- Assets & Baseline Drift Diffing ---
    @staticmethod
    def _posture_fingerprint(posture: PostureType, metadata: dict[str, Any]) -> str:
        # Compare security-relevant attributes, ignoring volatile timestamps or transient RSSI jitter +/- small shifts
        stable = {
            k: v
            for k, v in metadata.items()
            if k not in {"rssi_dbm", "signal_dbm", "last_seen_utc", "probe_ms"}
        }
        if "rssi_dbm" in metadata and isinstance(metadata["rssi_dbm"], (int, float)):
            # Bucket RSSI in 15 dBm bands so normal noise does not trigger false drift
            stable["rssi_band"] = int(metadata["rssi_dbm"] // 15)
        return compute_evidence_sha256({"posture": posture, "stable": stable})

    def upsert_transport_observation(
        self,
        *,
        transport: TransportType,
        observations: list[dict[str, Any]],
        authorization_note_id: str | None,
        mark_missing: bool = True,
    ) -> tuple[list[NormalizedAsset], dict[str, int]]:
        """Persist observations for a transport and compute deterministic drift status."""
        now = utc_now_iso()
        counts = {"new": 0, "unchanged": 0, "drifted": 0, "missing": 0}
        result_assets: list[NormalizedAsset] = []
        seen_ids: set[str] = set()

        with self._lock:
            existing_rows = {
                row["asset_id"]: dict(row)
                for row in self._conn.execute("SELECT * FROM assets WHERE transport = ?", (transport,)).fetchall()
            }

            for obs in observations:
                identifier = str(obs["identifier"])
                posture: PostureType = obs.get("security_posture", "warn")
                metadata: dict[str, Any] = dict(obs.get("metadata", {}))
                asset_id = compute_asset_id(transport, identifier)
                seen_ids.add(asset_id)

                evidence_sha = compute_evidence_sha256(
                    {"transport": transport, "identifier": identifier, "posture": posture, "metadata": metadata}
                )
                fp = self._posture_fingerprint(posture, metadata)
                prev = existing_rows.get(asset_id)
                if prev is None:
                    diff_status: DiffStatusType = "new"
                    first_seen = now
                else:
                    first_seen = prev["first_seen_utc"]
                    if prev["diff_status"] == "missing" or prev["posture_fingerprint"] != fp:
                        diff_status = "drifted"
                    else:
                        diff_status = "unchanged"

                counts[diff_status] += 1
                self._conn.execute(
                    """
                    INSERT INTO assets (
                        asset_id, authorization_note_id, transport, identifier,
                        first_seen_utc, last_seen_utc, security_posture, diff_status,
                        evidence_sha256, metadata_json, posture_fingerprint
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(asset_id) DO UPDATE SET
                        authorization_note_id = excluded.authorization_note_id,
                        last_seen_utc = excluded.last_seen_utc,
                        security_posture = excluded.security_posture,
                        diff_status = excluded.diff_status,
                        evidence_sha256 = excluded.evidence_sha256,
                        metadata_json = excluded.metadata_json,
                        posture_fingerprint = excluded.posture_fingerprint
                    """,
                    (
                        asset_id,
                        authorization_note_id,
                        transport,
                        identifier,
                        first_seen,
                        now,
                        posture,
                        diff_status,
                        evidence_sha,
                        json.dumps(metadata, sort_keys=True),
                        fp,
                    ),
                )
                result_assets.append(
                    NormalizedAsset(
                        asset_id=asset_id,
                        authorization_note_id=authorization_note_id,
                        transport=transport,
                        identifier=identifier,
                        first_seen_utc=first_seen,
                        last_seen_utc=now,
                        security_posture=posture,
                        diff_status=diff_status,
                        evidence_sha256=evidence_sha,
                        metadata=metadata,
                    )
                )

            if mark_missing:
                for prev_id, prev_row in existing_rows.items():
                    if prev_id not in seen_ids and prev_row["diff_status"] != "missing":
                        self._conn.execute(
                            "UPDATE assets SET diff_status = 'missing' WHERE asset_id = ?",
                            (prev_id,),
                        )
                        counts["missing"] += 1
            self._conn.commit()
        return result_assets, counts

    def list_assets(
        self,
        *,
        transport: str | None = None,
        diff_statuses: list[str] | None = None,
        posture: str | None = None,
        limit: int = 500,
    ) -> list[NormalizedAsset]:
        clauses: list[str] = []
        params: list[Any] = []
        if transport and transport != "all":
            clauses.append("transport = ?")
            params.append(transport)
        if diff_statuses:
            placeholders = ",".join("?" for _ in diff_statuses)
            clauses.append(f"diff_status IN ({placeholders})")
            params.extend(diff_statuses)
        if posture and posture != "all":
            clauses.append("security_posture = ?")
            params.append(posture)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM assets {where_sql} ORDER BY last_seen_utc DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            out: list[NormalizedAsset] = []
            for r in rows:
                out.append(
                    NormalizedAsset(
                        asset_id=r["asset_id"],
                        authorization_note_id=r["authorization_note_id"],
                        transport=r["transport"],
                        identifier=r["identifier"],
                        first_seen_utc=r["first_seen_utc"],
                        last_seen_utc=r["last_seen_utc"],
                        security_posture=r["security_posture"],
                        diff_status=r["diff_status"],
                        evidence_sha256=r["evidence_sha256"],
                        metadata=json.loads(r["metadata_json"]),
                    )
                )
            return out

    # --- Jobs & Logs ---
    def save_job(self, job: ScanJobRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO jobs (
                    job_id, module, target, interface, mutex_key, status, progress,
                    scope_tag, authorization_note_id, created_utc, started_utc, finished_utc,
                    summary, error, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(job_id) DO UPDATE SET
                    status = excluded.status,
                    progress = excluded.progress,
                    started_utc = excluded.started_utc,
                    finished_utc = excluded.finished_utc,
                    summary = excluded.summary,
                    error = excluded.error,
                    payload_json = excluded.payload_json
                """,
                (
                    job.job_id,
                    job.module,
                    job.target,
                    job.interface,
                    job.mutex_key,
                    job.status,
                    job.progress,
                    job.scope_tag,
                    job.authorization_note_id,
                    job.created_utc,
                    job.started_utc,
                    job.finished_utc,
                    job.summary,
                    job.error,
                    job.model_dump_json(),
                ),
            )
            self._conn.commit()

    def get_job(self, job_id: str) -> ScanJobRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT payload_json FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row is None:
                return None
            return ScanJobRecord.model_validate_json(row["payload_json"])

    def list_jobs(self, limit: int = 50) -> list[ScanJobRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM jobs ORDER BY created_utc DESC LIMIT ?", (limit,)
            ).fetchall()
            return [ScanJobRecord.model_validate_json(r["payload_json"]) for r in rows]

    def append_job_log(self, job_id: str, level: str, message: str) -> str:
        ts = utc_now_iso()
        with self._lock:
            self._conn.execute(
                "INSERT INTO job_logs (job_id, timestamp_utc, level, message) VALUES (?, ?, ?, ?)",
                (job_id, ts, level, message),
            )
            self._conn.commit()
        return ts

    def get_job_logs(self, job_id: str) -> list[dict[str, str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT timestamp_utc, level, message FROM job_logs WHERE job_id = ? ORDER BY id ASC",
                (job_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Reports ---
    def save_report(self, summary: ReportSummary, html_body: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO reports (report_id, created_utc, scope_tag, authorization_note_id, evidence_sha256, summary_json, html_body)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    summary.report_id,
                    summary.created_utc,
                    summary.scope_tag,
                    summary.authorization_note_id,
                    summary.evidence_sha256,
                    summary.model_dump_json(),
                    html_body,
                ),
            )
            self._conn.commit()

    def list_reports(self, limit: int = 30) -> list[ReportSummary]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT summary_json FROM reports ORDER BY created_utc DESC LIMIT ?", (limit,)
            ).fetchall()
            return [ReportSummary.model_validate_json(r["summary_json"]) for r in rows]

    def get_report(self, report_id: str) -> tuple[ReportSummary, str] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT summary_json, html_body FROM reports WHERE report_id = ?", (report_id,)
            ).fetchone()
            if row is None:
                return None
            return ReportSummary.model_validate_json(row["summary_json"]), str(row["html_body"])

    def resolve_scope_tag(self, note_id: str | None) -> ScopeTagType:
        return "VERIFIED_SCOPE_NOTE" if self.get_scope_note(note_id) is not None else "WARN_UNVERIFIED_SCOPE"
