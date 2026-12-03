"""SQLite persistence layer for CyberSentinel V3.

Stores uploaded dataset metadata (isolated by dataset_id / SHA-256),
analyst-managed security incidents, and optional cached IP intelligence.
All queries use parameterized SQL statements.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Sequence

from config import DEFAULT_DB_PATH

INCIDENT_STATUSES: tuple[str, ...] = ("Open", "Investigating", "Resolved", "False Positive")
INCIDENT_SEVERITIES: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


@dataclass(frozen=True)
class DatasetRecord:
    dataset_id: str
    filename: str
    file_sha256: str
    log_format: str
    total_lines: int
    parsed_count: int
    skipped_count: int
    duplicate_count: int
    ingested_at: str


@dataclass(frozen=True)
class IncidentRecord:
    incident_id: str
    dataset_id: str
    alert_id: str
    rule_id: str
    title: str
    severity: str
    status: str
    source_ip: str
    affected_users: tuple[str, ...]
    notes: str
    remediation: str
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class CachedIpIntel:
    ip_address: str
    provider: str
    abuse_confidence_score: int
    total_reports: int
    country_code: str
    isp: str
    domain: str
    usage_type: str
    fetched_at: str


class CyberSentinelDB:
    """Thread-safe SQLite repository for CyberSentinel V3."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS datasets (
                    dataset_id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    file_sha256 TEXT NOT NULL,
                    log_format TEXT NOT NULL,
                    total_lines INTEGER NOT NULL DEFAULT 0,
                    parsed_count INTEGER NOT NULL DEFAULT 0,
                    skipped_count INTEGER NOT NULL DEFAULT 0,
                    duplicate_count INTEGER NOT NULL DEFAULT 0,
                    ingested_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    dataset_id TEXT NOT NULL,
                    alert_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    affected_users TEXT NOT NULL DEFAULT '[]',
                    notes TEXT NOT NULL DEFAULT '',
                    remediation TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (dataset_id) REFERENCES datasets(dataset_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS ip_intel_cache (
                    ip_address TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    abuse_confidence_score INTEGER NOT NULL,
                    total_reports INTEGER NOT NULL,
                    country_code TEXT NOT NULL DEFAULT '',
                    isp TEXT NOT NULL DEFAULT '',
                    domain TEXT NOT NULL DEFAULT '',
                    usage_type TEXT NOT NULL DEFAULT '',
                    fetched_at TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()

    def upsert_dataset(
        self,
        dataset_id: str,
        filename: str,
        file_sha256: str,
        log_format: str,
        total_lines: int,
        parsed_count: int,
        skipped_count: int,
        duplicate_count: int,
    ) -> DatasetRecord:
        now = self._now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO datasets (
                    dataset_id, filename, file_sha256, log_format,
                    total_lines, parsed_count, skipped_count, duplicate_count, ingested_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(dataset_id) DO UPDATE SET
                    filename = excluded.filename,
                    log_format = excluded.log_format,
                    total_lines = excluded.total_lines,
                    parsed_count = excluded.parsed_count,
                    skipped_count = excluded.skipped_count,
                    duplicate_count = excluded.duplicate_count,
                    ingested_at = excluded.ingested_at
                """,
                (
                    dataset_id,
                    filename,
                    file_sha256,
                    log_format,
                    total_lines,
                    parsed_count,
                    skipped_count,
                    duplicate_count,
                    now,
                ),
            )
        return DatasetRecord(
            dataset_id=dataset_id,
            filename=filename,
            file_sha256=file_sha256,
            log_format=log_format,
            total_lines=total_lines,
            parsed_count=parsed_count,
            skipped_count=skipped_count,
            duplicate_count=duplicate_count,
            ingested_at=now,
        )

    def list_datasets(self) -> list[DatasetRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM datasets ORDER BY ingested_at DESC"
            ).fetchall()
        return [
            DatasetRecord(
                dataset_id=r["dataset_id"],
                filename=r["filename"],
                file_sha256=r["file_sha256"],
                log_format=r["log_format"],
                total_lines=r["total_lines"],
                parsed_count=r["parsed_count"],
                skipped_count=r["skipped_count"],
                duplicate_count=r["duplicate_count"],
                ingested_at=r["ingested_at"],
            )
            for r in rows
        ]

    def _next_incident_id(self, conn: sqlite3.Connection) -> str:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM incidents").fetchone()
        base = (row["cnt"] if row else 0) + 1
        while True:
            candidate = f"INC-{base:04d}"
            exists = conn.execute(
                "SELECT 1 FROM incidents WHERE incident_id = ?", (candidate,)
            ).fetchone()
            if not exists:
                return candidate
            base += 1

    def create_incident(
        self,
        dataset_id: str,
        alert_id: str,
        rule_id: str,
        title: str,
        severity: str,
        source_ip: str,
        affected_users: Sequence[str] = (),
        notes: str = "",
        remediation: str = "",
        status: str = "Open",
    ) -> IncidentRecord:
        if severity not in INCIDENT_SEVERITIES:
            raise ValueError(f"Invalid severity: {severity}")
        if status not in INCIDENT_STATUSES:
            raise ValueError(f"Invalid status: {status}")

        now = self._now_iso()
        users_json = json.dumps(list(affected_users))

        with self._connect() as conn:
            incident_id = self._next_incident_id(conn)
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, dataset_id, alert_id, rule_id, title,
                    severity, status, source_ip, affected_users,
                    notes, remediation, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    dataset_id,
                    alert_id,
                    rule_id,
                    title,
                    severity,
                    status,
                    source_ip,
                    users_json,
                    notes,
                    remediation,
                    now,
                    now,
                ),
            )
        return IncidentRecord(
            incident_id=incident_id,
            dataset_id=dataset_id,
            alert_id=alert_id,
            rule_id=rule_id,
            title=title,
            severity=severity,
            status=status,
            source_ip=source_ip,
            affected_users=tuple(affected_users),
            notes=notes,
            remediation=remediation,
            created_at=now,
            updated_at=now,
        )

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> IncidentRecord:
        try:
            users = tuple(json.loads(row["affected_users"]))
        except (json.JSONDecodeError, TypeError):
            users = ()
        return IncidentRecord(
            incident_id=row["incident_id"],
            dataset_id=row["dataset_id"],
            alert_id=row["alert_id"],
            rule_id=row["rule_id"],
            title=row["title"],
            severity=row["severity"],
            status=row["status"],
            source_ip=row["source_ip"],
            affected_users=users,
            notes=row["notes"],
            remediation=row["remediation"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def list_incidents(
        self,
        dataset_id: str | None = None,
        status: str | None = None,
    ) -> list[IncidentRecord]:
        clauses: list[str] = []
        params: list[object] = []
        if dataset_id is not None:
            clauses.append("dataset_id = ?")
            params.append(dataset_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"SELECT * FROM incidents {where_sql} ORDER BY updated_at DESC"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_incident(r) for r in rows]

    def get_incident(self, incident_id: str) -> IncidentRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
        return self._row_to_incident(row) if row else None

    def update_incident(
        self,
        incident_id: str,
        severity: str,
        status: str,
        notes: str,
        remediation: str,
    ) -> IncidentRecord | None:
        if severity not in INCIDENT_SEVERITIES:
            raise ValueError(f"Invalid severity: {severity}")
        if status not in INCIDENT_STATUSES:
            raise ValueError(f"Invalid status: {status}")

        now = self._now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE incidents
                SET severity = ?, status = ?, notes = ?, remediation = ?, updated_at = ?
                WHERE incident_id = ?
                """,
                (severity, status, notes, remediation, now, incident_id),
            )
            if cur.rowcount == 0:
                return None
        return self.get_incident(incident_id)

    def delete_incident(self, incident_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM incidents WHERE incident_id = ?", (incident_id,)
            )
        return cur.rowcount > 0

    def get_cached_ip_intel(
        self, ip_address: str, max_age_hours: int = 24
    ) -> CachedIpIntel | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM ip_intel_cache WHERE ip_address = ?", (ip_address,)
            ).fetchone()
        if not row:
            return None
        try:
            fetched_dt = datetime.fromisoformat(row["fetched_at"])
            if datetime.now(timezone.utc) - fetched_dt > timedelta(hours=max_age_hours):
                return None
        except ValueError:
            return None
        return CachedIpIntel(
            ip_address=row["ip_address"],
            provider=row["provider"],
            abuse_confidence_score=row["abuse_confidence_score"],
            total_reports=row["total_reports"],
            country_code=row["country_code"],
            isp=row["isp"],
            domain=row["domain"],
            usage_type=row["usage_type"],
            fetched_at=row["fetched_at"],
        )

    def save_ip_intel(
        self,
        ip_address: str,
        provider: str,
        abuse_confidence_score: int,
        total_reports: int,
        country_code: str = "",
        isp: str = "",
        domain: str = "",
        usage_type: str = "",
    ) -> CachedIpIntel:
        now = self._now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ip_intel_cache (
                    ip_address, provider, abuse_confidence_score, total_reports,
                    country_code, isp, domain, usage_type, fetched_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip_address) DO UPDATE SET
                    provider = excluded.provider,
                    abuse_confidence_score = excluded.abuse_confidence_score,
                    total_reports = excluded.total_reports,
                    country_code = excluded.country_code,
                    isp = excluded.isp,
                    domain = excluded.domain,
                    usage_type = excluded.usage_type,
                    fetched_at = excluded.fetched_at
                """,
                (
                    ip_address,
                    provider,
                    abuse_confidence_score,
                    total_reports,
                    country_code,
                    isp,
                    domain,
                    usage_type,
                    now,
                ),
            )
        return CachedIpIntel(
            ip_address=ip_address,
            provider=provider,
            abuse_confidence_score=abuse_confidence_score,
            total_reports=total_reports,
            country_code=country_code,
            isp=isp,
            domain=domain,
            usage_type=usage_type,
            fetched_at=now,
        )
