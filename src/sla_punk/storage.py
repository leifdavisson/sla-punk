# SPDX-License-Identifier: AGPL-3.0-or-later
"""Persistence Engine for Contracts, Probe Metrics, Incidents, Append-Only Evidence & Claim Audit Trail."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sla_punk.evidence import GENESIS_HASH, ArbitrationEvidenceBundle, compute_contract_sha256
from sla_punk.incidents import ClaimStatus, IncidentRecord
from sla_punk.probes import ProbeResult
from sla_punk.schema import MonitoredServiceContract


class SqliteStorageEngine:
    """Zero-dependency SQLite persistence engine sharing DDL & append-only triggers with PostgreSQL 19."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, column_ddl: str) -> None:
        existing = {
            str(r["name"])
            for r in conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_ddl}")

    def init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS monitored_services (
                    service_identifier TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    service_category TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    sla_tier_mode TEXT NOT NULL,
                    contract_json TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS probe_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    service_identifier TEXT NOT NULL,
                    probe_type TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    succeeded INTEGER NOT NULL,
                    latency_ms REAL,
                    jitter_ms REAL,
                    packet_loss_pct REAL,
                    throughput_mbps REAL,
                    http_status_code INTEGER,
                    captured_headers_json TEXT NOT NULL,
                    hops_json TEXT NOT NULL,
                    vendor_incident_id TEXT,
                    executed_command TEXT NOT NULL DEFAULT '',
                    raw_output TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_probe_metrics_service_ts
                    ON probe_metrics (service_identifier, timestamp_utc DESC);

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    service_identifier TEXT NOT NULL,
                    started_at_utc TEXT NOT NULL,
                    last_failure_utc TEXT NOT NULL,
                    resolved_at_utc TEXT,
                    status TEXT NOT NULL,
                    carrier_ticket_number TEXT,
                    ticket_opened_at_utc TEXT,
                    rfo_summary TEXT,
                    approved_credit_amount REAL,
                    contract_sha256 TEXT,
                    contract_snapshot_json TEXT,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_started
                    ON incidents (started_at_utc DESC);

                CREATE TABLE IF NOT EXISTS arbitration_evidence (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    bundle_id TEXT UNIQUE NOT NULL,
                    incident_id TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    ntp_clock_offset_ms REAL NOT NULL,
                    raw_logs_json TEXT NOT NULL,
                    prev_bundle_sha256 TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    chain_sha256 TEXT NOT NULL,
                    ntp_sync_status TEXT NOT NULL DEFAULT 'unverified',
                    provenance TEXT NOT NULL DEFAULT 'automated_probe',
                    vantage_host TEXT NOT NULL DEFAULT '',
                    contract_sha256 TEXT NOT NULL DEFAULT ''
                );

                CREATE TRIGGER IF NOT EXISTS trg_arbitration_evidence_no_update
                BEFORE UPDATE ON arbitration_evidence
                BEGIN
                    SELECT RAISE(ABORT, 'arbitration_evidence table is append-only');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_arbitration_evidence_no_delete
                BEFORE DELETE ON arbitration_evidence
                BEGIN
                    SELECT RAISE(ABORT, 'arbitration_evidence table is append-only');
                END;

                CREATE TABLE IF NOT EXISTS incident_audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    incident_id TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    actor_email TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    auth_method TEXT NOT NULL,
                    previous_status TEXT,
                    new_status TEXT NOT NULL,
                    carrier_ticket_number TEXT,
                    rfo_summary TEXT,
                    approved_credit_amount REAL,
                    event_note TEXT NOT NULL DEFAULT '',
                    event_sha256 TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_incident_audit_log_inc
                    ON incident_audit_log (incident_id, seq ASC);

                CREATE TRIGGER IF NOT EXISTS trg_incident_audit_log_no_update
                BEFORE UPDATE ON incident_audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'incident_audit_log table is append-only');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_incident_audit_log_no_delete
                BEFORE DELETE ON incident_audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'incident_audit_log table is append-only');
                END;

                CREATE TABLE IF NOT EXISTS daemon_heartbeats (
                    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                    last_heartbeat_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sso_connectors (
                    provider TEXT PRIMARY KEY,
                    tenant_or_domain TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    encrypted_client_secret TEXT NOT NULL,
                    auto_sla_service_identifier TEXT,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS mail_relay_settings (
                    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                    transport TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    encrypted_secret TEXT,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS probe_hourly_rollups (
                    service_identifier TEXT NOT NULL,
                    probe_type TEXT NOT NULL,
                    hour_bucket_utc TEXT NOT NULL,
                    sample_count INTEGER NOT NULL,
                    success_count INTEGER NOT NULL,
                    avg_latency_ms REAL,
                    max_packet_loss_pct REAL,
                    PRIMARY KEY (service_identifier, probe_type, hour_bucket_utc)
                );
                """
            )
            # Safe additive migrations for pre-existing local SQLite databases
            self._ensure_column(conn, "probe_metrics", "executed_command", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "incidents", "ticket_opened_at_utc", "TEXT")
            self._ensure_column(conn, "incidents", "contract_sha256", "TEXT")
            self._ensure_column(conn, "incidents", "contract_snapshot_json", "TEXT")
            self._ensure_column(
                conn, "arbitration_evidence", "ntp_sync_status", "TEXT NOT NULL DEFAULT 'unverified'"
            )
            self._ensure_column(
                conn, "arbitration_evidence", "provenance", "TEXT NOT NULL DEFAULT 'automated_probe'"
            )
            self._ensure_column(conn, "arbitration_evidence", "vantage_host", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "arbitration_evidence", "contract_sha256", "TEXT NOT NULL DEFAULT ''")

    def upsert_contract(self, contract: MonitoredServiceContract, now_utc: datetime | None = None) -> None:
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO monitored_services (
                    service_identifier, name, service_category, provider, sla_tier_mode, contract_json, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(service_identifier) DO UPDATE SET
                    name = excluded.name,
                    service_category = excluded.service_category,
                    provider = excluded.provider,
                    sla_tier_mode = excluded.sla_tier_mode,
                    contract_json = excluded.contract_json,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    contract.service_identifier,
                    contract.name,
                    contract.service_category.value,
                    contract.provider,
                    contract.sla_tier_mode.value,
                    contract.model_dump_json(),
                    ts,
                ),
            )

    def get_contract(self, service_identifier: str) -> MonitoredServiceContract | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT contract_json FROM monitored_services WHERE service_identifier = ?",
                (service_identifier,),
            ).fetchone()
        if row is None:
            return None
        return MonitoredServiceContract.model_validate_json(row["contract_json"])

    def get_incident_contract(self, incident_id: str) -> tuple[MonitoredServiceContract | None, str | None]:
        """Return the breach-time frozen contract snapshot (falling back to active contract for legacy rows)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT service_identifier, contract_sha256, contract_snapshot_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row is None:
                return None, None
            if row["contract_snapshot_json"]:
                frozen = MonitoredServiceContract.model_validate_json(row["contract_snapshot_json"])
                digest = row["contract_sha256"] or compute_contract_sha256(frozen)
                return frozen, digest
            live = conn.execute(
                "SELECT contract_json FROM monitored_services WHERE service_identifier = ?",
                (row["service_identifier"],),
            ).fetchone()
        if live is None:
            return None, None
        live_contract = MonitoredServiceContract.model_validate_json(live["contract_json"])
        return live_contract, compute_contract_sha256(live_contract)

    def list_contracts(self) -> list[MonitoredServiceContract]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT contract_json FROM monitored_services ORDER BY service_identifier"
            ).fetchall()
        return [MonitoredServiceContract.model_validate_json(row["contract_json"]) for row in rows]

    def delete_contract(self, service_identifier: str) -> bool:
        """Delete an active/draft contract and its raw probe pings while preserving 7-year arbitration evidence."""
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM monitored_services WHERE service_identifier = ?",
                (service_identifier,),
            )
            deleted = (cur.rowcount or 0) > 0
            conn.execute("DELETE FROM probe_metrics WHERE service_identifier = ?", (service_identifier,))
            conn.execute("DELETE FROM probe_hourly_rollups WHERE service_identifier = ?", (service_identifier,))
        return deleted

    def record_probe_result(self, service_id: str, result: ProbeResult) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO probe_metrics (
                    service_identifier, probe_type, timestamp_utc, succeeded,
                    latency_ms, jitter_ms, packet_loss_pct, throughput_mbps,
                    http_status_code, captured_headers_json, hops_json, vendor_incident_id,
                    executed_command, raw_output
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    service_id,
                    result.probe_type,
                    result.timestamp_utc.isoformat(),
                    1 if result.succeeded else 0,
                    result.latency_ms,
                    result.jitter_ms,
                    result.packet_loss_pct,
                    result.throughput_mbps,
                    result.http_status_code,
                    json.dumps(result.captured_headers),
                    json.dumps(result.hops),
                    result.vendor_incident_id,
                    result.executed_command,
                    result.raw_output,
                ),
            )

    def get_recent_probe_results(self, service_id: str, limit: int = 20) -> list[ProbeResult]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM probe_metrics
                WHERE service_identifier = ?
                ORDER BY timestamp_utc DESC, id DESC
                LIMIT ?
                """,
                (service_id, limit),
            ).fetchall()
        results: list[ProbeResult] = []
        for raw_row in rows:
            row = dict(raw_row)
            results.append(
                ProbeResult(
                    probe_type=row["probe_type"],
                    timestamp_utc=datetime.fromisoformat(row["timestamp_utc"]),
                    succeeded=bool(row["succeeded"]),
                    latency_ms=row["latency_ms"],
                    jitter_ms=row["jitter_ms"],
                    packet_loss_pct=row["packet_loss_pct"],
                    throughput_mbps=row["throughput_mbps"],
                    http_status_code=row["http_status_code"],
                    captured_headers=json.loads(row["captured_headers_json"]),
                    hops=json.loads(row["hops_json"]),
                    vendor_incident_id=row["vendor_incident_id"],
                    executed_command=str(row.get("executed_command") or ""),
                    raw_output=row["raw_output"],
                )
            )
        return results

    @staticmethod
    def _insert_audit_event(
        conn: sqlite3.Connection,
        incident_id: str,
        timestamp_iso: str,
        actor_email: str,
        actor_role: str,
        auth_method: str,
        previous_status: str | None,
        new_status: str,
        carrier_ticket_number: str | None,
        rfo_summary: str | None,
        approved_credit_amount: float | None,
        event_note: str,
    ) -> None:
        event_id = f"AUD-{uuid.uuid4().hex[:10].upper()}"
        canonical = json.dumps(
            {
                "event_id": event_id,
                "incident_id": incident_id,
                "timestamp_utc": timestamp_iso,
                "actor_email": actor_email,
                "actor_role": actor_role,
                "auth_method": auth_method,
                "previous_status": previous_status,
                "new_status": new_status,
                "carrier_ticket_number": carrier_ticket_number,
                "rfo_summary": rfo_summary,
                "approved_credit_amount": approved_credit_amount,
                "event_note": event_note,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        event_sha = hashlib.sha256(canonical).hexdigest()
        conn.execute(
            """
            INSERT INTO incident_audit_log (
                event_id, incident_id, timestamp_utc, actor_email, actor_role, auth_method,
                previous_status, new_status, carrier_ticket_number, rfo_summary,
                approved_credit_amount, event_note, event_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                incident_id,
                timestamp_iso,
                actor_email,
                actor_role,
                auth_method,
                previous_status,
                new_status,
                carrier_ticket_number,
                rfo_summary,
                approved_credit_amount,
                event_note,
                event_sha,
            ),
        )

    def upsert_incident(
        self,
        incident: IncidentRecord,
        now_utc: datetime | None = None,
        contract: MonitoredServiceContract | None = None,
        actor_email: str = "system@sla-punk.local",
        actor_role: str = "daemon",
        auth_method: str = "automated_probe",
        event_note: str = "Incident opened",
    ) -> None:
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT status, contract_sha256, contract_snapshot_json FROM incidents WHERE incident_id = ?",
                (incident.incident_id,),
            ).fetchone()

            resolved_contract = contract
            if resolved_contract is None and existing is None:
                svc_row = conn.execute(
                    "SELECT contract_json FROM monitored_services WHERE service_identifier = ?",
                    (incident.service_id,),
                ).fetchone()
                if svc_row is not None:
                    resolved_contract = MonitoredServiceContract.model_validate_json(svc_row["contract_json"])

            snap_json = resolved_contract.model_dump_json() if resolved_contract is not None else None
            snap_sha = compute_contract_sha256(resolved_contract) if resolved_contract is not None else None

            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, service_identifier, started_at_utc, last_failure_utc,
                    resolved_at_utc, status, carrier_ticket_number, contract_sha256,
                    contract_snapshot_json, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    last_failure_utc = excluded.last_failure_utc,
                    resolved_at_utc = excluded.resolved_at_utc,
                    status = CASE
                        WHEN incidents.status = 'detected' THEN excluded.status
                        ELSE incidents.status
                    END,
                    carrier_ticket_number = COALESCE(incidents.carrier_ticket_number, excluded.carrier_ticket_number),
                    contract_sha256 = COALESCE(incidents.contract_sha256, excluded.contract_sha256),
                    contract_snapshot_json = COALESCE(incidents.contract_snapshot_json, excluded.contract_snapshot_json),
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    incident.incident_id,
                    incident.service_id,
                    incident.started_at_utc.isoformat(),
                    incident.last_failure_utc.isoformat(),
                    incident.resolved_at_utc.isoformat() if incident.resolved_at_utc else None,
                    incident.status.value,
                    incident.carrier_ticket_number,
                    snap_sha,
                    snap_json,
                    ts,
                ),
            )

            if existing is None:
                self._insert_audit_event(
                    conn=conn,
                    incident_id=incident.incident_id,
                    timestamp_iso=ts,
                    actor_email=actor_email,
                    actor_role=actor_role,
                    auth_method=auth_method,
                    previous_status=None,
                    new_status=incident.status.value,
                    carrier_ticket_number=incident.carrier_ticket_number,
                    rfo_summary=None,
                    approved_credit_amount=None,
                    event_note=event_note,
                )

    def update_incident_claim(
        self,
        incident_id: str,
        status: ClaimStatus,
        carrier_ticket_number: str | None = None,
        rfo_summary: str | None = None,
        approved_credit_amount: float | None = None,
        now_utc: datetime | None = None,
        actor_email: str = "local-operator@localhost",
        actor_role: str = "neteng",
        auth_method: str = "webui",
        event_note: str = "Claim lifecycle updated",
    ) -> None:
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn:
            prev = conn.execute(
                "SELECT status, carrier_ticket_number, ticket_opened_at_utc, rfo_summary, approved_credit_amount "
                "FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            prev_status = str(prev["status"]) if prev is not None else None
            ticket_ts: str | None = None
            if status == ClaimStatus.TICKET_OPENED or carrier_ticket_number:
                ticket_ts = ts

            conn.execute(
                """
                UPDATE incidents
                SET status = ?,
                    carrier_ticket_number = COALESCE(?, carrier_ticket_number),
                    ticket_opened_at_utc = COALESCE(ticket_opened_at_utc, ?),
                    rfo_summary = COALESCE(?, rfo_summary),
                    approved_credit_amount = COALESCE(?, approved_credit_amount),
                    updated_at_utc = ?
                WHERE incident_id = ?
                """,
                (
                    status.value,
                    carrier_ticket_number,
                    ticket_ts,
                    rfo_summary,
                    approved_credit_amount,
                    ts,
                    incident_id,
                ),
            )
            if prev is not None:
                self._insert_audit_event(
                    conn=conn,
                    incident_id=incident_id,
                    timestamp_iso=ts,
                    actor_email=actor_email,
                    actor_role=actor_role,
                    auth_method=auth_method,
                    previous_status=prev_status,
                    new_status=status.value,
                    carrier_ticket_number=carrier_ticket_number or prev["carrier_ticket_number"],
                    rfo_summary=rfo_summary or prev["rfo_summary"],
                    approved_credit_amount=(
                        approved_credit_amount
                        if approved_credit_amount is not None
                        else prev["approved_credit_amount"]
                    ),
                    event_note=event_note,
                )

    def list_incident_audit_events(self, incident_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM incident_audit_log
                WHERE incident_id = ?
                ORDER BY seq ASC
                """,
                (incident_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_incidents(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY started_at_utc DESC, incident_id DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_latest_evidence_hash(self, incident_id: str) -> str:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT chain_sha256 FROM arbitration_evidence
                WHERE incident_id = ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (incident_id,),
            ).fetchone()
        return str(row["chain_sha256"]) if row is not None else GENESIS_HASH

    def append_evidence_bundle(self, bundle: ArbitrationEvidenceBundle) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO arbitration_evidence (
                    bundle_id, incident_id, created_at_utc, ntp_clock_offset_ms,
                    raw_logs_json, prev_bundle_sha256, payload_sha256, chain_sha256,
                    ntp_sync_status, provenance, vantage_host, contract_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bundle.bundle_id,
                    bundle.incident_id,
                    bundle.created_at_utc,
                    bundle.ntp_clock_offset_ms,
                    json.dumps(list(bundle.raw_logs)),
                    bundle.prev_bundle_sha256,
                    bundle.payload_sha256,
                    bundle.chain_sha256,
                    bundle.ntp_sync_status,
                    bundle.provenance,
                    bundle.vantage_host,
                    bundle.contract_sha256,
                ),
            )

    def list_evidence_bundles(self, incident_id: str) -> list[ArbitrationEvidenceBundle]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM arbitration_evidence
                WHERE incident_id = ?
                ORDER BY seq ASC
                """,
                (incident_id,),
            ).fetchall()
        bundles: list[ArbitrationEvidenceBundle] = []
        for raw_row in rows:
            row = dict(raw_row)
            bundles.append(
                ArbitrationEvidenceBundle(
                    bundle_id=row["bundle_id"],
                    incident_id=row["incident_id"],
                    created_at_utc=row["created_at_utc"],
                    ntp_clock_offset_ms=float(row["ntp_clock_offset_ms"]),
                    raw_logs=tuple(json.loads(row["raw_logs_json"])),
                    prev_bundle_sha256=row["prev_bundle_sha256"],
                    payload_sha256=row["payload_sha256"],
                    chain_sha256=row["chain_sha256"],
                    ntp_sync_status=str(row.get("ntp_sync_status") or "unverified"),
                    provenance=str(row.get("provenance") or "automated_probe"),
                    vantage_host=str(row.get("vantage_host") or ""),
                    contract_sha256=str(row.get("contract_sha256") or ""),
                )
            )
        return bundles

    def record_heartbeat(self, timestamp_utc: datetime) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO daemon_heartbeats (singleton_id, last_heartbeat_utc)
                VALUES (1, ?)
                ON CONFLICT(singleton_id) DO UPDATE SET last_heartbeat_utc = excluded.last_heartbeat_utc
                """,
                (timestamp_utc.isoformat(),),
            )

    def get_last_heartbeat(self) -> datetime | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT last_heartbeat_utc FROM daemon_heartbeats WHERE singleton_id = 1"
            ).fetchone()
        if row is None:
            return None
        return datetime.fromisoformat(row["last_heartbeat_utc"])

    def save_sso_connector(
        self,
        provider: str,
        tenant_or_domain: str,
        client_id: str,
        encrypted_client_secret: str,
        auto_sla_service_identifier: str | None,
        now_utc: datetime,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sso_connectors (
                    provider, tenant_or_domain, client_id, encrypted_client_secret,
                    auto_sla_service_identifier, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider) DO UPDATE SET
                    tenant_or_domain = excluded.tenant_or_domain,
                    client_id = excluded.client_id,
                    encrypted_client_secret = excluded.encrypted_client_secret,
                    auto_sla_service_identifier = excluded.auto_sla_service_identifier,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    provider,
                    tenant_or_domain,
                    client_id,
                    encrypted_client_secret,
                    auto_sla_service_identifier,
                    now_utc.isoformat(),
                ),
            )

    def get_sso_connector(self, provider: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sso_connectors WHERE provider = ?",
                (provider,),
            ).fetchone()
        return dict(row) if row is not None else None

    def save_mail_relay_config(
        self,
        transport: str,
        config_dict: dict[str, Any],
        encrypted_secret: str | None,
        now_utc: datetime | None = None,
    ) -> None:
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO mail_relay_settings (
                    singleton_id, transport, config_json, encrypted_secret, updated_at_utc
                ) VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(singleton_id) DO UPDATE SET
                    transport = excluded.transport,
                    config_json = excluded.config_json,
                    encrypted_secret = excluded.encrypted_secret,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    transport,
                    json.dumps(config_dict),
                    encrypted_secret,
                    ts,
                ),
            )

    def get_mail_relay_config(self) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM mail_relay_settings WHERE singleton_id = 1"
            ).fetchone()
        if row is None:
            return None
        return {
            "transport": row["transport"],
            "config": json.loads(row["config_json"]),
            "encrypted_secret": row["encrypted_secret"],
            "updated_at_utc": row["updated_at_utc"],
        }

    def rollup_and_prune_raw_metrics_before(self, cutoff_utc: datetime) -> dict[str, int]:
        """Aggregate `probe_metrics` older than `cutoff_utc` into hourly buckets and delete old raw rows."""
        cutoff_iso = cutoff_utc.isoformat()
        with self._connect() as conn:
            bucket_rows = conn.execute(
                """
                SELECT
                    service_identifier,
                    probe_type,
                    substr(timestamp_utc, 1, 13) || ':00:00+00:00' AS hour_bucket_utc,
                    COUNT(*) AS sample_count,
                    SUM(succeeded) AS success_count,
                    AVG(latency_ms) AS avg_latency_ms,
                    MAX(packet_loss_pct) AS max_packet_loss_pct
                FROM probe_metrics
                WHERE timestamp_utc < ?
                GROUP BY service_identifier, probe_type, hour_bucket_utc
                """,
                (cutoff_iso,),
            ).fetchall()

            for b in bucket_rows:
                conn.execute(
                    """
                    INSERT INTO probe_hourly_rollups (
                        service_identifier, probe_type, hour_bucket_utc,
                        sample_count, success_count, avg_latency_ms, max_packet_loss_pct
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(service_identifier, probe_type, hour_bucket_utc) DO UPDATE SET
                        sample_count = probe_hourly_rollups.sample_count + excluded.sample_count,
                        success_count = probe_hourly_rollups.success_count + excluded.success_count,
                        avg_latency_ms = COALESCE(excluded.avg_latency_ms, probe_hourly_rollups.avg_latency_ms),
                        max_packet_loss_pct = MAX(
                            COALESCE(probe_hourly_rollups.max_packet_loss_pct, 0.0),
                            COALESCE(excluded.max_packet_loss_pct, 0.0)
                        )
                    """,
                    (
                        b["service_identifier"],
                        b["probe_type"],
                        b["hour_bucket_utc"],
                        int(b["sample_count"]),
                        int(b["success_count"] or 0),
                        b["avg_latency_ms"],
                        b["max_packet_loss_pct"],
                    ),
                )

            cur = conn.execute("DELETE FROM probe_metrics WHERE timestamp_utc < ?", (cutoff_iso,))
            pruned = cur.rowcount if cur.rowcount is not None else 0

        return {
            "pruned_raw_rows": pruned,
            "rollup_buckets_written": len(bucket_rows),
        }

    def list_hourly_rollups(self, service_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM probe_hourly_rollups
                WHERE service_identifier = ?
                ORDER BY hour_bucket_utc DESC
                """,
                (service_id,),
            ).fetchall()
        return [dict(r) for r in rows]
