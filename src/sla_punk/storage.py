# SPDX-License-Identifier: AGPL-3.0-or-later
"""Persistence Engine for Contracts, Probe Metrics, Incidents, Append-Only Evidence & Claim Audit Trail."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sla_punk.auth_and_mail import encrypt_secret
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
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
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
            conn.execute("PRAGMA journal_mode = WAL")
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
                    contract_sha256 TEXT NOT NULL DEFAULT '',
                    signature_ed25519 TEXT NOT NULL DEFAULT '',
                    public_key_ed25519 TEXT NOT NULL DEFAULT '',
                    rfc3161_tsq_b64 TEXT NOT NULL DEFAULT '',
                    rfc3161_tsr_b64 TEXT NOT NULL DEFAULT ''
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

                CREATE TABLE IF NOT EXISTS maintenance_windows (
                    window_id TEXT PRIMARY KEY,
                    service_identifier TEXT NOT NULL,
                    start_utc TEXT NOT NULL,
                    end_utc TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    created_by TEXT NOT NULL DEFAULT 'system',
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS webhook_targets (
                    target_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    encrypted_url TEXT NOT NULL,
                    encrypted_routing_key TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    updated_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS break_glass_overrides (
                    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                    password_hash TEXT NOT NULL,
                    rotated_by TEXT NOT NULL,
                    rotated_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS vantage_reports (
                    report_id TEXT PRIMARY KEY,
                    service_identifier TEXT NOT NULL,
                    vantage_id TEXT NOT NULL,
                    asn_or_network TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    probe_type TEXT NOT NULL,
                    succeeded INTEGER NOT NULL,
                    latency_ms REAL,
                    packet_loss_pct REAL,
                    http_status_code INTEGER,
                    captured_headers_json TEXT NOT NULL DEFAULT '{}',
                    executed_command TEXT NOT NULL DEFAULT '',
                    raw_output TEXT NOT NULL DEFAULT '',
                    received_at_utc TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_vantage_reports_service_ts
                    ON vantage_reports (service_identifier, timestamp_utc DESC);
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
            self._ensure_column(conn, "arbitration_evidence", "signature_ed25519", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "arbitration_evidence", "public_key_ed25519", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "arbitration_evidence", "rfc3161_tsq_b64", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "arbitration_evidence", "rfc3161_tsr_b64", "TEXT NOT NULL DEFAULT ''")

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
                    ntp_sync_status, provenance, vantage_host, contract_sha256,
                    signature_ed25519, public_key_ed25519, rfc3161_tsq_b64, rfc3161_tsr_b64
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    bundle.signature_ed25519,
                    bundle.public_key_ed25519,
                    bundle.rfc3161_tsq_b64,
                    bundle.rfc3161_tsr_b64,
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
                    signature_ed25519=str(row.get("signature_ed25519") or ""),
                    public_key_ed25519=str(row.get("public_key_ed25519") or ""),
                    rfc3161_tsq_b64=str(row.get("rfc3161_tsq_b64") or ""),
                    rfc3161_tsr_b64=str(row.get("rfc3161_tsr_b64") or ""),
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

    @staticmethod
    def encrypt_value(plaintext: str, master_key: str) -> str:
        return encrypt_secret(plaintext, master_key)

    def add_maintenance_window(
        self,
        service_identifier: str,
        start_utc: datetime,
        end_utc: datetime,
        reason: str = "",
        created_by: str = "system",
        now_utc: datetime | None = None,
    ) -> str:
        if end_utc <= start_utc:
            raise ValueError("Maintenance window `end_utc` must be after `start_utc`.")
        win_id = f"MW-{uuid.uuid4().hex[:8].upper()}"
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO maintenance_windows (
                    window_id, service_identifier, start_utc, end_utc, reason, created_by, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    win_id,
                    service_identifier.strip() or "*",
                    start_utc.astimezone(UTC).isoformat(),
                    end_utc.astimezone(UTC).isoformat(),
                    reason.strip(),
                    created_by,
                    ts,
                ),
            )
        return win_id

    def list_maintenance_windows(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM maintenance_windows ORDER BY start_utc ASC, window_id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_maintenance_window(self, window_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM maintenance_windows WHERE window_id = ?", (window_id,))
        return (cur.rowcount or 0) > 0

    def save_webhook_target(
        self,
        name: str,
        target_type: str,
        encrypted_url: str,
        encrypted_routing_key: str | None = None,
        enabled: bool = True,
        target_id: str | None = None,
        now_utc: datetime | None = None,
    ) -> str:
        tid = target_id or f"WH-{uuid.uuid4().hex[:8].upper()}"
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO webhook_targets (
                    target_id, name, target_type, encrypted_url, encrypted_routing_key, enabled, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(target_id) DO UPDATE SET
                    name = excluded.name,
                    target_type = excluded.target_type,
                    encrypted_url = excluded.encrypted_url,
                    encrypted_routing_key = excluded.encrypted_routing_key,
                    enabled = excluded.enabled,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    tid,
                    name.strip(),
                    target_type.strip(),
                    encrypted_url,
                    encrypted_routing_key,
                    1 if enabled else 0,
                    ts,
                ),
            )
        return tid

    def list_webhook_targets(self, only_enabled: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM webhook_targets"
        if only_enabled:
            query += " WHERE enabled = 1"
        query += " ORDER BY updated_at_utc DESC, target_id ASC"
        with self._connect() as conn:
            rows = conn.execute(query).fetchall()
        return [dict(r) for r in rows]

    def delete_webhook_target(self, target_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM webhook_targets WHERE target_id = ?", (target_id,))
        return (cur.rowcount or 0) > 0

    def get_rotated_break_glass_hash(self) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT password_hash FROM break_glass_overrides WHERE singleton_id = 1"
            ).fetchone()
        return str(row["password_hash"]) if row is not None else None

    def set_rotated_break_glass_hash(
        self,
        password_hash: str,
        rotated_by: str = "admin",
        now_utc: datetime | None = None,
    ) -> None:
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO break_glass_overrides (singleton_id, password_hash, rotated_by, rotated_at_utc)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(singleton_id) DO UPDATE SET
                    password_hash = excluded.password_hash,
                    rotated_by = excluded.rotated_by,
                    rotated_at_utc = excluded.rotated_at_utc
                """,
                (password_hash, rotated_by, ts),
            )

    def record_vantage_report(self, payload: dict[str, Any], now_utc: datetime | None = None) -> str:
        rep_id = f"VR-{uuid.uuid4().hex[:10].upper()}"
        rx_ts = (now_utc or datetime.now(UTC)).isoformat()
        ts_iso = str(payload.get("timestamp_utc") or rx_ts)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO vantage_reports (
                    report_id, service_identifier, vantage_id, asn_or_network, timestamp_utc,
                    probe_type, succeeded, latency_ms, packet_loss_pct, http_status_code,
                    captured_headers_json, executed_command, raw_output, received_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rep_id,
                    str(payload["service_identifier"]),
                    str(payload["vantage_id"]),
                    str(payload.get("asn_or_network") or "unknown-asn"),
                    ts_iso,
                    str(payload.get("probe_type") or "probe"),
                    1 if bool(payload.get("succeeded")) else 0,
                    float(payload["latency_ms"]) if payload.get("latency_ms") is not None else None,
                    float(payload["packet_loss_pct"]) if payload.get("packet_loss_pct") is not None else None,
                    int(payload["http_status_code"]) if payload.get("http_status_code") is not None else None,
                    json.dumps(payload.get("captured_headers") or {}),
                    str(payload.get("executed_command") or ""),
                    str(payload.get("raw_output") or ""),
                    rx_ts,
                ),
            )
        return rep_id

    def get_recent_vantage_reports(
        self,
        service_id: str,
        since_utc: datetime,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        since_iso = since_utc.astimezone(UTC).isoformat()
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM vantage_reports
                WHERE service_identifier = ? AND timestamp_utc >= ?
                ORDER BY timestamp_utc DESC
                LIMIT ?
                """,
                (service_id, since_iso, limit),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for raw in rows:
            r = dict(raw)
            r["succeeded"] = bool(r["succeeded"])
            r["captured_headers"] = json.loads(r.pop("captured_headers_json", "{}"))
            results.append(r)
        return results


class PostgresStorageEngine:
    """PostgreSQL 19 persistence engine (`psycopg` v3) sharing schema & PL/pgSQL append-only triggers."""

    def __init__(
        self,
        database_url: str,
        connector: Callable[[str], Any] | None = None,
    ) -> None:
        cleaned = database_url.strip()
        if cleaned.startswith("postgresql+psycopg://"):
            cleaned = "postgresql://" + cleaned.removeprefix("postgresql+psycopg://")
        self.dsn = cleaned
        self._connector = connector or self._default_psycopg_connect

    @staticmethod
    def _default_psycopg_connect(dsn: str) -> Any:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL DATABASE_URL configured, but `psycopg` is not installed. "
                "Install it with: pip install 'sla-punk[postgres]'"
            ) from exc
        return psycopg.connect(dsn, row_factory=dict_row)

    @contextmanager
    def _connect(self) -> Iterator[Any]:
        conn = self._connector(self.dsn)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def encrypt_value(plaintext: str, master_key: str) -> str:
        return encrypt_secret(plaintext, master_key)

    def init_schema(self) -> None:
        statements = [
            """
            CREATE TABLE IF NOT EXISTS monitored_services (
                service_identifier TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                service_category TEXT NOT NULL,
                provider TEXT NOT NULL,
                sla_tier_mode TEXT NOT NULL,
                contract_json TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS probe_metrics (
                id BIGSERIAL PRIMARY KEY,
                service_identifier TEXT NOT NULL,
                probe_type TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                succeeded INTEGER NOT NULL,
                latency_ms DOUBLE PRECISION,
                jitter_ms DOUBLE PRECISION,
                packet_loss_pct DOUBLE PRECISION,
                throughput_mbps DOUBLE PRECISION,
                http_status_code INTEGER,
                captured_headers_json TEXT NOT NULL,
                hops_json TEXT NOT NULL,
                vendor_incident_id TEXT,
                executed_command TEXT NOT NULL DEFAULT '',
                raw_output TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_pg_probe_metrics_service_ts
                ON probe_metrics (service_identifier, timestamp_utc DESC)
            """,
            """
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
                approved_credit_amount DOUBLE PRECISION,
                contract_sha256 TEXT,
                contract_snapshot_json TEXT,
                updated_at_utc TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS arbitration_evidence (
                seq BIGSERIAL PRIMARY KEY,
                bundle_id TEXT UNIQUE NOT NULL,
                incident_id TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                ntp_clock_offset_ms DOUBLE PRECISION NOT NULL,
                raw_logs_json TEXT NOT NULL,
                prev_bundle_sha256 TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                chain_sha256 TEXT NOT NULL,
                ntp_sync_status TEXT NOT NULL DEFAULT 'unverified',
                provenance TEXT NOT NULL DEFAULT 'automated_probe',
                vantage_host TEXT NOT NULL DEFAULT '',
                contract_sha256 TEXT NOT NULL DEFAULT '',
                signature_ed25519 TEXT NOT NULL DEFAULT '',
                public_key_ed25519 TEXT NOT NULL DEFAULT '',
                rfc3161_tsq_b64 TEXT NOT NULL DEFAULT '',
                rfc3161_tsr_b64 TEXT NOT NULL DEFAULT ''
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS incident_audit_log (
                seq BIGSERIAL PRIMARY KEY,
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
                approved_credit_amount DOUBLE PRECISION,
                event_note TEXT NOT NULL DEFAULT '',
                event_sha256 TEXT NOT NULL
            )
            """,
            """
            CREATE OR REPLACE FUNCTION slapunk_enforce_append_only()
            RETURNS TRIGGER AS $$
            BEGIN
                RAISE EXCEPTION '% table is append-only', TG_TABLE_NAME;
            END;
            $$ LANGUAGE plpgsql
            """,
            """
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_trigger WHERE tgname = 'trg_arbitration_evidence_append_only'
                ) THEN
                    CREATE TRIGGER trg_arbitration_evidence_append_only
                    BEFORE UPDATE OR DELETE ON arbitration_evidence
                    FOR EACH ROW EXECUTE FUNCTION slapunk_enforce_append_only();
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM pg_trigger WHERE tgname = 'trg_incident_audit_log_append_only'
                ) THEN
                    CREATE TRIGGER trg_incident_audit_log_append_only
                    BEFORE UPDATE OR DELETE ON incident_audit_log
                    FOR EACH ROW EXECUTE FUNCTION slapunk_enforce_append_only();
                END IF;
            END $$
            """,
            """
            CREATE TABLE IF NOT EXISTS daemon_heartbeats (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                last_heartbeat_utc TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS sso_connectors (
                provider TEXT PRIMARY KEY,
                tenant_or_domain TEXT NOT NULL,
                client_id TEXT NOT NULL,
                encrypted_client_secret TEXT NOT NULL,
                auto_sla_service_identifier TEXT,
                updated_at_utc TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS mail_relay_settings (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                transport TEXT NOT NULL,
                config_json TEXT NOT NULL,
                encrypted_secret TEXT,
                updated_at_utc TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS probe_hourly_rollups (
                service_identifier TEXT NOT NULL,
                probe_type TEXT NOT NULL,
                hour_bucket_utc TEXT NOT NULL,
                sample_count INTEGER NOT NULL,
                success_count INTEGER NOT NULL,
                avg_latency_ms DOUBLE PRECISION,
                max_packet_loss_pct DOUBLE PRECISION,
                PRIMARY KEY (service_identifier, probe_type, hour_bucket_utc)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS maintenance_windows (
                window_id TEXT PRIMARY KEY,
                service_identifier TEXT NOT NULL,
                start_utc TEXT NOT NULL,
                end_utc TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL DEFAULT 'system',
                created_at_utc TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS webhook_targets (
                target_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                target_type TEXT NOT NULL,
                encrypted_url TEXT NOT NULL,
                encrypted_routing_key TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at_utc TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS break_glass_overrides (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                password_hash TEXT NOT NULL,
                rotated_by TEXT NOT NULL,
                rotated_at_utc TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS vantage_reports (
                report_id TEXT PRIMARY KEY,
                service_identifier TEXT NOT NULL,
                vantage_id TEXT NOT NULL,
                asn_or_network TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                probe_type TEXT NOT NULL,
                succeeded INTEGER NOT NULL,
                latency_ms DOUBLE PRECISION,
                packet_loss_pct DOUBLE PRECISION,
                http_status_code INTEGER,
                captured_headers_json TEXT NOT NULL DEFAULT '{}',
                executed_command TEXT NOT NULL DEFAULT '',
                raw_output TEXT NOT NULL DEFAULT '',
                received_at_utc TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_pg_vantage_reports_service_ts
                ON vantage_reports (service_identifier, timestamp_utc DESC)
            """,
        ]
        with self._connect() as conn, conn.cursor() as cur:
            for stmt in statements:
                cur.execute(stmt)

    def upsert_contract(self, contract: MonitoredServiceContract, now_utc: datetime | None = None) -> None:
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO monitored_services (
                    service_identifier, name, service_category, provider, sla_tier_mode, contract_json, updated_at_utc
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (service_identifier) DO UPDATE SET
                    name = EXCLUDED.name,
                    service_category = EXCLUDED.service_category,
                    provider = EXCLUDED.provider,
                    sla_tier_mode = EXCLUDED.sla_tier_mode,
                    contract_json = EXCLUDED.contract_json,
                    updated_at_utc = EXCLUDED.updated_at_utc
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
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT contract_json FROM monitored_services WHERE service_identifier = %s",
                (service_identifier,),
            )
            row = cur.fetchone()
        return MonitoredServiceContract.model_validate_json(row["contract_json"]) if row else None

    def get_incident_contract(self, incident_id: str) -> tuple[MonitoredServiceContract | None, str | None]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT service_identifier, contract_sha256, contract_snapshot_json "
                "FROM incidents WHERE incident_id = %s",
                (incident_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None, None
            if row["contract_snapshot_json"]:
                frozen = MonitoredServiceContract.model_validate_json(row["contract_snapshot_json"])
                return frozen, row["contract_sha256"] or compute_contract_sha256(frozen)
            cur.execute(
                "SELECT contract_json FROM monitored_services WHERE service_identifier = %s",
                (row["service_identifier"],),
            )
            live = cur.fetchone()
        if live is None:
            return None, None
        lc = MonitoredServiceContract.model_validate_json(live["contract_json"])
        return lc, compute_contract_sha256(lc)

    def list_contracts(self) -> list[MonitoredServiceContract]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT contract_json FROM monitored_services ORDER BY service_identifier")
            rows = cur.fetchall()
        return [MonitoredServiceContract.model_validate_json(r["contract_json"]) for r in rows]

    def delete_contract(self, service_identifier: str) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM monitored_services WHERE service_identifier = %s", (service_identifier,))
            deleted = (cur.rowcount or 0) > 0
            cur.execute("DELETE FROM probe_metrics WHERE service_identifier = %s", (service_identifier,))
            cur.execute("DELETE FROM probe_hourly_rollups WHERE service_identifier = %s", (service_identifier,))
        return deleted

    def record_probe_result(self, service_id: str, result: ProbeResult) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO probe_metrics (
                    service_identifier, probe_type, timestamp_utc, succeeded,
                    latency_ms, jitter_ms, packet_loss_pct, throughput_mbps,
                    http_status_code, captured_headers_json, hops_json, vendor_incident_id,
                    executed_command, raw_output
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM probe_metrics
                WHERE service_identifier = %s
                ORDER BY timestamp_utc DESC, id DESC
                LIMIT %s
                """,
                (service_id, limit),
            )
            rows = cur.fetchall()
        return [
            ProbeResult(
                probe_type=r["probe_type"],
                timestamp_utc=datetime.fromisoformat(r["timestamp_utc"]),
                succeeded=bool(r["succeeded"]),
                latency_ms=r["latency_ms"],
                jitter_ms=r["jitter_ms"],
                packet_loss_pct=r["packet_loss_pct"],
                throughput_mbps=r["throughput_mbps"],
                http_status_code=r["http_status_code"],
                captured_headers=json.loads(r["captured_headers_json"]),
                hops=json.loads(r["hops_json"]),
                vendor_incident_id=r["vendor_incident_id"],
                executed_command=str(r.get("executed_command") or ""),
                raw_output=r["raw_output"],
            )
            for r in rows
        ]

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
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT status FROM incidents WHERE incident_id = %s", (incident.incident_id,))
            existing = cur.fetchone()
            resolved_contract = contract
            if resolved_contract is None and existing is None:
                cur.execute(
                    "SELECT contract_json FROM monitored_services WHERE service_identifier = %s",
                    (incident.service_id,),
                )
                srow = cur.fetchone()
                if srow:
                    resolved_contract = MonitoredServiceContract.model_validate_json(srow["contract_json"])
            snap_json = resolved_contract.model_dump_json() if resolved_contract else None
            snap_sha = compute_contract_sha256(resolved_contract) if resolved_contract else None
            cur.execute(
                """
                INSERT INTO incidents (
                    incident_id, service_identifier, started_at_utc, last_failure_utc,
                    resolved_at_utc, status, carrier_ticket_number, contract_sha256,
                    contract_snapshot_json, updated_at_utc
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (incident_id) DO UPDATE SET
                    last_failure_utc = EXCLUDED.last_failure_utc,
                    resolved_at_utc = EXCLUDED.resolved_at_utc,
                    status = CASE
                        WHEN incidents.status = 'detected' THEN EXCLUDED.status
                        ELSE incidents.status
                    END,
                    carrier_ticket_number = COALESCE(incidents.carrier_ticket_number, EXCLUDED.carrier_ticket_number),
                    contract_sha256 = COALESCE(incidents.contract_sha256, EXCLUDED.contract_sha256),
                    contract_snapshot_json = COALESCE(incidents.contract_snapshot_json, EXCLUDED.contract_snapshot_json),
                    updated_at_utc = EXCLUDED.updated_at_utc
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
                self._insert_pg_audit(
                    cur,
                    incident.incident_id,
                    ts,
                    actor_email,
                    actor_role,
                    auth_method,
                    None,
                    incident.status.value,
                    incident.carrier_ticket_number,
                    None,
                    None,
                    event_note,
                )

    @staticmethod
    def _insert_pg_audit(
        cur: Any,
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
        cur.execute(
            """
            INSERT INTO incident_audit_log (
                event_id, incident_id, timestamp_utc, actor_email, actor_role, auth_method,
                previous_status, new_status, carrier_ticket_number, rfo_summary,
                approved_credit_amount, event_note, event_sha256
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                hashlib.sha256(canonical).hexdigest(),
            ),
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
        ticket_ts = ts if (status == ClaimStatus.TICKET_OPENED or carrier_ticket_number) else None
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM incidents WHERE incident_id = %s", (incident_id,))
            prev = cur.fetchone()
            cur.execute(
                """
                UPDATE incidents
                SET status = %s,
                    carrier_ticket_number = COALESCE(%s, carrier_ticket_number),
                    ticket_opened_at_utc = COALESCE(ticket_opened_at_utc, %s),
                    rfo_summary = COALESCE(%s, rfo_summary),
                    approved_credit_amount = COALESCE(%s, approved_credit_amount),
                    updated_at_utc = %s
                WHERE incident_id = %s
                """,
                (status.value, carrier_ticket_number, ticket_ts, rfo_summary, approved_credit_amount, ts, incident_id),
            )
            if prev:
                self._insert_pg_audit(
                    cur,
                    incident_id,
                    ts,
                    actor_email,
                    actor_role,
                    auth_method,
                    str(prev["status"]),
                    status.value,
                    carrier_ticket_number or prev["carrier_ticket_number"],
                    rfo_summary or prev["rfo_summary"],
                    approved_credit_amount if approved_credit_amount is not None else prev["approved_credit_amount"],
                    event_note,
                )

    def list_incident_audit_events(self, incident_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM incident_audit_log WHERE incident_id = %s ORDER BY seq ASC", (incident_id,))
            return [dict(r) for r in cur.fetchall()]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM incidents WHERE incident_id = %s", (incident_id,))
            row = cur.fetchone()
        return dict(row) if row else None

    def list_incidents(self) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM incidents ORDER BY started_at_utc DESC, incident_id DESC")
            return [dict(r) for r in cur.fetchall()]

    def get_latest_evidence_hash(self, incident_id: str) -> str:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT chain_sha256 FROM arbitration_evidence WHERE incident_id = %s ORDER BY seq DESC LIMIT 1",
                (incident_id,),
            )
            row = cur.fetchone()
        return str(row["chain_sha256"]) if row else GENESIS_HASH

    def append_evidence_bundle(self, bundle: ArbitrationEvidenceBundle) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO arbitration_evidence (
                    bundle_id, incident_id, created_at_utc, ntp_clock_offset_ms,
                    raw_logs_json, prev_bundle_sha256, payload_sha256, chain_sha256,
                    ntp_sync_status, provenance, vantage_host, contract_sha256,
                    signature_ed25519, public_key_ed25519, rfc3161_tsq_b64, rfc3161_tsr_b64
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                    bundle.signature_ed25519,
                    bundle.public_key_ed25519,
                    bundle.rfc3161_tsq_b64,
                    bundle.rfc3161_tsr_b64,
                ),
            )

    def list_evidence_bundles(self, incident_id: str) -> list[ArbitrationEvidenceBundle]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM arbitration_evidence WHERE incident_id = %s ORDER BY seq ASC", (incident_id,))
            rows = cur.fetchall()
        return [
            ArbitrationEvidenceBundle(
                bundle_id=r["bundle_id"],
                incident_id=r["incident_id"],
                created_at_utc=r["created_at_utc"],
                ntp_clock_offset_ms=float(r["ntp_clock_offset_ms"]),
                raw_logs=tuple(json.loads(r["raw_logs_json"])),
                prev_bundle_sha256=r["prev_bundle_sha256"],
                payload_sha256=r["payload_sha256"],
                chain_sha256=r["chain_sha256"],
                ntp_sync_status=str(r.get("ntp_sync_status") or "unverified"),
                provenance=str(r.get("provenance") or "automated_probe"),
                vantage_host=str(r.get("vantage_host") or ""),
                contract_sha256=str(r.get("contract_sha256") or ""),
                signature_ed25519=str(r.get("signature_ed25519") or ""),
                public_key_ed25519=str(r.get("public_key_ed25519") or ""),
                rfc3161_tsq_b64=str(r.get("rfc3161_tsq_b64") or ""),
                rfc3161_tsr_b64=str(r.get("rfc3161_tsr_b64") or ""),
            )
            for r in rows
        ]

    def record_heartbeat(self, timestamp_utc: datetime) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO daemon_heartbeats (singleton_id, last_heartbeat_utc)
                VALUES (1, %s)
                ON CONFLICT (singleton_id) DO UPDATE SET last_heartbeat_utc = EXCLUDED.last_heartbeat_utc
                """,
                (timestamp_utc.isoformat(),),
            )

    def get_last_heartbeat(self) -> datetime | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT last_heartbeat_utc FROM daemon_heartbeats WHERE singleton_id = 1")
            row = cur.fetchone()
        return datetime.fromisoformat(row["last_heartbeat_utc"]) if row else None

    def save_sso_connector(
        self,
        provider: str,
        tenant_or_domain: str,
        client_id: str,
        encrypted_client_secret: str,
        auto_sla_service_identifier: str | None,
        now_utc: datetime,
    ) -> None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO sso_connectors (
                    provider, tenant_or_domain, client_id, encrypted_client_secret,
                    auto_sla_service_identifier, updated_at_utc
                ) VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (provider) DO UPDATE SET
                    tenant_or_domain = EXCLUDED.tenant_or_domain,
                    client_id = EXCLUDED.client_id,
                    encrypted_client_secret = EXCLUDED.encrypted_client_secret,
                    auto_sla_service_identifier = EXCLUDED.auto_sla_service_identifier,
                    updated_at_utc = EXCLUDED.updated_at_utc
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
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM sso_connectors WHERE provider = %s", (provider,))
            row = cur.fetchone()
        return dict(row) if row else None

    def save_mail_relay_config(
        self,
        transport: str,
        config_dict: dict[str, Any],
        encrypted_secret: str | None,
        now_utc: datetime | None = None,
    ) -> None:
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO mail_relay_settings (singleton_id, transport, config_json, encrypted_secret, updated_at_utc)
                VALUES (1, %s, %s, %s, %s)
                ON CONFLICT (singleton_id) DO UPDATE SET
                    transport = EXCLUDED.transport,
                    config_json = EXCLUDED.config_json,
                    encrypted_secret = EXCLUDED.encrypted_secret,
                    updated_at_utc = EXCLUDED.updated_at_utc
                """,
                (transport, json.dumps(config_dict), encrypted_secret, ts),
            )

    def get_mail_relay_config(self) -> dict[str, Any] | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM mail_relay_settings WHERE singleton_id = 1")
            row = cur.fetchone()
        if row is None:
            return None
        return {
            "transport": row["transport"],
            "config": json.loads(row["config_json"]),
            "encrypted_secret": row["encrypted_secret"],
            "updated_at_utc": row["updated_at_utc"],
        }

    def rollup_and_prune_raw_metrics_before(self, cutoff_utc: datetime) -> dict[str, int]:
        cutoff_iso = cutoff_utc.isoformat()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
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
                WHERE timestamp_utc < %s
                GROUP BY service_identifier, probe_type, hour_bucket_utc
                """,
                (cutoff_iso,),
            )
            bucket_rows = cur.fetchall()
            for b in bucket_rows:
                cur.execute(
                    """
                    INSERT INTO probe_hourly_rollups (
                        service_identifier, probe_type, hour_bucket_utc,
                        sample_count, success_count, avg_latency_ms, max_packet_loss_pct
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (service_identifier, probe_type, hour_bucket_utc) DO UPDATE SET
                        sample_count = probe_hourly_rollups.sample_count + EXCLUDED.sample_count,
                        success_count = probe_hourly_rollups.success_count + EXCLUDED.success_count,
                        avg_latency_ms = COALESCE(EXCLUDED.avg_latency_ms, probe_hourly_rollups.avg_latency_ms),
                        max_packet_loss_pct = GREATEST(
                            COALESCE(probe_hourly_rollups.max_packet_loss_pct, 0.0),
                            COALESCE(EXCLUDED.max_packet_loss_pct, 0.0)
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
            cur.execute("DELETE FROM probe_metrics WHERE timestamp_utc < %s", (cutoff_iso,))
            pruned = cur.rowcount or 0
        return {"pruned_raw_rows": pruned, "rollup_buckets_written": len(bucket_rows)}

    def list_hourly_rollups(self, service_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM probe_hourly_rollups WHERE service_identifier = %s ORDER BY hour_bucket_utc DESC",
                (service_id,),
            )
            return [dict(r) for r in cur.fetchall()]

    def add_maintenance_window(
        self,
        service_identifier: str,
        start_utc: datetime,
        end_utc: datetime,
        reason: str = "",
        created_by: str = "system",
        now_utc: datetime | None = None,
    ) -> str:
        if end_utc <= start_utc:
            raise ValueError("Maintenance window `end_utc` must be after `start_utc`.")
        win_id = f"MW-{uuid.uuid4().hex[:8].upper()}"
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO maintenance_windows (
                    window_id, service_identifier, start_utc, end_utc, reason, created_by, created_at_utc
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    win_id,
                    service_identifier.strip() or "*",
                    start_utc.astimezone(UTC).isoformat(),
                    end_utc.astimezone(UTC).isoformat(),
                    reason.strip(),
                    created_by,
                    ts,
                ),
            )
        return win_id

    def list_maintenance_windows(self) -> list[dict[str, Any]]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM maintenance_windows ORDER BY start_utc ASC, window_id ASC")
            return [dict(r) for r in cur.fetchall()]

    def delete_maintenance_window(self, window_id: str) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM maintenance_windows WHERE window_id = %s", (window_id,))
            return (cur.rowcount or 0) > 0

    def save_webhook_target(
        self,
        name: str,
        target_type: str,
        encrypted_url: str,
        encrypted_routing_key: str | None = None,
        enabled: bool = True,
        target_id: str | None = None,
        now_utc: datetime | None = None,
    ) -> str:
        tid = target_id or f"WH-{uuid.uuid4().hex[:8].upper()}"
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO webhook_targets (
                    target_id, name, target_type, encrypted_url, encrypted_routing_key, enabled, updated_at_utc
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (target_id) DO UPDATE SET
                    name = EXCLUDED.name,
                    target_type = EXCLUDED.target_type,
                    encrypted_url = EXCLUDED.encrypted_url,
                    encrypted_routing_key = EXCLUDED.encrypted_routing_key,
                    enabled = EXCLUDED.enabled,
                    updated_at_utc = EXCLUDED.updated_at_utc
                """,
                (tid, name.strip(), target_type.strip(), encrypted_url, encrypted_routing_key, 1 if enabled else 0, ts),
            )
        return tid

    def list_webhook_targets(self, only_enabled: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM webhook_targets"
        if only_enabled:
            query += " WHERE enabled = 1"
        query += " ORDER BY updated_at_utc DESC, target_id ASC"
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(query)
            return [dict(r) for r in cur.fetchall()]

    def delete_webhook_target(self, target_id: str) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM webhook_targets WHERE target_id = %s", (target_id,))
            return (cur.rowcount or 0) > 0

    def get_rotated_break_glass_hash(self) -> str | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT password_hash FROM break_glass_overrides WHERE singleton_id = 1")
            row = cur.fetchone()
        return str(row["password_hash"]) if row else None

    def set_rotated_break_glass_hash(
        self,
        password_hash: str,
        rotated_by: str = "admin",
        now_utc: datetime | None = None,
    ) -> None:
        ts = (now_utc or datetime.now(UTC)).isoformat()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO break_glass_overrides (singleton_id, password_hash, rotated_by, rotated_at_utc)
                VALUES (1, %s, %s, %s)
                ON CONFLICT (singleton_id) DO UPDATE SET
                    password_hash = EXCLUDED.password_hash,
                    rotated_by = EXCLUDED.rotated_by,
                    rotated_at_utc = EXCLUDED.rotated_at_utc
                """,
                (password_hash, rotated_by, ts),
            )

    def record_vantage_report(self, payload: dict[str, Any], now_utc: datetime | None = None) -> str:
        rep_id = f"VR-{uuid.uuid4().hex[:10].upper()}"
        rx_ts = (now_utc or datetime.now(UTC)).isoformat()
        ts_iso = str(payload.get("timestamp_utc") or rx_ts)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO vantage_reports (
                    report_id, service_identifier, vantage_id, asn_or_network, timestamp_utc,
                    probe_type, succeeded, latency_ms, packet_loss_pct, http_status_code,
                    captured_headers_json, executed_command, raw_output, received_at_utc
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    rep_id,
                    str(payload["service_identifier"]),
                    str(payload["vantage_id"]),
                    str(payload.get("asn_or_network") or "unknown-asn"),
                    ts_iso,
                    str(payload.get("probe_type") or "probe"),
                    1 if bool(payload.get("succeeded")) else 0,
                    float(payload["latency_ms"]) if payload.get("latency_ms") is not None else None,
                    float(payload["packet_loss_pct"]) if payload.get("packet_loss_pct") is not None else None,
                    int(payload["http_status_code"]) if payload.get("http_status_code") is not None else None,
                    json.dumps(payload.get("captured_headers") or {}),
                    str(payload.get("executed_command") or ""),
                    str(payload.get("raw_output") or ""),
                    rx_ts,
                ),
            )
        return rep_id

    def get_recent_vantage_reports(
        self,
        service_id: str,
        since_utc: datetime,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        since_iso = since_utc.astimezone(UTC).isoformat()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM vantage_reports
                WHERE service_identifier = %s AND timestamp_utc >= %s
                ORDER BY timestamp_utc DESC
                LIMIT %s
                """,
                (service_id, since_iso, limit),
            )
            rows = cur.fetchall()
        results: list[dict[str, Any]] = []
        for raw in rows:
            r = dict(raw)
            r["succeeded"] = bool(r["succeeded"])
            r["captured_headers"] = json.loads(r.pop("captured_headers_json", "{}"))
            results.append(r)
        return results


def create_storage_engine(
    db_path: Path | None = None,
    database_url: str | None = None,
    pg_connector: Callable[[str], Any] | None = None,
) -> SqliteStorageEngine | PostgresStorageEngine:
    """Create either `PostgresStorageEngine` (when `DATABASE_URL` is Postgres) or `SqliteStorageEngine`."""
    resolved_url = database_url if database_url is not None else os.environ.get("DATABASE_URL", "")
    cleaned_url = resolved_url.strip()
    if cleaned_url.startswith(("postgres://", "postgresql://", "postgresql+psycopg://")):
        return PostgresStorageEngine(cleaned_url, connector=pg_connector)
    resolved_db = db_path or Path(os.environ.get("SLA_PUNK_DB_PATH", "data/slapunk.sqlite3"))
    return SqliteStorageEngine(resolved_db)
