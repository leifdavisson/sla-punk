# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for persisting Incidents, Claim Lifecycle transitions, Evidence Bundles & Relay Config."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from sla_punk.auth_and_mail import decrypt_secret, encrypt_secret, generate_master_key
from sla_punk.evidence import GENESIS_HASH, freeze_evidence_bundle, verify_evidence_chain
from sla_punk.incidents import ClaimStatus, IncidentRecord
from sla_punk.storage import SqliteStorageEngine


def test_storage_persists_incident_lifecycle_and_approved_credit(tmp_path: Path) -> None:
    db = SqliteStorageEngine(tmp_path / "phase2.db")
    db.init_schema()

    inc = IncidentRecord(
        incident_id="INC-00001",
        service_id="EDI-987654321",
        started_at_utc=datetime(2026, 12, 27, 10, 0, tzinfo=UTC),
        last_failure_utc=datetime(2026, 12, 27, 10, 35, tzinfo=UTC),
    )
    db.upsert_incident(inc)

    db.update_incident_claim(
        incident_id="INC-00001",
        status=ClaimStatus.TICKET_OPENED,
        carrier_ticket_number="ETS-554433",
        rfo_summary=None,
        approved_credit_amount=None,
    )
    fetched = db.get_incident("INC-00001")
    assert fetched is not None
    assert fetched["status"] == "ticket_opened"
    assert fetched["carrier_ticket_number"] == "ETS-554433"

    db.update_incident_claim(
        incident_id="INC-00001",
        status=ClaimStatus.CREDIT_APPROVED,
        carrier_ticket_number="ETS-554433",
        rfo_summary="Fiber cut at vault 12",
        approved_credit_amount=145.00,
    )
    approved = db.get_incident("INC-00001")
    assert approved is not None
    assert approved["status"] == "credit_approved"
    assert approved["approved_credit_amount"] == pytest.approx(145.00)
    assert approved["rfo_summary"] == "Fiber cut at vault 12"


def test_storage_appends_and_verifies_evidence_bundles_and_blocks_mutation(tmp_path: Path) -> None:
    db = SqliteStorageEngine(tmp_path / "evidence.db")
    db.init_schema()

    b1 = freeze_evidence_bundle(
        bundle_id="EV-1",
        incident_id="INC-00001",
        raw_logs=["PING 8.8.8.8: 100% packet loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=datetime(2026, 12, 27, 10, 0, tzinfo=UTC),
        ntp_clock_offset_ms=1.5,
    )
    b2 = freeze_evidence_bundle(
        bundle_id="EV-2",
        incident_id="INC-00001",
        raw_logs=["mtr hop 2 100% loss"],
        prev_hash=b1.chain_sha256,
        created_at_utc=datetime(2026, 12, 27, 10, 3, tzinfo=UTC),
        ntp_clock_offset_ms=1.4,
    )
    db.append_evidence_bundle(b1)
    db.append_evidence_bundle(b2)

    bundles = db.list_evidence_bundles("INC-00001")
    assert len(bundles) == 2
    assert verify_evidence_chain(bundles) is True

    # Append-only SQLite trigger MUST reject UPDATE or DELETE on arbitration_evidence!
    import sqlite3

    with pytest.raises(sqlite3.IntegrityError, match="append-only"), db._connect() as conn:
        conn.execute("UPDATE arbitration_evidence SET raw_logs_json = '[]' WHERE bundle_id = 'EV-1'")


def test_storage_saves_encrypted_mail_relay_settings(tmp_path: Path) -> None:
    db = SqliteStorageEngine(tmp_path / "relay.db")
    db.init_schema()
    key = generate_master_key()

    db.save_mail_relay_config(
        transport="m365_graph",
        config_dict={
            "tenant_id": "tenant-123",
            "client_id": "client-456",
            "from_mailbox": "sla-alerts@yourorg.example",
        },
        encrypted_secret=encrypt_secret("m365-graph-secret-value", key),
        now_utc=datetime(2026, 12, 27, 18, 30, tzinfo=UTC),
    )
    saved = db.get_mail_relay_config()
    assert saved is not None
    assert saved["transport"] == "m365_graph"
    assert saved["config"]["from_mailbox"] == "sla-alerts@yourorg.example"
    assert "m365-graph-secret-value" not in saved["encrypted_secret"]
    assert decrypt_secret(saved["encrypted_secret"], key) == "m365-graph-secret-value"
