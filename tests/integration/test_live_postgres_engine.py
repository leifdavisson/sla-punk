# SPDX-License-Identifier: AGPL-3.0-or-later
"""BKL-10: PostgreSQL 19 CI Matrix Verification & Live Containerized PostgreSQL Integration Suite."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from sla_punk.evidence import GENESIS_HASH, freeze_evidence_bundle, verify_evidence_chain
from sla_punk.incidents import ClaimStatus, IncidentRecord
from sla_punk.probes import ProbeResult
from sla_punk.schema import validate_contract_yaml
from sla_punk.storage import PostgresStorageEngine


def test_bkl10_ci_workflow_and_docker_compose_configure_live_postgres_19_service(
    project_root: Path,
) -> None:
    ci_raw = yaml.safe_load((project_root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    jobs = ci_raw.get("jobs", {})
    assert "postgres19-integration" in jobs
    pg_job = jobs["postgres19-integration"]
    assert pg_job["services"]["postgres"]["image"] == "postgres:19-alpine"

    compose_txt = (project_root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "postgres:19-alpine" in compose_txt
    assert "PGDATA:" in compose_txt


def test_live_postgresql_19_crud_rollups_and_append_only_triggers_when_dsn_provided(
    project_root: Path,
) -> None:
    dsn = os.environ.get("LIVE_TEST_DATABASE_URL", "").strip()
    if not dsn:
        pytest.skip("LIVE_TEST_DATABASE_URL not set (runs automatically in CI postgres19-integration job).")

    pg = PostgresStorageEngine(dsn)
    pg.init_schema()

    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/spectrum_enterprise_dfi.yaml"
    )
    contract.service_identifier = "PG19-LIVE-SPEC-01"
    pg.upsert_contract(contract)
    loaded = pg.get_contract("PG19-LIVE-SPEC-01")
    assert loaded is not None and loaded.provider == "Spectrum Enterprise"

    t0 = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
    pg.record_probe_result(
        "PG19-LIVE-SPEC-01",
        ProbeResult(
            probe_type="icmp",
            timestamp_utc=t0 - timedelta(days=100),
            succeeded=True,
            latency_ms=8.4,
            packet_loss_pct=0.0,
            executed_command="ping -c 4 1.1.1.1",
            raw_output="0% loss",
        ),
    )
    rollup_stats = pg.rollup_and_prune_raw_metrics_before(t0 - timedelta(days=90))
    assert rollup_stats["rollup_buckets_written"] >= 1

    inc = IncidentRecord(
        incident_id="INC-PG19-001",
        service_id="PG19-LIVE-SPEC-01",
        started_at_utc=t0 - timedelta(minutes=60),
        last_failure_utc=t0,
        resolved_at_utc=t0,
    )
    pg.upsert_incident(inc, now_utc=t0, contract=contract)
    pg.update_incident_claim("INC-PG19-001", ClaimStatus.TICKET_OPENED, carrier_ticket_number="ENOC-PG-1")

    bundle = freeze_evidence_bundle(
        bundle_id="EV-PG19-001",
        incident_id="INC-PG19-001",
        raw_logs=["PING 1.1.1.1: 100% packet loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=t0,
    )
    pg.append_evidence_bundle(bundle)
    fetched_bundles = pg.list_evidence_bundles("INC-PG19-001")
    assert verify_evidence_chain(fetched_bundles) is True

    # PL/pgSQL `slapunk_enforce_append_only()` MUST reject UPDATE and DELETE on arbitration_evidence!
    with pytest.raises(Exception, match="append-only"), pg._connect() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM arbitration_evidence WHERE bundle_id = %s", ("EV-PG19-001",))
