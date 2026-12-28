# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit & Web route tests for Phase 3.4: Monthly CBO SLA Reports & 90-Day Metric Rollup."""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import UserRole, generate_master_key
from sla_punk.evidence import GENESIS_HASH, freeze_evidence_bundle
from sla_punk.incidents import ClaimStatus, IncidentRecord
from sla_punk.probes import ProbeResult
from sla_punk.reporting import (
    generate_monthly_cbo_report,
    prune_and_rollup_raw_metrics,
    render_monthly_report_csv,
)
from sla_punk.schema import validate_contract_yaml
from sla_punk.security import SessionTokenManager
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


def test_monthly_cbo_report_excludes_closed_excluded_and_exports_valid_csv(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db = SqliteStorageEngine(tmp_path / "report.db")
    db.init_schema()

    comcast = validate_contract_yaml(
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    )
    comcast.service_identifier = "EDI-DEC-1"
    db.upsert_contract(comcast)

    gws = validate_contract_yaml(
        project_root / "templates/providers/cloud_saas/google_workspace.yaml"
    )
    gws.service_identifier = "GWS-DEC-1"
    db.upsert_contract(gws)

    # 1. Claimable 60-minute Comcast outage in Dec 2026 -> 10% of $1,450 = $145.00
    inc_valid = IncidentRecord(
        incident_id="INC-DEC-1",
        service_id="EDI-DEC-1",
        started_at_utc=datetime(2026, 12, 10, 14, 0, tzinfo=UTC),
        last_failure_utc=datetime(2026, 12, 10, 15, 0, tzinfo=UTC),
        resolved_at_utc=datetime(2026, 12, 10, 15, 0, tzinfo=UTC),
    )
    db.upsert_incident(inc_valid)
    db.update_incident_claim("INC-DEC-1", ClaimStatus.CREDIT_APPROVED, approved_credit_amount=145.00)

    # 2. Excluded 120-minute local CPE power outage (`closed_excluded`) -> MUST NOT count toward downtime!
    inc_excluded = IncidentRecord(
        incident_id="INC-DEC-EXCL",
        service_id="EDI-DEC-1",
        started_at_utc=datetime(2026, 12, 15, 2, 0, tzinfo=UTC),
        last_failure_utc=datetime(2026, 12, 15, 4, 0, tzinfo=UTC),
        resolved_at_utc=datetime(2026, 12, 15, 4, 0, tzinfo=UTC),
    )
    db.upsert_incident(inc_excluded)
    db.update_incident_claim("INC-DEC-EXCL", ClaimStatus.CLOSED_EXCLUDED)

    # 3. 100-minute Google Workspace outage in Dec 2026 (44,640 total min -> 99.776% uptime -> 3 service_days!)
    inc_gws = IncidentRecord(
        incident_id="INC-DEC-GWS",
        service_id="GWS-DEC-1",
        started_at_utc=datetime(2026, 12, 20, 9, 0, tzinfo=UTC),
        last_failure_utc=datetime(2026, 12, 20, 10, 40, tzinfo=UTC),
        resolved_at_utc=datetime(2026, 12, 20, 10, 40, tzinfo=UTC),
    )
    db.upsert_incident(inc_gws)

    report = generate_monthly_cbo_report(db, year=2026, month=12)
    assert report.year == 2026 and report.month == 12
    assert report.total_estimated_usd == pytest.approx(145.00)
    assert report.total_approved_usd == pytest.approx(145.00)
    assert report.total_estimated_service_days == 3

    by_id = {row.service_identifier: row for row in report.rows}
    assert by_id["EDI-DEC-1"].claimable_downtime_minutes == pytest.approx(60.0)
    assert by_id["EDI-DEC-1"].excluded_downtime_minutes == pytest.approx(120.0)
    assert by_id["GWS-DEC-1"].estimated_service_days == 3

    csv_text = render_monthly_report_csv(report)
    parsed_rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(parsed_rows) == 2
    assert {r["service_identifier"] for r in parsed_rows} == {"EDI-DEC-1", "GWS-DEC-1"}


def test_cbo_user_can_view_printable_monthly_report_and_download_csv(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "web_report.db"
    key = generate_master_key()
    app = create_app(
        db_path=db_path,
        templates_root=project_root / "templates",
        master_key=key,
        enforce_auth=True,
    )
    client = TestClient(app)
    cbo_token = SessionTokenManager(key).issue_token("cfo@punkcorp.org", UserRole.CBO)
    client.cookies.set("slapunk_session", cbo_token)

    html_resp = client.get("/reports/monthly?year=2026&month=12")
    assert html_resp.status_code == 200
    assert "@media print" in html_resp.text
    assert "Monthly SLA Compliance" in html_resp.text

    csv_resp = client.get("/reports/monthly.csv?year=2026&month=12")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "service_identifier" in csv_resp.text


def test_90_day_retention_rolls_up_old_raw_pings_while_preserving_7_year_arbitration_evidence(
    tmp_path: Path,
) -> None:
    db = SqliteStorageEngine(tmp_path / "retention.db")
    db.init_schema()

    now = datetime(2026, 12, 27, 18, 0, tzinfo=UTC)
    old_ts = now - timedelta(days=120)
    recent_ts = now - timedelta(days=10)

    # 2 old raw probe metrics (120 days old) + 1 recent raw probe metric (10 days old)
    db.record_probe_result(
        "CIR-1",
        ProbeResult(probe_type="icmp", timestamp_utc=old_ts, succeeded=True, latency_ms=10.0, packet_loss_pct=0.0),
    )
    db.record_probe_result(
        "CIR-1",
        ProbeResult(probe_type="icmp", timestamp_utc=old_ts + timedelta(minutes=5), succeeded=True, latency_ms=14.0, packet_loss_pct=0.0),
    )
    db.record_probe_result(
        "CIR-1",
        ProbeResult(probe_type="icmp", timestamp_utc=recent_ts, succeeded=True, latency_ms=11.0, packet_loss_pct=0.0),
    )

    # Old arbitration evidence bundle (120 days old — MUST NEVER be deleted for 7 years!)
    old_bundle = freeze_evidence_bundle(
        bundle_id="EV-OLD-1",
        incident_id="INC-OLD-1",
        raw_logs=["100% loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=old_ts,
    )
    db.append_evidence_bundle(old_bundle)

    summary = prune_and_rollup_raw_metrics(db, now_utc=now, raw_retention_days=90)
    assert summary["pruned_raw_rows"] == 2
    assert summary["rollup_buckets_written"] >= 1

    # Only the 10-day-old raw metric remains in `probe_metrics`
    remaining_raw = db.get_recent_probe_results("CIR-1", limit=10)
    assert len(remaining_raw) == 1
    assert remaining_raw[0].latency_ms == pytest.approx(11.0)

    # Hourly rollup preserved the 120-day-old average latency (12.0 ms)
    rollups = db.list_hourly_rollups("CIR-1")
    assert len(rollups) == 1
    assert rollups[0]["sample_count"] == 2
    assert rollups[0]["avg_latency_ms"] == pytest.approx(12.0)

    # 7-year Arbitration Evidence Bundle is 100% intact!
    assert len(db.list_evidence_bundles("INC-OLD-1")) == 1
