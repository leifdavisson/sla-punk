# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for Flapping Deduplication, Business-Day Deadlines & Tiered Credit Math."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sla_punk.incidents import (
    ClaimStatus,
    IncidentTracker,
    compute_claim_deadlines,
    estimate_service_credit,
)
from sla_punk.schema import validate_contract_yaml


def test_flapping_circuit_merges_into_single_incident_until_recovery_threshold() -> None:
    tracker = IncidentTracker(
        breach_consecutive_failures=3,
        recovery_consecutive_healthy=3,
        merge_flapping_window_sec=900,
    )
    t0 = datetime(2026, 12, 27, 10, 0, tzinfo=UTC)

    # 2 failures -> not yet a breach
    assert tracker.observe("EDI-1", False, t0) is None
    assert tracker.observe("EDI-1", False, t0 + timedelta(minutes=3)) is None

    # 3rd consecutive failure -> opens Incident #1!
    inc = tracker.observe("EDI-1", False, t0 + timedelta(minutes=6))
    assert inc is not None
    assert inc.status == ClaimStatus.DETECTED
    inc_id = inc.incident_id

    # Circuit flaps: 2 healthy probes (less than 3 required), then drops again -> SAME Incident!
    tracker.observe("EDI-1", True, t0 + timedelta(minutes=9))
    tracker.observe("EDI-1", True, t0 + timedelta(minutes=12))
    inc_flap = tracker.observe("EDI-1", False, t0 + timedelta(minutes=15))
    assert inc_flap is not None
    assert inc_flap.incident_id == inc_id
    assert inc_flap.resolved_at_utc is None

    # Now 3 consecutive healthy probes -> resolves the Incident cleanly!
    tracker.observe("EDI-1", True, t0 + timedelta(minutes=18))
    tracker.observe("EDI-1", True, t0 + timedelta(minutes=21))
    resolved = tracker.observe("EDI-1", True, t0 + timedelta(minutes=24))
    assert resolved is not None
    assert resolved.incident_id == inc_id
    assert resolved.resolved_at_utc == t0 + timedelta(minutes=24)
    assert resolved.downtime_minutes == pytest.approx(24.0)


def test_comcast_edi_credit_math_respects_tiers_and_50_pct_cap(project_root: Path) -> None:
    comcast = validate_contract_yaml(
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    )
    # 30 minutes downtime -> 10% of $1,450.00 = $145.00
    est_minor = estimate_service_credit(
        claimable_downtime_min=30.0,
        monthly_uptime_pct=99.93,
        contract=comcast,
    )
    assert est_minor.eligible is True
    assert est_minor.requires_immediate_ticket_to_start_clock is True
    assert est_minor.credit_amount == pytest.approx(145.00)
    assert est_minor.credit_unit == "USD"

    # 300 minutes downtime -> 25% of $1,450.00 = $362.50 (within 50% cap = $725.00)
    est_major = estimate_service_credit(
        claimable_downtime_min=300.0,
        monthly_uptime_pct=99.30,
        contract=comcast,
    )
    assert est_major.credit_amount == pytest.approx(362.50)


def test_google_workspace_credit_math_returns_service_days(project_root: Path) -> None:
    gws = validate_contract_yaml(
        project_root / "templates/providers/cloud_saas/google_workspace.yaml"
    )
    est = estimate_service_credit(
        claimable_downtime_min=600.0,
        monthly_uptime_pct=98.5,
        contract=gws,
    )
    assert est.eligible is True
    assert est.credit_unit == "service_days"
    assert est.credit_amount == 7.0  # <99.0% tier = 7 days


def test_best_effort_broadband_suppresses_financial_credit_claim(project_root: Path) -> None:
    coax = validate_contract_yaml(
        project_root / "templates/providers/isp/residential_or_smb_best_effort.yaml"
    )
    est = estimate_service_credit(
        claimable_downtime_min=180.0,
        monthly_uptime_pct=99.0,
        contract=coax,
    )
    assert est.eligible is False
    assert est.credit_amount == 0.0


def test_business_day_deadline_skips_weekends_for_cloudflare_and_okta(project_root: Path) -> None:
    okta = validate_contract_yaml(
        project_root / "templates/providers/sso_identity/okta_auth0_enterprise.yaml"
    )
    # Outage ends Friday 2026-12-18 16:00 UTC -> 5 business days = Friday 2026-12-25?
    # Wait: Dec 25 is Christmas (US holiday)! Skipping Sat Dec 19, Sun Dec 20, and Fri Dec 25 -> Mon Dec 28!
    friday_outage = datetime(2026, 12, 18, 16, 0, tzinfo=UTC)
    deadlines = compute_claim_deadlines(friday_outage, okta.credit_rules)
    assert deadlines["initial_notice_deadline"] == datetime(2026, 12, 28, 16, 0, tzinfo=UTC)


def test_fastly_sliding_scale_credit_tiers_from_1_pct_to_50_pct_cap(project_root: Path) -> None:
    fastly = validate_contract_yaml(
        project_root / "templates/providers/websites_and_apis/fastly_edge_cloud_cdn.yaml"
    )
    # MRC = $2,500.00 -> 99.995% (<100%) = 1% ($25), 99.95% (<99.99%) = 5% ($125), 97.5% (<98.0%) = 50% ($1,250)
    assert estimate_service_credit(3.0, 99.995, fastly).credit_amount == pytest.approx(25.00)
    assert estimate_service_credit(20.0, 99.95, fastly).credit_amount == pytest.approx(125.00)
    assert estimate_service_credit(120.0, 99.50, fastly).credit_amount == pytest.approx(250.00)
    assert estimate_service_credit(600.0, 98.50, fastly).credit_amount == pytest.approx(625.00)
    assert estimate_service_credit(1000.0, 97.50, fastly).credit_amount == pytest.approx(1250.00)
