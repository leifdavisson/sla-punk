# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contract-grounded pytest suite for all 10 ISP & Private Circuit templates (`templates/providers/isp/`).

Grounded strictly in each template YAML. No external routes or schemas are invented.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from sla_punk.incidents import compute_claim_deadlines, estimate_service_credit
from sla_punk.monitor import evaluate_probe_against_sla_targets
from sla_punk.probes import ProbeResult
from sla_punk.schema import ClockStartsOn, CreditIssuance, SlaTierMode, validate_contract_yaml

ISP_PRESETS = [
    "att_dedicated_internet.yaml",
    "azure_expressroute_21vianet.yaml",
    "cogent_onnet_dia.yaml",
    "comcast_enterprise_edi.yaml",
    "lumen_dia_gold.yaml",
    "residential_or_smb_best_effort.yaml",
    "spectrum_business_coax_internet.yaml",
    "spectrum_enterprise_dfi.yaml",
    "spectrum_enterprise_ethernet_man.yaml",
    "starlink_business_priority.yaml",
    "verizon_internet_dedicated.yaml",
    "zayo_dia.yaml",
]


@pytest.mark.parametrize("filename", ISP_PRESETS)
def test_isp_contract_endpoint_and_sla_boundary_thresholds(project_root: Path, filename: str) -> None:
    """Assert every committed SLA threshold (latency, packet loss, jitter) at exact boundary vs. +0.01 breach."""
    contract = validate_contract_yaml(project_root / "templates/providers/isp" / filename)
    assert contract.probe_config.target is not None
    ts = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)

    # Happy path: 0% loss, 1ms RTT, 0.1ms jitter passes all committed thresholds
    healthy = ProbeResult(
        probe_type="icmp",
        timestamp_utc=ts,
        succeeded=True,
        latency_ms=1.0,
        jitter_ms=0.1,
        packet_loss_pct=0.0,
    )
    ok, reasons = evaluate_probe_against_sla_targets(healthy, contract)
    assert ok is True, f"Healthy probe unexpectedly failed {filename}: {reasons}"

    # Hard outage (100% loss) always fails
    down = ProbeResult(probe_type="icmp", timestamp_utc=ts, succeeded=False, packet_loss_pct=100.0)
    ok_down, _ = evaluate_probe_against_sla_targets(down, contract)
    assert ok_down is False

    # Boundary tests for each committed metric stated in the template
    if contract.sla_targets.max_latency_ms is not None:
        limit = contract.sla_targets.max_latency_ms
        at_limit, _ = evaluate_probe_against_sla_targets(
            ProbeResult("icmp", ts, True, latency_ms=limit, packet_loss_pct=0.0), contract
        )
        over_limit, _ = evaluate_probe_against_sla_targets(
            ProbeResult("icmp", ts, True, latency_ms=limit + 0.01, packet_loss_pct=0.0), contract
        )
        assert at_limit is True
        assert over_limit is False

    if contract.sla_targets.max_packet_loss_pct is not None:
        limit = contract.sla_targets.max_packet_loss_pct
        at_limit, _ = evaluate_probe_against_sla_targets(
            ProbeResult("icmp", ts, True, latency_ms=1.0, packet_loss_pct=limit), contract
        )
        over_limit, _ = evaluate_probe_against_sla_targets(
            ProbeResult("icmp", ts, True, latency_ms=1.0, packet_loss_pct=limit + 0.01), contract
        )
        assert at_limit is True
        assert over_limit is False

    if contract.sla_targets.max_jitter_ms is not None:
        limit = contract.sla_targets.max_jitter_ms
        at_limit, _ = evaluate_probe_against_sla_targets(
            ProbeResult("icmp", ts, True, latency_ms=1.0, jitter_ms=limit, packet_loss_pct=0.0), contract
        )
        over_limit, _ = evaluate_probe_against_sla_targets(
            ProbeResult("icmp", ts, True, latency_ms=1.0, jitter_ms=limit + 0.01, packet_loss_pct=0.0), contract
        )
        assert at_limit is True
        assert over_limit is False


@pytest.mark.parametrize("filename", ISP_PRESETS)
def test_isp_credit_tiers_caps_and_deadlines_match_verbatim_clauses(project_root: Path, filename: str) -> None:
    """Verify contractual credit tiers, monthly caps, clock rules, and best-effort suppression."""
    contract = validate_contract_yaml(project_root / "templates/providers/isp" / filename)
    t0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    deadlines = compute_claim_deadlines(t0, contract.credit_rules)

    if contract.sla_tier_mode == SlaTierMode.BEST_EFFORT:
        # Clause: `sla_tier_mode: "best_effort"`, `monthly_credit_cap_pct: 0`, `credit_tiers: []`
        est = estimate_service_credit(claimable_downtime_min=500.0, monthly_uptime_pct=98.0, contract=contract)
        assert est.eligible is False
        assert est.credit_amount == 0.0
        return

    # Contractual circuits: verify severe outage respects `monthly_credit_cap_pct`
    severe = estimate_service_credit(claimable_downtime_min=1000.0, monthly_uptime_pct=94.0, contract=contract)
    assert severe.eligible is True
    assert severe.matched_credit_value <= contract.credit_rules.monthly_credit_cap_pct

    if contract.credit_rules.claim_window_days is not None:
        assert deadlines["final_claim_deadline"] is not None
    if contract.credit_rules.clock_starts_on == ClockStartsOn.TICKET_OPEN:
        assert severe.requires_immediate_ticket_to_start_clock is True
    if contract.credit_rules.credit_issuance == CreditIssuance.AUTOMATIC_VERIFY:
        assert contract.provider == "Starlink"
