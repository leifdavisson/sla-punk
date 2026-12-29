# SPDX-License-Identifier: AGPL-3.0-or-later
"""Catalog-wide audit tests across all 31 built-in ISP, Private Circuit, SSO, Cloud/SaaS, CDN, and API contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from sla_punk.incidents import (
    compute_claim_deadlines,
    estimate_service_credit,
    evaluate_chronic_outage_exit_eligibility,
)
from sla_punk.probes import StatusPageFeedProbe
from sla_punk.schema import ClaimDeadlineAnchor, ClockStartsOn, SlaTierMode, validate_contract_yaml


def test_all_31_builtin_contracts_have_zero_floating_point_downtime_dead_zones(
    project_root: Path,
) -> None:
    presets = sorted((project_root / "templates" / "providers").rglob("*.yaml"))
    assert len(presets) == 31

    probe_durations = (15.5, 45.2, 240.0, 240.45, 240.99, 480.45, 720.45, 960.45, 1440.45, 2000.0)
    for preset_path in presets:
        contract = validate_contract_yaml(preset_path)
        if contract.sla_tier_mode != SlaTierMode.CONTRACTUAL:
            continue
        downtime_tiers = [t for t in contract.credit_rules.credit_tiers if t.downtime_min is not None]
        if not downtime_tiers:
            continue
        lowest_min = min(t.downtime_min for t in downtime_tiers if t.downtime_min is not None)
        min_floor = max(lowest_min, contract.sla_targets.min_continuous_outage_minutes or 0.0)
        for dur in probe_durations:
            if dur >= min_floor:
                est = estimate_service_credit(
                    claimable_downtime_min=dur,
                    monthly_uptime_pct=max(0.0, 100.0 - (dur / 43200.0) * 100.0),
                    contract=contract,
                    single_incident_minutes=dur,
                )
                assert est.eligible is True, (
                    f"Dead-zone credit gap in {preset_path.name} at {dur} minutes!"
                )


async def test_status_page_feed_probe_follows_301_redirects_and_vendor_feeds_are_not_html_homepages(
    project_root: Path,
) -> None:
    # 1. StatusPageFeedProbe MUST follow HTTP 301/302 redirects (e.g., status.anthropic.com -> status.claude.com)
    atom_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<feed xmlns="http://www.w3.org/2005/Atom">'
        "<entry><id>CLAUDE-OK</id><title>Resolved: Elevated latency</title></entry>"
        "</feed>"
    )

    def _redirect_handler(req: httpx.Request) -> httpx.Response:
        if str(req.url) == "https://status.old-vendor.example/history.atom":
            return httpx.Response(301, headers={"Location": "https://status.new-vendor.example/history.atom"})
        return httpx.Response(200, text=atom_xml)

    feed_res = await StatusPageFeedProbe(transport=httpx.MockTransport(_redirect_handler)).execute(
        "https://status.old-vendor.example/history.atom"
    )
    assert feed_res.succeeded is True

    # 2. Okta, Anthropic, and Stripe templates must point to valid Atom/RSS feeds (never HTML root `/`!)
    okta = validate_contract_yaml(project_root / "templates/providers/sso_identity/okta_auth0_enterprise.yaml")
    assert okta.probe_config.http_config is not None
    assert okta.probe_config.http_config.status_page_feed_url == "https://feeds.feedburner.com/OktaTrustRSS"

    anthropic = validate_contract_yaml(
        project_root / "templates/providers/websites_and_apis/anthropic_claude_enterprise_api.yaml"
    )
    assert anthropic.probe_config.http_config is not None
    assert anthropic.probe_config.http_config.status_page_feed_url == "https://status.claude.com/history.atom"

    stripe = validate_contract_yaml(
        project_root / "templates/providers/websites_and_apis/stripe_enterprise_api.yaml"
    )
    assert stripe.probe_config.http_config is not None
    assert stripe.probe_config.http_config.status_page_feed_url == "https://www.stripestatus.com/history.atom"
    assert "server" in stripe.probe_config.http_config.capture_response_headers


def test_att_twilio_cloudflare_and_fastly_contract_clauses_match_published_slas(
    project_root: Path,
) -> None:
    # 1. AT&T ADI: Verifiable Trouble Ticket required (`ticket_open`) + 30-day claim filing window
    att = validate_contract_yaml(project_root / "templates/providers/isp/att_dedicated_internet.yaml")
    assert att.credit_rules.clock_starts_on == ClockStartsOn.TICKET_OPEN
    assert att.credit_rules.claim_window_days == 30
    assert len(att.credit_rules.required_claim_fields) >= 3

    # 2. Twilio API: within 30 days from last day of calendar month (`end_of_following_month`) + "SLA Claim" subject
    twilio = validate_contract_yaml(project_root / "templates/providers/websites_and_apis/twilio_api.yaml")
    assert twilio.credit_rules.claim_deadline_anchor == ClaimDeadlineAnchor.END_OF_FOLLOWING_MONTH
    assert any("SLA Claim" in item for item in twilio.credit_rules.required_claim_fields)

    # 3. Cloudflare Enterprise: 5-business-day initial notice + end-of-following-month formal submission
    cf = validate_contract_yaml(
        project_root / "templates/providers/websites_and_apis/cloudflare_enterprise_cdn_waf.yaml"
    )
    assert cf.credit_rules.initial_notice_business_days == 5
    assert cf.credit_rules.claim_deadline_anchor == ClaimDeadlineAnchor.END_OF_FOLLOWING_MONTH
    nov_10 = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
    cf_dl = compute_claim_deadlines(nov_10, cf.credit_rules)
    assert cf_dl["final_claim_deadline"] == datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)

    # 4. Fastly Edge Cloud: verbatim 7.2-hour (432-minute) chronic degraded-performance termination right
    fastly = validate_contract_yaml(
        project_root / "templates/providers/websites_and_apis/fastly_edge_cloud_cdn.yaml"
    )
    assert fastly.credit_rules.chronic_outage_rule is not None
    assert fastly.credit_rules.chronic_outage_rule.cumulative_downtime_hours_trigger == pytest.approx(7.2)
    chron = evaluate_chronic_outage_exit_eligibility(
        fastly,
        [
            {
                "incident_id": "INC-FASTLY-8H",
                "service_identifier": fastly.service_identifier,
                "status": "detected",
                "started_at_utc": "2026-12-10T00:00:00+00:00",
                "last_failure_utc": "2026-12-10T08:00:00+00:00",
                "resolved_at_utc": "2026-12-10T08:00:00+00:00",
            }
        ],
        anchor_utc=datetime(2026, 12, 15, 0, 0, tzinfo=UTC),
    )
    assert chron.eligible_for_etf_free_termination is True
