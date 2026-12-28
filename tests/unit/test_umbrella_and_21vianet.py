# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests derived from dogfooding `21V-OnlineServices-SLA-PRC-EN-Dec2026-CR.docx` with Gemini Neon."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sla_punk.evidence import GENESIS_HASH, freeze_evidence_bundle
from sla_punk.incidents import (
    IncidentRecord,
    compute_claim_deadlines,
    estimate_service_credit,
)
from sla_punk.notifications import build_breach_notification_packages
from sla_punk.schema import (
    BillingPeriodType,
    ClaimDeadlineAnchor,
    CreditUnit,
    SlaTierMode,
    validate_contract_yaml,
    validate_contracts_yaml_str,
)
from sla_punk.webapp import create_app

VERBATIM_GEMINI_NEON_21VIANET_YAML = """\
monitored_service:
  name: "21Vianet Online Services (Master Umbrella SLA)"
  service_category: "cloud_iaas"
  provider: "21Vianet (Shanghai Blue Cloud Technology Co., Ltd.)"
  sla_tier_mode: "contractual"
  service_identifier: null
  account_number: null
  billing:
    monthly_recurring_charge: null
    currency: null
    billing_cycle_anchor_day: null
  probe_config:
    source_binding: null
    local_gateway_canary: null
    target: null
    recommended_interval_sec: null
    breach_consecutive_failures: null
    lightweight_probes: ["http_endpoint", "dns_check", "tls_check"]
    heavy_probes: []
    http_config:
      method: "GET"
      expected_status_codes: [200]
      capture_response_headers: null
      status_page_feed_url: null
  sla_targets:
    availability_pct: null
    max_latency_ms: null
    max_packet_loss_pct: null
    max_jitter_ms: null
    max_http_error_rate_pct: null
    min_continuous_outage_minutes: null
    mttr_hours: null
  credit_rules:
    clock_starts_on: "outage_start"
    credit_issuance: "manual_claim"
    credit_unit: "pct_mrc"
    ticket_open_deadline_hours: null
    initial_notice_business_days: null
    claim_window_days: null
    monthly_credit_cap_pct: 100
    credit_tiers: []
  internal_contacts:
    helpdesk_email: null
    neteng_email: null
    business_office_email: null
  external_contacts:
    noc_email: null
    noc_phone: null
    support_portal_url: "https://support.azure.cn/support/support-azure/"
    reseller_csp_email: null
    billing_dispute_email: null
    account_rep_email: null
"""


def test_verbatim_gemini_neon_umbrella_yaml_imports_cleanly_as_draft(
    project_root: Path,
    tmp_path: Path,
) -> None:
    contracts = validate_contracts_yaml_str(VERBATIM_GEMINI_NEON_21VIANET_YAML)
    assert len(contracts) == 1
    c = contracts[0]
    assert c.sla_tier_mode == SlaTierMode.UMBRELLA_TEMPLATE
    assert c.service_identifier.startswith("DRAFT-")
    assert c.billing.currency == "USD"
    assert c.billing.billing_cycle_anchor_day is None
    assert c.probe_config.is_probe_ready is False
    assert c.internal_contacts.helpdesk_email == "helpdesk@example.org"

    # Also imports cleanly via the FastAPI Web UI paste form without HTTP 400!
    app = create_app(db_path=tmp_path / "umbrella.db", templates_root=project_root / "templates")
    client = TestClient(app)
    resp = client.post(
        "/contracts/import",
        data={"yaml_content": VERBATIM_GEMINI_NEON_21VIANET_YAML},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "21Vianet Online Services" in resp.text


def test_multi_service_umbrella_yaml_list_imports_multiple_skus_at_once(
    project_root: Path,
    tmp_path: Path,
) -> None:
    multi_yaml = """\
monitored_services:
  - name: "21Vianet Azure Multi-AZ VMs"
    service_category: "cloud_iaas"
    provider: "21Vianet"
    sla_tier_mode: "contractual"
    service_identifier: "SUB-CN-01"
    billing:
      period_type: "rolling_30d_prior_to_incident"
      monthly_recurring_charge: 4000.0
      billing_cycle_anchor_day: null
    probe_config:
      target: "https://vm-app.chinanorth3.cloudapp.chinacloudapi.cn/health"
    sla_targets:
      availability_pct: 99.99
    credit_rules:
      claim_window_days: 60
      credit_tiers:
        - uptime_below_pct: 99.99
          credit_value: 10
    internal_contacts:
      helpdesk_email: null
  - name: "21Vianet Exchange Online (China)"
    service_category: "saas"
    provider: "21Vianet"
    sla_tier_mode: "contractual"
    service_identifier: "TENANT-CN-01"
    probe_config:
      target: "https://partner.outlook.cn/owa/healthcheck.htm"
    sla_targets:
      availability_pct: 99.9
    credit_rules:
      claim_deadline_anchor: "end_of_following_month"
      credit_tiers:
        - uptime_below_pct: 99.9
          credit_value: 25
    internal_contacts:
      helpdesk_email: null
"""
    contracts = validate_contracts_yaml_str(multi_yaml)
    assert len(contracts) == 2
    assert contracts[0].billing.period_type == BillingPeriodType.ROLLING_30D_PRIOR_TO_INCIDENT

    app = create_app(db_path=tmp_path / "multi.db", templates_root=project_root / "templates")
    client = TestClient(app)
    resp = client.post("/contracts/import", data={"yaml_content": multi_yaml}, follow_redirects=True)
    assert resp.status_code == 200
    assert "SUB-CN-01" in resp.text
    assert "TENANT-CN-01" in resp.text


def test_end_of_following_month_deadline_matches_21vianet_feb15_to_mar31_example(
    project_root: Path,
) -> None:
    m365_cn = validate_contract_yaml(
        project_root / "templates/providers/cloud_saas/m365_21vianet_exchange_teams.yaml"
    )
    assert m365_cn.credit_rules.claim_deadline_anchor == ClaimDeadlineAnchor.END_OF_FOLLOWING_MONTH
    assert m365_cn.credit_rules.credit_unit == CreditUnit.PCT_MRC_OR_SERVICE_DAYS

    # Exact example from Section 1.2 of 21Vianet Dec 2026 SLA:
    # "if the Incident occurred on February 15th, we must receive the claim... by March 31st."
    feb_15 = datetime(2026, 2, 15, 11, 30, tzinfo=UTC)
    dl = compute_claim_deadlines(feb_15, m365_cn.credit_rules)
    assert dl["final_claim_deadline"] == datetime(2026, 3, 31, 23, 59, 59, tzinfo=UTC)

    # Year-boundary check: Dec 10, 2026 -> Jan 31, 2027 23:59:59 UTC
    dec_10 = datetime(2026, 12, 10, 9, 0, tzinfo=UTC)
    dl_dec = compute_claim_deadlines(dec_10, m365_cn.credit_rules)
    assert dl_dec["final_claim_deadline"] == datetime(2027, 1, 31, 23, 59, 59, tzinfo=UTC)


def test_21vianet_entra_id_four_tiers_and_mandatory_5_part_claim_evidence_in_alert(
    project_root: Path,
) -> None:
    entra_cn = validate_contract_yaml(
        project_root / "templates/providers/sso_identity/entra_id_21vianet.yaml"
    )
    # 21Vianet Entra ID has 4 tiers: <99.99%=10%, <99.9%=25%, <99%=50%, <95%=100%
    assert [t.credit_value for t in entra_cn.credit_rules.credit_tiers] == [10, 25, 50, 100]
    est = estimate_service_credit(60.0, 99.85, entra_cn)
    assert est.matched_credit_value == pytest.approx(25.0)

    t0 = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
    inc = IncidentRecord("INC-21V-1", entra_cn.service_identifier, t0, t0)
    bundle = freeze_evidence_bundle("EV-21V-1", "INC-21V-1", ["HTTP 503"], GENESIS_HASH, t0)
    pkgs = build_breach_notification_packages(
        entra_cn,
        inc,
        [bundle],
        est,
        compute_claim_deadlines(t0, entra_cn.credit_rules),
    )
    hd_body = pkgs[0].body_html
    assert "Number and location(s) of affected users" in hd_body
    assert "Affected resource names" in hd_body
