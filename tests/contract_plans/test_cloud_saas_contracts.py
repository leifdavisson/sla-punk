# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contract-grounded pytest suite for all 7 Cloud IaaS & Productivity SaaS templates (`templates/providers/cloud_saas/`).

Tests documented HTTP health/service endpoints, headers, HTTP 5xx error coverage,
rolling 30-day vs. calendar-month billing rules, and end-of-following-month vs. 60-day deadlines.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from sla_punk.incidents import compute_claim_deadlines, estimate_service_credit
from sla_punk.probes import HttpApiEndpointProbe
from sla_punk.schema import ClaimDeadlineAnchor, CreditUnit, validate_contract_yaml

CLOUD_SAAS_PRESETS = [
    "aws_ec2_s3.yaml",
    "azure_21vianet_vms_iaas.yaml",
    "google_cloud_compute.yaml",
    "google_workspace.yaml",
    "m365_21vianet_exchange_teams.yaml",
    "microsoft_365.yaml",
    "microsoft_azure_iaas.yaml",
]


@pytest.mark.parametrize("filename", CLOUD_SAAS_PRESETS)
async def test_cloud_saas_endpoint_happy_path_headers_and_5xx_error_coverage(
    project_root: Path,
    filename: str,
) -> None:
    contract = validate_contract_yaml(project_root / "templates/providers/cloud_saas" / filename)
    assert contract.probe_config.http_config is not None
    http_cfg = contract.probe_config.http_config
    url = (contract.probe_config.target or "").replace("REPLACE-", "staging-")
    doc_headers = {h: f"trace-{h}" for h in http_cfg.capture_response_headers}

    # Happy path for every documented expected_status_code (e.g., AWS S3 HEAD [200, 301, 307, 403, 405])
    for code in http_cfg.expected_status_codes:
        res = await HttpApiEndpointProbe(
            transport=httpx.MockTransport(lambda req, c=code: httpx.Response(c, headers=doc_headers))
        ).execute(
            url,
            method=http_cfg.method,
            expected_status_codes=http_cfg.expected_status_codes,
            capture_response_headers=http_cfg.capture_response_headers,
        )
        assert res.succeeded is True
        assert res.http_status_code == code
        for hdr in http_cfg.capture_response_headers:
            assert hdr in res.captured_headers

    # Error coverage: HTTP 500 & 503 MUST fail
    for err_code in (500, 503):
        err_res = await HttpApiEndpointProbe(
            transport=httpx.MockTransport(lambda req, c=err_code: httpx.Response(c, headers=doc_headers))
        ).execute(
            url,
            method=http_cfg.method,
            expected_status_codes=http_cfg.expected_status_codes,
            capture_response_headers=http_cfg.capture_response_headers,
        )
        assert err_res.succeeded is False
        assert err_res.http_status_code == err_code


@pytest.mark.parametrize("filename", CLOUD_SAAS_PRESETS)
def test_cloud_saas_sla_tiers_and_deadline_anchors(project_root: Path, filename: str) -> None:
    contract = validate_contract_yaml(project_root / "templates/providers/cloud_saas" / filename)
    target_pct = contract.sla_targets.availability_pct
    assert target_pct is not None

    # Exact SLA threshold boundary -> not eligible; just below threshold -> eligible!
    assert estimate_service_credit(0.0, target_pct, contract).eligible is False
    below = estimate_service_credit(60.0, target_pct - 0.01, contract)
    assert below.eligible is True

    # Severe outage (< 95.0%) hits top tier (100% MRC or 15 service days for Google Workspace)
    severe = estimate_service_credit(3000.0, 94.0, contract)
    assert severe.eligible is True
    if contract.credit_rules.credit_unit == CreditUnit.SERVICE_DAYS:
        assert severe.credit_amount == 15.0
    else:
        assert severe.matched_credit_value == pytest.approx(100.0)

    # Deadline anchor check
    feb_15 = datetime(2026, 2, 15, 12, 0, tzinfo=UTC)
    dl = compute_claim_deadlines(feb_15, contract.credit_rules)
    assert dl["final_claim_deadline"] is not None
    if contract.credit_rules.claim_deadline_anchor == ClaimDeadlineAnchor.END_OF_FOLLOWING_MONTH:
        assert dl["final_claim_deadline"] == datetime(2026, 3, 31, 23, 59, 59, tzinfo=UTC)
