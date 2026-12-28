# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contract-grounded pytest suite for all 4 SSO / Identity templates (`templates/providers/sso_identity/`).

Tests documented OIDC discovery endpoints, captured request-ID headers, 5xx error coverage,
empty-body edge cases, credit tiers, and strict claim deadlines (including Okta 5-business-day notice).
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from sla_punk.incidents import compute_claim_deadlines, estimate_service_credit
from sla_punk.probes import HttpApiEndpointProbe, StatusPageFeedProbe
from sla_punk.schema import CreditUnit, validate_contract_yaml

SSO_PRESETS = [
    "entra_id_21vianet.yaml",
    "google_cloud_identity_workspace_sso.yaml",
    "microsoft_entra_id.yaml",
    "okta_auth0_enterprise.yaml",
]


@pytest.mark.parametrize("filename", SSO_PRESETS)
async def test_sso_oidc_endpoint_happy_path_headers_error_and_edge_cases(
    project_root: Path,
    filename: str,
) -> None:
    """Verify documented GET `/.well-known/openid-configuration` happy path, header capture, 5xx, and empty body."""
    contract = validate_contract_yaml(project_root / "templates/providers/sso_identity" / filename)
    assert contract.probe_config.http_config is not None
    http_cfg = contract.probe_config.http_config
    url = (
        (contract.probe_config.target or "")
        .replace("${ENTRA_TENANT_ID}", "00000000-0000-0000-0000-000000000000")
        .replace("REPLACE-ORG.okta.com", "example.okta.com")
    )
    expected_headers = {h: f"val-{h}" for h in http_cfg.capture_response_headers}

    # 1. Happy path (documented 200 + documented arbitration headers + unknown extra header ignored gracefully)
    def ok_handler(req: httpx.Request) -> httpx.Response:
        assert req.method == http_cfg.method
        return httpx.Response(
            http_cfg.expected_status_codes[0],
            headers={**expected_headers, "x-unknown-vendor-header": "ignored"},
            text='{"issuer":"https://idp.example","jwks_uri":"https://idp.example/keys"}',
        )

    ok_res = await HttpApiEndpointProbe(transport=httpx.MockTransport(ok_handler)).execute(
        url,
        method=http_cfg.method,
        expected_status_codes=http_cfg.expected_status_codes,
        capture_response_headers=http_cfg.capture_response_headers,
    )
    assert ok_res.succeeded is True
    assert ok_res.http_status_code in http_cfg.expected_status_codes
    for hdr in http_cfg.capture_response_headers:
        assert hdr in ok_res.captured_headers

    # 2. Error coverage (HTTP 503 Service Unavailable -> must fail and still capture request-ID headers!)
    def err_503_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, headers=expected_headers, text="Service Unavailable")

    err_res = await HttpApiEndpointProbe(transport=httpx.MockTransport(err_503_handler)).execute(
        url,
        method=http_cfg.method,
        expected_status_codes=http_cfg.expected_status_codes,
        capture_response_headers=http_cfg.capture_response_headers,
    )
    assert err_res.succeeded is False
    assert err_res.http_status_code == 503
    for hdr in http_cfg.capture_response_headers:
        assert hdr in err_res.captured_headers

    # 3. Edge case: Empty response body with 200 (schema body validation TBD — needs human confirmation)
    empty_res = await HttpApiEndpointProbe(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text=""))
    ).execute(url, method=http_cfg.method, expected_status_codes=http_cfg.expected_status_codes)
    assert empty_res.succeeded is True

    # 4. Status page feed probe if documented
    if http_cfg.status_page_feed_url:
        feed_xml = (
            '<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">'
            "<entry><id>SSO-INC-1</id><title>Investigating auth outage</title></entry></feed>"
        )
        feed_res = await StatusPageFeedProbe(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, text=feed_xml))
        ).execute(http_cfg.status_page_feed_url)
        assert feed_res.succeeded is False
        assert feed_res.vendor_incident_id == "SSO-INC-1"


@pytest.mark.parametrize("filename", SSO_PRESETS)
def test_sso_sla_credit_tiers_and_deadlines_match_verbatim_clauses(
    project_root: Path,
    filename: str,
) -> None:
    contract = validate_contract_yaml(project_root / "templates/providers/sso_identity" / filename)
    t0 = datetime(2026, 12, 14, 10, 0, tzinfo=UTC)  # Monday
    deadlines = compute_claim_deadlines(t0, contract.credit_rules)

    # Boundary: uptime == availability_pct -> no credit; uptime < availability_pct -> triggers lowest tier
    target_pct = contract.sla_targets.availability_pct
    assert target_pct is not None
    at_sla = estimate_service_credit(0.0, target_pct, contract)
    assert at_sla.eligible is False

    below_sla = estimate_service_credit(60.0, target_pct - 0.01, contract)
    assert below_sla.eligible is True
    if contract.credit_rules.credit_unit == CreditUnit.SERVICE_DAYS:
        assert below_sla.credit_unit == "service_days"
        assert below_sla.credit_amount == 3.0
    if contract.provider == "Okta":
        # Clause: `initial_notice_business_days: 5`
        assert deadlines["initial_notice_deadline"] == datetime(2026, 12, 21, 10, 0, tzinfo=UTC)
