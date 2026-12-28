# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contract-grounded pytest suite for all 8 Websites, CDNs & API templates (`templates/providers/websites_and_apis/`).

Covers Anthropic, Cloudflare Enterprise, Fastly Edge Cloud/CDN, Generic Website/REST API,
GitHub Enterprise Cloud API, OpenAI Enterprise API, Stripe Payments API, and Twilio REST API.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from sla_punk.incidents import compute_claim_deadlines, estimate_service_credit
from sla_punk.probes import HttpApiEndpointProbe
from sla_punk.schema import SlaTierMode, validate_contract_yaml

WEB_API_PRESETS = [
    "anthropic_claude_enterprise_api.yaml",
    "cloudflare_enterprise_cdn_waf.yaml",
    "fastly_edge_cloud_cdn.yaml",
    "generic_website_or_rest_api.yaml",
    "github_enterprise_cloud_api.yaml",
    "openai_enterprise_api.yaml",
    "stripe_enterprise_api.yaml",
    "twilio_api.yaml",
]


@pytest.mark.parametrize("filename", WEB_API_PRESETS)
async def test_web_and_api_endpoint_happy_path_headers_4xx_5xx_and_empty_body_edge_cases(
    project_root: Path,
    filename: str,
) -> None:
    contract = validate_contract_yaml(project_root / "templates/providers/websites_and_apis" / filename)
    assert contract.probe_config.http_config is not None
    http_cfg = contract.probe_config.http_config
    url = (contract.probe_config.target or "").replace("REPLACE-YOUR-", "staging-")
    doc_headers = {h: f"id-{h}" for h in http_cfg.capture_response_headers}
    happy_body = http_cfg.expected_body_substring or '{"status":"ok"}'

    # 1. Happy path across every documented expected_status_code (including 401 where documented for unauthed probe!)
    for code in http_cfg.expected_status_codes:
        res = await HttpApiEndpointProbe(
            transport=httpx.MockTransport(lambda req, c=code: httpx.Response(c, headers=doc_headers, text=happy_body))
        ).execute(
            url,
            method=http_cfg.method,
            expected_status_codes=http_cfg.expected_status_codes,
            expected_body_substring=http_cfg.expected_body_substring,
            capture_response_headers=http_cfg.capture_response_headers,
        )
        assert res.succeeded is True
        for hdr in http_cfg.capture_response_headers:
            assert hdr in res.captured_headers

    # 2. Error coverage: HTTP 500, 502, 503 MUST fail while capturing arbitration headers (`cf-ray`, `x-request-id`, `x-served-by`)
    for err_code in (500, 502, 503):
        err_res = await HttpApiEndpointProbe(
            transport=httpx.MockTransport(lambda req, c=err_code: httpx.Response(c, headers=doc_headers, text="err"))
        ).execute(
            url,
            method=http_cfg.method,
            expected_status_codes=http_cfg.expected_status_codes,
            expected_body_substring=http_cfg.expected_body_substring,
            capture_response_headers=http_cfg.capture_response_headers,
        )
        assert err_res.succeeded is False
        assert err_res.http_status_code == err_code
        for hdr in http_cfg.capture_response_headers:
            assert hdr in err_res.captured_headers

    # 3. Edge case: Empty string body fails when `expected_body_substring` is committed (e.g., generic_website_or_rest_api)
    if http_cfg.expected_body_substring:
        empty_res = await HttpApiEndpointProbe(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, headers=doc_headers, text=""))
        ).execute(
            url,
            method=http_cfg.method,
            expected_status_codes=http_cfg.expected_status_codes,
            expected_body_substring=http_cfg.expected_body_substring,
        )
        assert empty_res.succeeded is False


@pytest.mark.parametrize("filename", WEB_API_PRESETS)
def test_web_and_api_sla_credits_caps_and_notice_deadlines(project_root: Path, filename: str) -> None:
    contract = validate_contract_yaml(project_root / "templates/providers/websites_and_apis" / filename)
    t0 = datetime(2026, 12, 14, 15, 0, tzinfo=UTC)
    dl = compute_claim_deadlines(t0, contract.credit_rules)

    if contract.sla_tier_mode == SlaTierMode.BEST_EFFORT:
        # Anthropic & Stripe self-serve default to `best_effort` -> zero contractual credit until Enterprise MSA
        est = estimate_service_credit(120.0, 98.0, contract)
        assert est.eligible is False
        assert est.credit_amount == 0.0
        return

    severe = estimate_service_credit(900.0, 97.5, contract)
    assert severe.eligible is True
    assert severe.matched_credit_value <= contract.credit_rules.monthly_credit_cap_pct

    if contract.provider == "Cloudflare Enterprise":
        # Clause: `initial_notice_business_days: 5`
        assert dl["initial_notice_deadline"] == datetime(2026, 12, 21, 15, 0, tzinfo=UTC)
    if contract.provider == "Fastly":
        # Clause: `monthly_credit_cap_pct: 50`, 5 sliding tiers `[1, 5, 10, 25, 50]`
        assert severe.matched_credit_value == pytest.approx(50.0)
