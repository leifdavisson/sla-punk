# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit & Web UI tests for Smart LLM Paste Pre-Filtering and Plain-English Error Messages."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sla_punk.schema import (
    ContractImportError,
    validate_contracts_yaml_str,
)
from sla_punk.webapp import create_app

FULL_GEMINI_NEON_RESPONSE_WITH_FENCES_AND_PROSE = """\
Here is the extracted SLA configuration from your contract:

```yaml
monitored_service:
  name: "21Vianet Online Services (Master Umbrella SLA)"
  service_category: "cloud_iaas"
  provider: "21Vianet (Shanghai Blue Cloud Technology Co., Ltd.)"
  sla_tier_mode: null
  service_identifier: null
  account_number: null
  billing:
    monthly_recurring_charge: "$1,450.00"
    currency: null
    billing_cycle_anchor_day: null
  probe_config:
    target: null
    recommended_interval_sec: "300s"
    breach_consecutive_failures: null
    http_config: null
  sla_targets:
    availability_pct: "99.99%"
  credit_rules:
    clock_starts_on: null
    credit_issuance: null
    credit_unit: null
    claim_window_days: "60 days"
    credit_tiers: []
  internal_contacts: null
  external_contacts:
    support_portal_url: "https://support.azure.cn/support/support-azure/"
```

**Multi-Service Umbrella Scope & Variable Metrics**
* **No Single Service Selected:** This document is a master umbrella SLA covering 80+ services.
* **Split Claim Deadlines:** Claims for Microsoft Azure must be received within 60 days.
"""


def test_pre_filter_extracts_fenced_yaml_ignores_trailing_prose_and_coerces_formatted_values() -> None:
    contracts = validate_contracts_yaml_str(FULL_GEMINI_NEON_RESPONSE_WITH_FENCES_AND_PROSE)
    assert len(contracts) == 1
    c = contracts[0]
    assert c.name == "21Vianet Online Services (Master Umbrella SLA)"
    assert c.billing.monthly_recurring_charge == pytest.approx(1450.00)
    assert c.probe_config.recommended_interval_sec == 300
    assert c.sla_targets.availability_pct == pytest.approx(99.99)
    assert c.credit_rules.claim_window_days == 60
    assert c.internal_contacts.helpdesk_email == "helpdesk@example.org"


def test_invalid_category_and_missing_provider_produce_plain_english_errors_without_pydantic_jargon() -> None:
    bad_yaml = """\
monitored_service:
  name: "Broken Circuit"
  service_category: "quantum_teleporter"
  provider: null
  sla_tier_mode: "contractual"
  service_identifier: "CIR-99"
  probe_config:
    target: "1.1.1.1"
  sla_targets:
    availability_pct: 150
"""
    with pytest.raises(ContractImportError) as exc_info:
        validate_contracts_yaml_str(bad_yaml)

    msg = str(exc_info.value)
    # Must NOT leak developer Pydantic URLs or `input_type=NoneType` jargon
    assert "errors.pydantic.dev" not in msg
    assert "NoneType" not in msg
    assert "string_type" not in msg

    # Must explain each issue clearly in plain English
    assert len(exc_info.value.issues) >= 3
    assert "Service Category" in msg
    assert "quantum_teleporter" in msg
    assert "Provider" in msg
    assert "between 0 and 100" in msg or "100%" in msg


def test_malformed_yaml_syntax_produces_plain_english_indentation_hint() -> None:
    broken_syntax = "monitored_service:\n  name: [unclosed bracket\n    bad: indent:"
    with pytest.raises(ContractImportError) as exc_info:
        validate_contracts_yaml_str(broken_syntax)

    msg = str(exc_info.value)
    assert "YAML syntax" in msg or "Could not read" in msg
    assert "line" in msg.lower()


def test_webui_renders_plain_english_error_card_and_preserves_pasted_yaml(
    project_root: Path,
    tmp_path: Path,
) -> None:
    app = create_app(db_path=tmp_path / "err_ui.db", templates_root=project_root / "templates")
    client = TestClient(app)

    bad_paste = """\
monitored_service:
  name: "My Test Circuit"
  service_category: "unknown_type"
  provider: "AT&T"
"""
    resp = client.post("/contracts/import", data={"yaml_content": bad_paste})
    assert resp.status_code == 422
    assert "text/html" in resp.headers["content-type"]
    # Never dump raw FastAPI JSON `{"detail": ...}` to browser users!
    assert '{"detail"' not in resp.text
    assert "errors.pydantic.dev" not in resp.text
    assert "Service Category" in resp.text
    # Preserves user's pasted YAML inside the textarea so they don't lose work!
    assert "My Test Circuit" in resp.text
