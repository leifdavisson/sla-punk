# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for Phase 1.2: Contract YAML Schema & System Default Config."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from sla_punk.schema import (
    ClockStartsOn,
    CreditIssuance,
    CreditUnit,
    ServiceCategory,
    SlaTierMode,
    load_system_config,
    validate_contract_dict,
    validate_contract_yaml,
)


def test_all_29_builtin_provider_templates_validate(project_root: Path) -> None:
    presets = sorted((project_root / "templates" / "providers").rglob("*.yaml"))
    assert len(presets) == 29
    for preset_path in presets:
        contract = validate_contract_yaml(preset_path)
        assert contract.name, f"Missing name in {preset_path}"
        assert contract.probe_config.target, f"Missing target in {preset_path}"
        assert contract.internal_contacts.helpdesk_email


def test_comcast_edi_preset_preserves_ticket_open_clock_and_cap(project_root: Path) -> None:
    path = project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    contract = validate_contract_yaml(path)
    assert contract.service_category == ServiceCategory.ISP_CIRCUIT
    assert contract.sla_tier_mode == SlaTierMode.CONTRACTUAL
    assert contract.credit_rules.clock_starts_on == ClockStartsOn.TICKET_OPEN
    assert contract.credit_rules.monthly_credit_cap_pct == 50
    assert contract.billing.monthly_recurring_charge == 1450.00


def test_google_workspace_uses_service_days_credit_unit(project_root: Path) -> None:
    path = project_root / "templates/providers/cloud_saas/google_workspace.yaml"
    contract = validate_contract_yaml(path)
    assert contract.credit_rules.credit_unit == CreditUnit.SERVICE_DAYS
    assert [t.credit_value for t in contract.credit_rules.credit_tiers] == [3, 7, 15]


def test_starlink_business_uses_automatic_verify(project_root: Path) -> None:
    path = project_root / "templates/providers/isp/starlink_business_priority.yaml"
    contract = validate_contract_yaml(path)
    assert contract.credit_rules.credit_issuance == CreditIssuance.AUTOMATIC_VERIFY


def test_contractual_mode_rejects_empty_credit_tiers() -> None:
    raw = {
        "monitored_service": {
            "name": "Broken Contractual Circuit",
            "service_category": "isp_circuit",
            "provider": "Example ISP",
            "sla_tier_mode": "contractual",
            "service_identifier": "CIR-001",
            "probe_config": {"target": "1.1.1.1"},
            "sla_targets": {"availability_pct": 99.99},
            "credit_rules": {
                "clock_starts_on": "outage_start",
                "credit_issuance": "manual_claim",
                "credit_unit": "pct_mrc",
                "claim_window_days": 30,
                "credit_tiers": [],
            },
            "internal_contacts": {"helpdesk_email": "hd@example.org"},
        }
    }
    with pytest.raises(ValidationError, match="credit_tiers"):
        validate_contract_dict(raw)


def test_best_effort_mode_allows_empty_credit_tiers() -> None:
    raw = {
        "monitored_service": {
            "name": "Home Coax",
            "service_category": "isp_circuit",
            "provider": "Residential Coax",
            "sla_tier_mode": "best_effort",
            "service_identifier": "MODEM-1",
            "probe_config": {"target": "1.1.1.1"},
            "credit_rules": {"credit_tiers": []},
            "internal_contacts": {"helpdesk_email": "hd@example.org"},
        }
    }
    contract = validate_contract_dict(raw)
    assert contract.sla_tier_mode == SlaTierMode.BEST_EFFORT
    assert contract.credit_rules.credit_tiers == []


def test_credit_tier_requires_downtime_min_or_uptime_below_pct() -> None:
    raw = {
        "monitored_service": {
            "name": "Ambiguous Tier",
            "service_category": "api_provider",
            "provider": "Some API",
            "sla_tier_mode": "contractual",
            "service_identifier": "ORG-1",
            "probe_config": {"target": "https://api.example.com/health"},
            "sla_targets": {"availability_pct": 99.9},
            "credit_rules": {
                "credit_tiers": [{"credit_value": 10}],
            },
            "internal_contacts": {"helpdesk_email": "hd@example.org"},
        }
    }
    with pytest.raises(ValidationError):
        validate_contract_dict(raw)


def test_default_system_config_loads_cleanly(project_root: Path) -> None:
    cfg = load_system_config(project_root / "config/sla-punk.default.yaml")
    assert cfg.app.webui_theme == "office"
    assert cfg.app.storage_timezone == "UTC"
    assert cfg.security.break_glass_admin.enabled is True
    assert cfg.sso.auto_monitor_sso_sla.enabled_on_setup is True
    assert cfg.evidence_and_retention.raw_healthy_metrics_retention_days == 90
    assert cfg.evidence_and_retention.arbitration_bundles_retention_years == 7


def test_fastly_edge_cloud_preset_encodes_five_sliding_tiers_and_50_pct_cap(project_root: Path) -> None:
    path = project_root / "templates/providers/websites_and_apis/fastly_edge_cloud_cdn.yaml"
    contract = validate_contract_yaml(path)
    assert contract.provider == "Fastly"
    assert contract.sla_targets.availability_pct == 100.0
    assert contract.credit_rules.claim_window_days == 30
    assert contract.credit_rules.monthly_credit_cap_pct == 50
    assert [t.credit_value for t in contract.credit_rules.credit_tiers] == [1, 5, 10, 25, 50]
    assert contract.probe_config.http_config is not None
    assert "x-served-by" in contract.probe_config.http_config.capture_response_headers
    assert contract.probe_config.http_config.status_page_feed_url == "https://www.fastlystatus.com/rss/"
