# SPDX-License-Identifier: AGPL-3.0-or-later
"""Integration tests for Phase 4.2: Prometheus `/metrics` Exporter & LibreNMS/ChatOps Webhooks."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from sla_punk.exporters import (
    WebhookTargetType,
    build_webhook_payload,
    dispatch_webhook_with_retry,
)
from sla_punk.incidents import ClaimStatus, IncidentRecord
from sla_punk.probes import ProbeResult
from sla_punk.schema import validate_contract_yaml
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


def test_prometheus_metrics_endpoint_exposes_service_probe_and_credit_gauges(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "prom.db"
    db = SqliteStorageEngine(db_path)
    db.init_schema()

    comcast = validate_contract_yaml(
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    )
    comcast.service_identifier = "EDI-PROM-1"
    db.upsert_contract(comcast)
    db.record_probe_result(
        "EDI-PROM-1",
        ProbeResult(
            probe_type="icmp",
            timestamp_utc=datetime(2026, 12, 27, 19, 0, tzinfo=UTC),
            succeeded=True,
            latency_ms=11.8,
            packet_loss_pct=0.0,
        ),
    )
    inc = IncidentRecord(
        incident_id="INC-PROM-1",
        service_id="EDI-PROM-1",
        started_at_utc=datetime(2026, 12, 27, 18, 0, tzinfo=UTC),
        last_failure_utc=datetime(2026, 12, 27, 18, 30, tzinfo=UTC),
        resolved_at_utc=datetime(2026, 12, 27, 18, 30, tzinfo=UTC),
    )
    db.upsert_incident(inc)
    db.update_incident_claim("INC-PROM-1", ClaimStatus.CREDIT_APPROVED, approved_credit_amount=145.0)

    app = create_app(db_path=db_path, templates_root=project_root / "templates")
    client = TestClient(app)
    resp = client.get("/metrics")
    assert resp.status_code == 200
    assert "text/plain" in resp.headers["content-type"]
    body = resp.text
    assert "# TYPE sla_punk_monitored_services_total gauge" in body
    assert "sla_punk_monitored_services_total 1" in body
    assert "sla_punk_approved_credit_usd_total 145.0" in body
    assert 'sla_punk_probe_success{probe="icmp",provider="Comcast Business Enterprise",service_id="EDI-PROM-1"} 1' in body
    assert 'sla_punk_probe_latency_ms{probe="icmp",provider="Comcast Business Enterprise",service_id="EDI-PROM-1"} 11.8' in body


async def test_webhook_builder_and_retry_backoff_for_slack_teams_pagerduty_and_librenms(
    project_root: Path,
) -> None:
    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/verizon_internet_dedicated.yaml"
    )
    contract.service_identifier = "VZ-IDS-900"
    inc = IncidentRecord(
        incident_id="INC-WH-77",
        service_id="VZ-IDS-900",
        started_at_utc=datetime(2026, 12, 27, 19, 0, tzinfo=UTC),
        last_failure_utc=datetime(2026, 12, 27, 19, 20, tzinfo=UTC),
    )

    slack_payload = build_webhook_payload(WebhookTargetType.SLACK, contract, inc, estimated_credit_str="$160.00")
    assert "VZ-IDS-900" in slack_payload["text"]

    teams_payload = build_webhook_payload(WebhookTargetType.MICROSOFT_TEAMS, contract, inc, estimated_credit_str="$160.00")
    assert teams_payload["@type"] == "MessageCard"

    pd_payload = build_webhook_payload(
        WebhookTargetType.PAGERDUTY,
        contract,
        inc,
        estimated_credit_str="$160.00",
        routing_key="pd-key-123",
    )
    assert pd_payload["dedup_key"] == "INC-WH-77"
    assert pd_payload["routing_key"] == "pd-key-123"

    librenms_payload = build_webhook_payload(WebhookTargetType.LIBRENMS, contract, inc, estimated_credit_str="$160.00")
    assert librenms_payload["source"] == "sla-punk"
    assert librenms_payload["service_identifier"] == "VZ-IDS-900"

    # Simulate transient HTTP 502 on attempt 1 -> HTTP 200 on attempt 2
    attempts = 0

    def flaky_handler(req: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        body_json = json.loads(req.content.decode("utf-8"))
        assert body_json["source"] == "sla-punk"
        if attempts == 1:
            return httpx.Response(502, text="Bad Gateway")
        return httpx.Response(200, json={"status": "ok"})

    ok = await dispatch_webhook_with_retry(
        url="https://librenms.internal/api/v0/webhooks/slapunk",
        payload=librenms_payload,
        max_attempts=3,
        base_backoff_sec=0.01,
        transport=httpx.MockTransport(flaky_handler),
    )
    assert ok is True
    assert attempts == 2
