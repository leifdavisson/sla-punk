# SPDX-License-Identifier: AGPL-3.0-or-later
"""Integration tests for the Two-Stage Automatic Contract-to-Probe Background Monitor."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import encrypt_secret, generate_master_key
from sla_punk.evidence import verify_evidence_chain
from sla_punk.monitor import (
    AutomaticSlaMonitor,
    evaluate_probe_against_sla_targets,
    select_routine_and_escalation_probes,
)
from sla_punk.probes import ProbeResult
from sla_punk.schema import validate_contract_dict, validate_contract_yaml
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


class _FakeProbe:
    def __init__(self, name: str, handler) -> None:
        self.name = name
        self._handler = handler
        self.call_count = 0

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        self.call_count += 1
        return self._handler(target, source_binding, options)


def test_auto_selects_tools_from_service_category_and_splits_stage1_vs_stage2(
    project_root: Path,
) -> None:
    # 1. Circuit with default probes -> Stage 1 runs fast `icmp` + `tcp`; Stage 2 reserves `mtr` for anomalies!
    att = validate_contract_yaml(
        project_root / "templates/providers/isp/att_dedicated_internet.yaml"
    )
    routine, escalation = select_routine_and_escalation_probes(att)
    assert routine == ["icmp", "tcp"]
    assert escalation == ["mtr"]

    # 2. API / Website contract where Steve left `lightweight_probes: []` empty -> auto-derives HTTP/DNS/TLS + feed!
    auto_api = validate_contract_dict(
        {
            "name": "Vendor Billing API",
            "service_category": "api_provider",
            "provider": "Acme SaaS",
            "sla_tier_mode": "best_effort",
            "service_identifier": "API-AUTO-1",
            "probe_config": {
                "target": "https://api.acme.example/health",
                "lightweight_probes": [],
                "http_config": {"status_page_feed_url": "https://status.acme.example/history.atom"},
            },
        }
    )
    api_routine, api_escalation = select_routine_and_escalation_probes(auto_api)
    assert api_routine == ["http_endpoint", "dns_check", "tls_check"]
    assert api_escalation == ["status_page_feed"]


def test_soft_sla_degradation_triggers_breach_even_when_ping_returns_zero_loss(
    project_root: Path,
) -> None:
    # AT&T ADI guarantees max_latency_ms=37, max_packet_loss_pct=0.05, max_jitter_ms=1
    att = validate_contract_yaml(
        project_root / "templates/providers/isp/att_dedicated_internet.yaml"
    )
    degraded_ping = ProbeResult(
        probe_type="icmp",
        timestamp_utc=datetime(2026, 12, 27, 20, 0, tzinfo=UTC),
        succeeded=True,
        latency_ms=92.5,
        jitter_ms=4.1,
        packet_loss_pct=0.0,
        raw_output="4 transmitted, 4 received, 0% loss, rtt avg 92.5ms",
    )
    passed, reasons = evaluate_probe_against_sla_targets(degraded_ping, att)
    assert passed is False
    assert any("92.5" in r and "37" in r for r in reasons)
    assert any("4.1" in r for r in reasons)


async def test_two_stage_monitor_escalates_mtr_on_degradation_opens_incident_emails_and_auto_resolves(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db = SqliteStorageEngine(tmp_path / "auto_mon.db")
    db.init_schema()
    master_key = generate_master_key()

    # Configure M365 Graph relay in DB to verify automatic email dispatch on breach!
    sent_graph_subjects: list[str] = []

    def mock_graph_handler(req: httpx.Request) -> httpx.Response:
        if "oauth2/v2.0/token" in str(req.url):
            return httpx.Response(200, json={"access_token": "tok-auto-1"})
        import json

        payload = json.loads(req.content.decode("utf-8"))
        sent_graph_subjects.append(payload["message"]["subject"])
        return httpx.Response(202)

    db.save_mail_relay_config(
        transport="m365_graph",
        config_dict={
            "tenant_id": "t-1",
            "client_id": "c-1",
            "from_mailbox": "alerts@punkcorp.org",
        },
        encrypted_secret=encrypt_secret("sec-1", master_key),
    )

    att = validate_contract_yaml(
        project_root / "templates/providers/isp/att_dedicated_internet.yaml"
    )
    att.service_identifier = "ADI-AUTO-99"
    db.upsert_contract(att)

    # Simulate probe states across ticks: healthy -> 3 degraded latency ticks -> 3 healthy recovery ticks
    current_latency = 14.0

    icmp_fake = _FakeProbe(
        "icmp",
        lambda target, nic, opts: ProbeResult(
            probe_type="icmp",
            timestamp_utc=datetime.now(UTC),
            succeeded=True,  # Note: local canary 192.168.1.1 also uses `icmp` and succeeds!
            latency_ms=1.0 if target == "192.168.1.1" else current_latency,
            jitter_ms=0.3,
            packet_loss_pct=0.0,
            raw_output=f"PING {target}: avg={current_latency}ms",
        ),
    )
    tcp_fake = _FakeProbe(
        "tcp",
        lambda target, nic, opts: ProbeResult(
            probe_type="tcp",
            timestamp_utc=datetime.now(UTC),
            succeeded=True,
            latency_ms=12.0,
            packet_loss_pct=0.0,
            raw_output="TCP 443 OK",
        ),
    )
    mtr_fake = _FakeProbe(
        "mtr",
        lambda target, nic, opts: ProbeResult(
            probe_type="mtr",
            timestamp_utc=datetime.now(UTC),
            succeeded=True,
            latency_ms=current_latency,
            packet_loss_pct=0.0,
            raw_output='{"report":{"hubs":[{"host":"12.122.1.1","Avg":88.4}]}}',
        ),
    )
    fake_plugins = {"icmp": icmp_fake, "tcp": tcp_fake, "mtr": mtr_fake}

    monitor = AutomaticSlaMonitor(
        storage=db,
        master_key=master_key,
        probe_resolver=lambda name: fake_plugins[name],
        http_transport=httpx.MockTransport(mock_graph_handler),
    )

    t0 = datetime(2026, 12, 27, 20, 0, tzinfo=UTC)
    db.record_heartbeat(t0)

    # Tick 0: Healthy (14ms < 37ms SLA) -> MTR MUST NOT run on healthy ticks!
    await monitor.run_service_cycle(att, now_utc=t0)
    assert mtr_fake.call_count == 0
    assert db.list_incidents() == []

    # Ticks 1, 2, 3: Latency spikes to 88.4ms (> 37ms SLA)!
    current_latency = 88.4
    await monitor.run_service_cycle(att, now_utc=t0 + timedelta(minutes=3))
    assert mtr_fake.call_count == 1  # Stage 2 MTR fired immediately on anomaly #1!
    assert db.list_incidents() == []  # Still waiting for 3 consecutive failures

    await monitor.run_service_cycle(att, now_utc=t0 + timedelta(minutes=6))
    assert db.list_incidents() == []

    await monitor.run_service_cycle(att, now_utc=t0 + timedelta(minutes=9))
    # 3rd consecutive degraded tick -> Incident opened, SHA-256 evidence frozen, Help Desk + CBO emailed!
    incidents = db.list_incidents()
    assert len(incidents) == 1
    inc_id = incidents[0]["incident_id"]
    assert incidents[0]["resolved_at_utc"] is None

    bundles = db.list_evidence_bundles(inc_id)
    assert len(bundles) >= 1
    assert verify_evidence_chain(bundles) is True
    assert any("12.122.1.1" in log for b in bundles for log in b.raw_logs)
    assert len(sent_graph_subjects) == 2  # Help Desk + CBO emails sent automatically!

    # Ticks 4, 5, 6: Latency returns to normal (14ms) -> auto-resolves on 3rd healthy tick!
    current_latency = 14.0
    await monitor.run_service_cycle(att, now_utc=t0 + timedelta(minutes=12))
    await monitor.run_service_cycle(att, now_utc=t0 + timedelta(minutes=15))
    assert db.get_incident(inc_id)["resolved_at_utc"] is None

    await monitor.run_service_cycle(att, now_utc=t0 + timedelta(minutes=18))
    resolved_row = db.get_incident(inc_id)
    assert resolved_row is not None
    assert resolved_row["resolved_at_utc"] == (t0 + timedelta(minutes=18)).isoformat()


async def test_local_gateway_canary_failure_prevents_false_carrier_incident(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db = SqliteStorageEngine(tmp_path / "canary_block.db")
    db.init_schema()
    att = validate_contract_yaml(
        project_root / "templates/providers/isp/att_dedicated_internet.yaml"
    )
    att.service_identifier = "ADI-LAN-DOWN"
    att.probe_config.local_gateway_canary = "192.168.1.1"
    db.upsert_contract(att)

    # Both WAN target (8.8.8.8) AND local LAN gateway canary (192.168.1.1) fail!
    dead_probe = _FakeProbe(
        "icmp",
        lambda target, nic, opts: ProbeResult(
            probe_type="icmp",
            timestamp_utc=datetime.now(UTC),
            succeeded=False,
            packet_loss_pct=100.0,
            raw_output=f"PING {target}: 100% packet loss",
        ),
    )
    monitor = AutomaticSlaMonitor(
        storage=db,
        master_key=generate_master_key(),
        probe_resolver=lambda name: dead_probe,
    )
    t0 = datetime(2026, 12, 27, 20, 0, tzinfo=UTC)
    db.record_heartbeat(t0)

    for i in range(4):
        outcome = await monitor.run_service_cycle(att, now_utc=t0 + timedelta(minutes=i * 3))
        assert outcome == "local_fault_suspected"

    # Zero false carrier SLA breach incidents opened!
    assert db.list_incidents() == []


async def test_dashboard_background_worker_automatically_probes_live_target_and_renders_up_badge(
    project_root: Path,
    tmp_path: Path,
) -> None:
    import asyncio
    import time

    async def _echo_close(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(_echo_close, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    db_path = tmp_path / "dash_live.db"
    db = SqliteStorageEngine(db_path)
    db.init_schema()
    local_man = validate_contract_dict(
        {
            "name": "Live Monitored Private MAN",
            "service_category": "private_circuit",
            "provider": "Internal Fiber",
            "sla_tier_mode": "best_effort",
            "service_identifier": "MAN-AUTO-LIVE-1",
            "probe_config": {
                "target": f"127.0.0.1:{port}",
                "lightweight_probes": ["tcp"],
            },
        }
    )
    db.upsert_contract(local_man)

    app = create_app(
        db_path=db_path,
        templates_root=project_root / "templates",
        enable_background_monitor=True,
        background_poll_tick_sec=0.2,
    )

    def _check_web() -> str:
        with TestClient(app) as client:
            for _ in range(15):
                resp = client.get("/")
                if ">UP<" in resp.text:
                    return resp.text
                time.sleep(0.05)
            return client.get("/").text

    try:
        html_body = await asyncio.to_thread(_check_web)
    finally:
        server.close()
        await server.wait_closed()

    assert "Auto-Monitor: ACTIVE" in html_body
    assert ">UP<" in html_body
    assert "ms" in html_body
