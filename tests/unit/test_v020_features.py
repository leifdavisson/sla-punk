# SPDX-License-Identifier: AGPL-3.0-or-later
"""TDD unit & integration tests for SLA PUNK v0.2.0 features:

1. PostgreSQL 19 storage adapter (`PostgresStorageEngine` & `create_storage_engine`)
2. Persistent Maintenance Windows + RFC 5545 `.ics` calendar ingestion + CLI `sla-punk maintenance`
3. Scheduled daily 90-day metric rollup task in `AutomaticSlaMonitor` + `sla-punk maintenance prune`
4. Encrypted Webhook Targets (Slack, Teams, PagerDuty, LibreNMS, Uptime Kuma) + auto-dispatch on breach/resolve
5. Healthy Bookend probes (pre-outage + post-recovery) in SHA-256 arbitration evidence chain
6. First-boot Break-Glass password rotation (`require_password_rotation_on_first_boot`)
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Self

import httpx
from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import (
    UserRole,
    generate_master_key,
    hash_break_glass_password,
)
from sla_punk.cli import run_cli
from sla_punk.evidence import verify_evidence_chain
from sla_punk.exporters import WebhookTargetType, build_webhook_payload
from sla_punk.incidents import IncidentRecord
from sla_punk.monitor import AutomaticSlaMonitor
from sla_punk.probes import ProbeResult
from sla_punk.scheduler import parse_ics_maintenance_windows
from sla_punk.schema import validate_contract_yaml
from sla_punk.security import SessionTokenManager
from sla_punk.storage import (
    PostgresStorageEngine,
    SqliteStorageEngine,
    create_storage_engine,
)
from sla_punk.webapp import create_app


def test_postgres_storage_engine_ddl_append_only_triggers_and_factory_routing(
    project_root: Path,
    tmp_path: Path,
) -> None:
    # 1. Factory routes empty/sqlite paths to SqliteStorageEngine and postgres URLs to PostgresStorageEngine
    sqlite_eng = create_storage_engine(db_path=tmp_path / "local.db", database_url=None)
    assert isinstance(sqlite_eng, SqliteStorageEngine)

    executed_sql: list[tuple[str, tuple[Any, ...] | None]] = []

    class FakePgCursor:
        def __init__(self) -> None:
            self.rowcount = 1
            self._rows: list[dict[str, Any]] = []

        def execute(self, query: str, params: tuple[Any, ...] | None = None) -> FakePgCursor:
            executed_sql.append((query, params))
            if (
                "SELECT chain_sha256 FROM arbitration_evidence" in query
                or "SELECT contract_json FROM monitored_services" in query
            ):
                self._rows = []
            return self

        def fetchone(self) -> dict[str, Any] | None:
            return self._rows[0] if self._rows else None

        def fetchall(self) -> list[dict[str, Any]]:
            return list(self._rows)

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            pass

    class FakePgConn:
        def cursor(self) -> FakePgCursor:
            return FakePgCursor()

        def commit(self) -> None:
            pass

        def close(self) -> None:
            pass

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            pass

    pg_eng = create_storage_engine(
        db_path=tmp_path / "unused.db",
        database_url="postgresql+psycopg://slapunk:secret@db:5432/slapunk",
        pg_connector=lambda dsn: FakePgConn(),
    )
    assert isinstance(pg_eng, PostgresStorageEngine)
    assert pg_eng.dsn == "postgresql://slapunk:secret@db:5432/slapunk"

    pg_eng.init_schema()
    ddl_blob = "\n".join(q for q, _ in executed_sql)
    # Must define PostgreSQL PL/pgSQL append-only trigger function protecting both evidence & claim audit tables
    assert "LANGUAGE plpgsql" in ddl_blob
    assert "trg_arbitration_evidence_append_only" in ddl_blob
    assert "trg_incident_audit_log_append_only" in ddl_blob
    assert "CREATE TABLE IF NOT EXISTS maintenance_windows" in ddl_blob
    assert "CREATE TABLE IF NOT EXISTS webhook_targets" in ddl_blob

    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    )
    contract.service_identifier = "EDI-PG-01"
    pg_eng.upsert_contract(contract)
    assert any("ON CONFLICT (service_identifier) DO UPDATE" in q for q, _ in executed_sql)


def test_rfc5545_ics_maintenance_parser_and_persistent_storage_cli_and_monitor(
    project_root: Path,
    tmp_path: Path,
) -> None:
    sample_ics = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Comcast Enterprise//NOC Maintenance//EN
BEGIN:VEVENT
UID:maint-9988@comcast.example
DTSTART:20261229T060000Z
DTEND:20261229T080000Z
SUMMARY:Planned Metro Fiber Splice
  Maintenance Window (CHG-44110)
END:VEVENT
BEGIN:VEVENT
UID:maint-9989@comcast.example
DTSTART:20261230T020000Z
DTEND:20261230T040000Z
SUMMARY:Core Router Upgrade
END:VEVENT
END:VCALENDAR
"""
    windows = parse_ics_maintenance_windows(sample_ics, default_service_id="EDI-MAINT-1")
    assert len(windows) == 2
    assert windows[0].service_id == "EDI-MAINT-1"
    assert windows[0].start_utc == datetime(2026, 12, 29, 6, 0, tzinfo=UTC)
    assert windows[0].end_utc == datetime(2026, 12, 29, 8, 0, tzinfo=UTC)
    assert "CHG-44110" in windows[0].reason

    # CLI `sla-punk maintenance import-ics`, `add`, `list`, `delete`, and `prune`
    db_path = tmp_path / "maint.db"
    ics_file = tmp_path / "carrier_maint.ics"
    ics_file.write_text(sample_ics, encoding="utf-8")

    assert (
        run_cli(
            [
                "maintenance",
                "import-ics",
                "--file",
                str(ics_file),
                "--service-id",
                "EDI-MAINT-1",
                "--db",
                str(db_path),
            ]
        )
        == 0
    )
    assert (
        run_cli(
            [
                "maintenance",
                "add",
                "--service-id",
                "*",
                "--start",
                "2026-12-31T01:00:00Z",
                "--end",
                "2026-12-31T03:00:00Z",
                "--reason",
                "Global Firewall Failover Test",
                "--db",
                str(db_path),
            ]
        )
        == 0
    )
    assert run_cli(["maintenance", "list", "--db", str(db_path)]) == 0

    db = SqliteStorageEngine(db_path)
    stored_wins = db.list_maintenance_windows()
    assert len(stored_wins) == 3

    # Delete one window via CLI
    first_id = stored_wins[0]["window_id"]
    assert run_cli(["maintenance", "delete", "--window-id", first_id, "--db", str(db_path)]) == 0
    assert len(db.list_maintenance_windows()) == 2

    # CLI `sla-punk maintenance prune --retention-days 90` rolls up old raw pings cleanly
    old_ts = datetime(2026, 8, 1, 12, 15, tzinfo=UTC)
    db.record_probe_result(
        "EDI-MAINT-1",
        ProbeResult(probe_type="icmp", timestamp_utc=old_ts, succeeded=True, latency_ms=11.0, raw_output="ok"),
    )
    assert run_cli(["maintenance", "prune", "--retention-days", "90", "--db", str(db_path)]) == 0
    assert db.get_recent_probe_results("EDI-MAINT-1") == []
    assert len(db.list_hourly_rollups("EDI-MAINT-1")) == 1


async def test_healthy_bookends_encrypted_webhooks_uptime_kuma_and_db_maintenance_suppression(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db = SqliteStorageEngine(tmp_path / "v020_mon.db")
    db.init_schema()
    key = generate_master_key()

    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/verizon_internet_dedicated.yaml"
    )
    contract.service_identifier = "VZ-BOOKEND-1"
    contract.probe_config.target = "198.51.100.55"
    contract.probe_config.local_gateway_canary = None
    contract.probe_config.breach_consecutive_failures = 2
    contract.probe_config.lightweight_probes = ["icmp"]
    db.upsert_contract(contract)

    # 1. Save two encrypted webhook targets: Slack + Uptime Kuma Push Monitor
    wh_slack_id = db.save_webhook_target(
        name="NOC Slack Channel",
        target_type=WebhookTargetType.SLACK.value,
        encrypted_url=db.encrypt_value("https://hooks.slack.example/services/T00/B00/SECRET", key),
        encrypted_routing_key=None,
    )
    wh_kuma_id = db.save_webhook_target(
        name="Uptime Kuma WAN Status Push",
        target_type=WebhookTargetType.UPTIME_KUMA.value,
        encrypted_url=db.encrypt_value("https://kuma.example/api/push/TOKEN123", key),
        encrypted_routing_key=None,
    )
    assert wh_slack_id != wh_kuma_id

    # Verify Uptime Kuma payload builder supports both breach ("down") and recovery ("up")
    fake_inc = IncidentRecord(
        incident_id="INC-KUMA-1",
        service_id="VZ-BOOKEND-1",
        started_at_utc=datetime(2026, 12, 28, 10, 0, tzinfo=UTC),
        last_failure_utc=datetime(2026, 12, 28, 10, 15, tzinfo=UTC),
    )
    kuma_down = build_webhook_payload(WebhookTargetType.UPTIME_KUMA, contract, fake_inc, "$150.00")
    assert kuma_down["status"] == "down"

    # 2. Persist a maintenance window in DB -> monitor dynamically skips during that window!
    t_maint = datetime(2026, 12, 28, 4, 0, tzinfo=UTC)
    db.add_maintenance_window(
        service_identifier="VZ-BOOKEND-1",
        start_utc=t_maint - timedelta(minutes=15),
        end_utc=t_maint + timedelta(minutes=45),
        reason="Planned Verizon Pop Maintenance",
    )

    probe_plan = [True, False, False, True, True, True]
    dispatched_webhooks: list[tuple[str, str]] = []

    class SequenceProbe:
        name = "icmp"

        async def execute(self, target: str, source_binding: str | None = None, **opts: Any) -> ProbeResult:
            ok = probe_plan.pop(0)
            return ProbeResult(
                probe_type="icmp",
                timestamp_utc=datetime.now(UTC),
                succeeded=ok,
                latency_ms=12.4 if ok else None,
                packet_loss_pct=0.0 if ok else 100.0,
                executed_command=f"ping -n -c 4 -W 2 {target}",
                raw_output="4 received, 0% packet loss, avg=12.4ms" if ok else "0 received, 100% packet loss",
            )

    def _mock_http(req: httpx.Request) -> httpx.Response:
        dispatched_webhooks.append((req.method, str(req.url)))
        return httpx.Response(200, json={"ok": True})

    mon = AutomaticSlaMonitor(
        storage=db,
        master_key=key,
        probe_resolver=lambda _: SequenceProbe(),
        http_transport=httpx.MockTransport(_mock_http),
    )

    # Tick during persisted DB maintenance window -> skipped without consuming probe_plan!
    assert await mon.run_service_cycle(contract, now_utc=t_maint) == "maintenance_skipped"
    assert len(probe_plan) == 6

    # Outside maintenance:
    # Tick 1 (10:00): Healthy -> cached as Pre-Outage Healthy Bookend!
    t0 = datetime(2026, 12, 28, 10, 0, tzinfo=UTC)
    assert await mon.run_service_cycle(contract, now_utc=t0) == "healthy"
    # Tick 2 (10:05): Failure #1 -> staging
    assert await mon.run_service_cycle(contract, now_utc=t0 + timedelta(minutes=5)) == "anomaly_staging"
    # Tick 3 (10:10): Failure #2 -> opens Incident, freezes Pre-Outage Bookend + 2 failures, fires webhooks!
    assert await mon.run_service_cycle(contract, now_utc=t0 + timedelta(minutes=10)) == "incident_open"
    assert len(dispatched_webhooks) == 2

    # Ticks 4, 5, 6 (10:15, 10:20, 10:25): 3 consecutive healthy probes -> resolves Incident, freezes Post-Recovery Bookend, fires recovery webhooks!
    assert await mon.run_service_cycle(contract, now_utc=t0 + timedelta(minutes=15)) == "incident_open"
    assert await mon.run_service_cycle(contract, now_utc=t0 + timedelta(minutes=20)) == "incident_open"
    assert await mon.run_service_cycle(contract, now_utc=t0 + timedelta(minutes=25)) == "incident_resolved"
    assert len(dispatched_webhooks) == 4

    inc_id = db.list_incidents()[0]["incident_id"]
    bundles = db.list_evidence_bundles(inc_id)
    assert len(bundles) == 2  # Breach bundle (with pre-outage bookend) + Recovery bookend bundle
    assert verify_evidence_chain(bundles) is True
    combined_first = "\n".join(bundles[0].raw_logs)
    combined_second = "\n".join(bundles[1].raw_logs)
    assert "Pre-Outage Healthy Bookend" in combined_first
    assert "Post-Outage Recovery Bookend" in combined_second


def test_webui_maintenance_webhooks_and_first_boot_breakglass_password_rotation(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "webui_v020.db"
    key = generate_master_key()
    initial_pw = "Initial-Env-Bootstrap-1!"
    rotated_pw = "Rotated-Hardware-Vault-2!"

    app = create_app(
        db_path=db_path,
        templates_root=project_root / "templates",
        contracts_out_dir=tmp_path / "contracts",
        master_key=key,
        enforce_auth=True,
        break_glass_username="admin",
        break_glass_password_hash=hash_break_glass_password(initial_pw),
    )
    client = TestClient(app)

    # 1. Login via initial Break-Glass password -> Dashboard warns that first-boot password rotation is required!
    login_resp = client.post(
        "/auth/break-glass",
        data={"username": "admin", "password": initial_pw},
        follow_redirects=True,
    )
    assert login_resp.status_code == 200
    assert "Rotate Break-Glass Password" in login_resp.text

    # 2. Rotate Break-Glass password via /admin/security/rotate-break-glass -> old password rejected, new works, warning clears!
    rot_resp = client.post(
        "/admin/security/rotate-break-glass",
        data={"current_password": initial_pw, "new_password": rotated_pw},
        follow_redirects=True,
    )
    assert rot_resp.status_code == 200
    assert "Rotate Break-Glass Password" not in rot_resp.text

    client.get("/auth/logout")
    old_try = client.post("/auth/break-glass", data={"username": "admin", "password": initial_pw})
    assert old_try.status_code == 401
    new_try = client.post(
        "/auth/break-glass",
        data={"username": "admin", "password": rotated_pw},
        follow_redirects=True,
    )
    assert new_try.status_code == 200

    # 3. Create Maintenance Window & import .ics via /admin/maintenance
    m_page = client.get("/admin/maintenance")
    assert m_page.status_code == 200
    add_m = client.post(
        "/admin/maintenance/add",
        data={
            "service_identifier": "*",
            "start_utc": "2026-12-30T01:00:00Z",
            "end_utc": "2026-12-30T03:00:00Z",
            "reason": "ISP Fiber Splice",
        },
        follow_redirects=True,
    )
    assert add_m.status_code == 200
    assert "ISP Fiber Splice" in add_m.text

    # 4. Add encrypted Webhook Target via /admin/webhooks (secret URL must never leak back in HTML!)
    w_page = client.get("/admin/webhooks")
    assert w_page.status_code == 200
    add_w = client.post(
        "/admin/webhooks/add",
        data={
            "name": "NOC Uptime Kuma Mirror",
            "target_type": "uptime_kuma",
            "url": "https://kuma.internal/api/push/SUPER-SECRET-PUSH-TOKEN",
            "routing_key": "",
        },
        follow_redirects=True,
    )
    assert add_w.status_code == 200
    assert "NOC Uptime Kuma Mirror" in add_w.text
    assert "SUPER-SECRET-PUSH-TOKEN" not in add_w.text

    # Help Desk is blocked (403) from /admin/maintenance and /admin/webhooks
    hd_client = TestClient(app)
    hd_client.cookies.set("slapunk_session", SessionTokenManager(key).issue_token("hd@org", UserRole.HELPDESK))
    assert hd_client.get("/admin/maintenance").status_code == 403
    assert hd_client.get("/admin/webhooks").status_code == 403
