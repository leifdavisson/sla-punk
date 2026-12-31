# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression suite preventing recurrence of all Vibe-Code Sanity Check findings."""

from __future__ import annotations

import asyncio
import os
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sla_punk import auth_and_mail
from sla_punk.auth_and_mail import (
    decrypt_secret,
    generate_master_key,
    hash_break_glass_password,
    load_dotenv_file,
    resolve_or_persist_master_key,
    validate_break_glass_hash,
    validate_master_key,
)
from sla_punk.cli import run_cli
from sla_punk.incidents import compute_claim_deadlines
from sla_punk.monitor import AutomaticSlaMonitor
from sla_punk.probes import (
    IcmpPingProbe,
    Iperf3BandwidthProbe,
    MtrPathProbe,
    ProbeResult,
    TcpConnectProbe,
    UdpDataPlaneProbe,
    _extract_host_from_target,
    build_iperf3_command,
    build_ping_command,
    check_probe_binaries_preflight,
    parse_ping_output,
    parse_target_host_and_port,
)
from sla_punk.scheduler import compute_staggered_offsets
from sla_punk.schema import (
    CreditRules,
    resolve_bundled_path,
    validate_contract_dict,
    validate_contract_yaml,
)
from sla_punk.setup_wizard import SsoProviderType
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


def test_dotenv_loader_handles_crlf_export_quotes_inline_comments_and_cli_env_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    valid_key = generate_master_key()
    custom_db = tmp_path / "from_dotenv" / "env_loaded.sqlite3"
    dotenv_file = tmp_path / "custom.env"
    dotenv_file.write_bytes(
        (
            "# Windows CRLF .env test\r\n"
            f"export SLA_PUNK_MASTER_KEY = {valid_key}   # trailing comment\r\n"
            'SLA_PUNK_AGENT_SHARED_KEY="hash#inside#doublequotes"\r\n'
            "SLA_PUNK_ITSM_WEBHOOK_KEY='hash#inside#singlequotes'\r\n"
            f"SLA_PUNK_DB_PATH={custom_db}\r\n"
        ).encode()
    )

    for var in (
        "SLA_PUNK_MASTER_KEY",
        "SLA_PUNK_AGENT_SHARED_KEY",
        "SLA_PUNK_ITSM_WEBHOOK_KEY",
        "SLA_PUNK_DB_PATH",
    ):
        monkeypatch.delenv(var, raising=False)

    # Pre-existing shell variable is preserved when override=False
    monkeypatch.setenv("PREEXISTING_VAR", "from_shell")
    dotenv_file_2 = tmp_path / "override_check.env"
    dotenv_file_2.write_text("PREEXISTING_VAR=from_file\n", encoding="utf-8")
    load_dotenv_file(dotenv_file_2, override=False)
    assert os.environ["PREEXISTING_VAR"] == "from_shell"

    # CLI `--env-file` loads CRLF .env and routes DB operations to SLA_PUNK_DB_PATH even from another CWD
    other_cwd = tmp_path / "empty_cwd"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)

    rc = run_cli(["--env-file", str(dotenv_file), "maintenance", "list"])
    assert rc == 0
    assert os.environ["SLA_PUNK_MASTER_KEY"] == valid_key
    assert os.environ["SLA_PUNK_AGENT_SHARED_KEY"] == "hash#inside#doublequotes"
    assert os.environ["SLA_PUNK_ITSM_WEBHOOK_KEY"] == "hash#inside#singlequotes"
    assert custom_db.is_file()


def test_fail_fast_on_placeholder_keys_auth_lockout_and_persistent_local_sqlite_key(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("SLA_PUNK_MASTER_KEY", raising=False)
    monkeypatch.delenv("SLA_PUNK_BREAKGLASS_PASSWORD_HASH", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)

    # 1. `.env.example` placeholder strings MUST fail fast at validation/startup
    with pytest.raises(ValueError, match="sla-punk init-key"):
        validate_master_key("generate-with-sla-punk-init-key")

    with pytest.raises(ValueError, match="sla-punk hash-password"):
        validate_break_glass_hash("generate-with-sla-punk-hash-password")

    with pytest.raises(ValueError, match="sla-punk init-key"):
        create_app(
            db_path=tmp_path / "bad_key.db",
            templates_root=project_root / "templates",
            master_key="generate-with-sla-punk-init-key",
        )

    with pytest.raises(ValueError, match="sla-punk hash-password"):
        create_app(
            db_path=tmp_path / "bad_hash.db",
            templates_root=project_root / "templates",
            master_key=generate_master_key(),
            break_glass_password_hash="generate-with-sla-punk-hash-password",
        )

    # 2. `enforce_auth=True` without SLA_PUNK_MASTER_KEY MUST fail fast
    with pytest.raises(ValueError, match="SLA_PUNK_MASTER_KEY"):
        create_app(
            db_path=tmp_path / "unkeyed_auth.db",
            templates_root=project_root / "templates",
            enforce_auth=True,
        )

    # 3. `sla-punk daemon start --enforce-auth` with valid master key but zero login paths (no BG hash & no SSO)
    # MUST fail fast with exit code 1 instead of booting into an unrecoverable Web UI lockout
    monkeypatch.setenv("SLA_PUNK_MASTER_KEY", generate_master_key())
    rc_lockout = run_cli(
        [
            "daemon",
            "start",
            "--enforce-auth",
            "--db",
            str(tmp_path / "lockout.db"),
        ]
    )
    assert rc_lockout == 1
    assert "Cannot start daemon with --enforce-auth" in capsys.readouterr().err

    # 4. Local SQLite mode without SLA_PUNK_MASTER_KEY persists `<db_dir>/.slapunk_master.key`
    # so `sla-punk setup-sso` secrets remain decryptable across subsequent `create_app()` restarts!
    monkeypatch.delenv("SLA_PUNK_MASTER_KEY", raising=False)
    shared_db = tmp_path / "local_dev" / "slapunk.sqlite3"
    rc_sso = run_cli(
        [
            "setup-sso",
            "--provider",
            "google_workspace",
            "--tenant",
            "dev.example.org",
            "--client-id",
            "cid-123",
            "--client-secret",
            "persistent-dev-secret",
            "--no-auto-sla",
            "--db",
            str(shared_db),
        ]
    )
    assert rc_sso == 0
    key_second_load = resolve_or_persist_master_key(db_path=shared_db, require_explicit=False)
    sso_row = SqliteStorageEngine(shared_db).get_sso_connector("google_workspace")
    assert sso_row is not None
    assert decrypt_secret(sso_row["encrypted_client_secret"], key_second_load) == "persistent-dev-secret"


async def test_isp_presets_do_not_hardcode_192_168_1_1_canary_or_dead_tcp_443_targets(
    project_root: Path,
    tmp_path: Path,
) -> None:
    isp_dir = project_root / "templates/providers/isp"
    isp_files = sorted(isp_dir.glob("*.yaml"))
    assert len(isp_files) == 12

    for preset in isp_files:
        contract = validate_contract_yaml(preset)
        assert contract.probe_config.local_gateway_canary != "192.168.1.1", (
            f"{preset.name} still hardcodes residential test-box canary 192.168.1.1!"
        )

    # Lumen DIA (`4.2.2.2:53`) resolves host `4.2.2.2` for ping/mtr and port `53` for TCP
    lumen = validate_contract_yaml(isp_dir / "lumen_dia_gold.yaml")
    assert lumen.probe_config.target == "4.2.2.2:53"
    assert _extract_host_from_target(lumen.probe_config.target) == "4.2.2.2"
    assert parse_target_host_and_port(lumen.probe_config.target, default_port=443) == ("4.2.2.2", 53)

    # Cogent (`38.0.0.1`) & 21Vianet ExpressRoute (`10.100.0.1`) do not probe TCP 443 on router IPs
    cogent = validate_contract_yaml(isp_dir / "cogent_onnet_dia.yaml")
    er_cn = validate_contract_yaml(isp_dir / "azure_expressroute_21vianet.yaml")
    assert "tcp" not in cogent.probe_config.lightweight_probes
    assert "tcp" not in er_cn.probe_config.lightweight_probes

    # Out-of-the-box Comcast EDI preset opens a genuine incident on outage (not suppressed by 192.168.1.1!)
    db = SqliteStorageEngine(tmp_path / "comcast_live.db")
    db.init_schema()
    comcast = validate_contract_yaml(isp_dir / "comcast_enterprise_edi.yaml")
    comcast.service_identifier = "EDI-ENTERPRISE-10NET"
    comcast.probe_config.breach_consecutive_failures = 1
    comcast.probe_config.lightweight_probes = ["icmp"]
    db.upsert_contract(comcast)

    class DownProbe:
        name = "icmp"

        async def execute(self, target: str, source_binding: str | None = None, **opts: Any) -> ProbeResult:
            return ProbeResult("icmp", datetime.now(UTC), False, packet_loss_pct=100.0, raw_output="100% loss")

    mon = AutomaticSlaMonitor(
        storage=db,
        master_key=generate_master_key(),
        probe_resolver=lambda _: DownProbe(),
        auto_detect_gateway_canary=False,
    )
    outcome = await mon.run_service_cycle(comcast, now_utc=datetime(2026, 12, 31, 12, 0, tzinfo=UTC))
    assert outcome == "incident_open"
    assert len(db.list_incidents()) == 1


def test_placeholder_targets_stay_in_draft_mode_and_from_preset_substitutes_sso_tenants(
    project_root: Path,
    tmp_path: Path,
) -> None:
    # Placeholder presets MUST NOT be marked `is_probe_ready` until customized
    for rel in (
        "cloud_saas/google_cloud_compute.yaml",
        "cloud_saas/microsoft_azure_iaas.yaml",
        "cloud_saas/azure_21vianet_vms_iaas.yaml",
        "sso_identity/microsoft_entra_id.yaml",
        "sso_identity/okta_auth0_enterprise.yaml",
        "websites_and_apis/cloudflare_enterprise_cdn_waf.yaml",
        "websites_and_apis/fastly_edge_cloud_cdn.yaml",
        "websites_and_apis/generic_website_or_rest_api.yaml",
    ):
        c = validate_contract_yaml(project_root / "templates/providers" / rel)
        assert c.probe_config.is_probe_ready is False, f"Unedited placeholder preset {rel} should stay in DRAFT"
        assert compute_staggered_offsets([c]) == []

    # Loading Entra ID or Okta preset via Web UI with a real tenant/org substitutes the target URL automatically
    db_path = tmp_path / "preset_sub.db"
    app = create_app(db_path=db_path, templates_root=project_root / "templates", master_key=generate_master_key())
    client = TestClient(app)

    r1 = client.post(
        "/contracts/from-preset",
        data={
            "preset_relpath": "sso_identity/microsoft_entra_id.yaml",
            "service_identifier": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        },
        follow_redirects=False,
    )
    assert r1.status_code == 303
    r2 = client.post(
        "/contracts/from-preset",
        data={
            "preset_relpath": "sso_identity/okta_auth0_enterprise.yaml",
            "service_identifier": "punkcorp",
        },
        follow_redirects=False,
    )
    assert r2.status_code == 303

    db = SqliteStorageEngine(db_path)
    entra_loaded = db.get_contract("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    okta_loaded = db.get_contract("punkcorp")
    assert entra_loaded is not None and entra_loaded.probe_config.is_probe_ready is True
    assert "${ENTRA_TENANT_ID}" not in (entra_loaded.probe_config.target or "")
    assert okta_loaded is not None and okta_loaded.probe_config.is_probe_ready is True
    assert okta_loaded.probe_config.target == "https://punkcorp.okta.com/.well-known/openid-configuration"


async def test_missing_probe_binaries_and_monitor_loop_exceptions_do_not_kill_daemon(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Missing system binaries (`FileNotFoundError`) return failed ProbeResult instead of raising uncaught OSError
    async def _raise_enoent(*args: Any, **kwargs: Any) -> Any:
        raise FileNotFoundError(2, "No such file or directory", str(args[0]) if args else "bin")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _raise_enoent)
    for probe in (IcmpPingProbe(), MtrPathProbe(), Iperf3BandwidthProbe()):
        res = await probe.execute("8.8.8.8")
        assert res.succeeded is False
        assert res.packet_loss_pct == 100.0
        assert "No such file or directory" in res.raw_output

    # Pre-flight binary check reports missing binaries when PATH is empty
    comcast = validate_contract_yaml(project_root / "templates/providers/isp/comcast_enterprise_edi.yaml")
    comcast.service_identifier = "EDI-PREFLIGHT"
    monkeypatch.setenv("PATH", str(tmp_path / "nonexistent_bin_dir"))
    preflight_warnings = check_probe_binaries_preflight([comcast])
    assert any("`ping`" in w for w in preflight_warnings)
    assert any("`mtr`" in w for w in preflight_warnings)

    # 2. If a Stage-2 escalation plugin raises an exception during an outage, Stage-1 breach & evidence STILL record!
    db = SqliteStorageEngine(tmp_path / "resilient.db")
    db.init_schema()
    comcast.probe_config.breach_consecutive_failures = 1
    comcast.probe_config.lightweight_probes = ["icmp", "mtr"]
    db.upsert_contract(comcast)

    class FailingStage1:
        name = "icmp"

        async def execute(self, target: str, source_binding: str | None = None, **opts: Any) -> ProbeResult:
            return ProbeResult("icmp", datetime.now(UTC), False, packet_loss_pct=100.0, raw_output="Stage1 down")

    class ExplodingStage2:
        name = "mtr"

        async def execute(self, target: str, source_binding: str | None = None, **opts: Any) -> ProbeResult:
            raise RuntimeError("Simulated Stage-2 plugin crash")

    mon = AutomaticSlaMonitor(
        storage=db,
        master_key=generate_master_key(),
        probe_resolver=lambda name: ExplodingStage2() if name == "mtr" else FailingStage1(),
        auto_detect_gateway_canary=False,
    )
    cycle_state = await mon.run_service_cycle(comcast, now_utc=datetime(2026, 12, 31, 13, 0, tzinfo=UTC))
    assert cycle_state == "incident_open"
    incs = db.list_incidents()
    assert len(incs) == 1
    bundles = db.list_evidence_bundles(incs[0]["incident_id"])
    assert len(bundles) == 1
    assert "Simulated Stage-2 plugin crash" in "\n".join(bundles[0].raw_logs)

    # 3. `AutomaticSlaMonitor._loop` survives a contract probe throwing an unhandled exception and keeps running!
    good_contract = validate_contract_dict(
        {
            "name": "Healthy Circuit",
            "service_category": "isp_circuit",
            "provider": "Carrier B",
            "sla_tier_mode": "best_effort",
            "service_identifier": "HEALTHY-AFTER-CRASH",
            "probe_config": {"target": "1.1.1.1", "recommended_interval_sec": 60, "lightweight_probes": ["tcp"]},
        }
    )
    bad_contract = validate_contract_dict(
        {
            "name": "Broken Plugin Circuit",
            "service_category": "isp_circuit",
            "provider": "Carrier A",
            "sla_tier_mode": "best_effort",
            "service_identifier": "AAA-CRASH-FIRST",
            "probe_config": {
                "target": "1.1.1.1",
                "recommended_interval_sec": 60,
                "lightweight_probes": ["nonexistent_probe_xyz"],
            },
        }
    )
    loop_db = SqliteStorageEngine(tmp_path / "loop_survives.db")
    loop_db.init_schema()
    loop_db.upsert_contract(bad_contract)
    loop_db.upsert_contract(good_contract)

    ran_healthy = asyncio.Event()

    class OkTcpProbe:
        name = "tcp"

        async def execute(self, target: str, source_binding: str | None = None, **opts: Any) -> ProbeResult:
            ran_healthy.set()
            return ProbeResult("tcp", datetime.now(UTC), True, latency_ms=2.0, packet_loss_pct=0.0, raw_output="OK")

    def _loop_resolver(name: str) -> Any:
        if name == "tcp":
            return OkTcpProbe()
        raise KeyError(f"Unknown plugin {name}")

    loop_mon = AutomaticSlaMonitor(
        storage=loop_db,
        master_key=generate_master_key(),
        probe_resolver=_loop_resolver,
        min_same_interface_gap_sec=0,
        auto_stagger_offsets=False,
    )
    loop_mon.start(poll_tick_sec=0.05)
    try:
        await asyncio.wait_for(ran_healthy.wait(), timeout=2.0)
        assert loop_mon.is_running is True
    finally:
        await loop_mon.stop()


async def test_ipv6_target_parsing_across_tcp_udp_iperf3_ping_and_mtr() -> None:
    assert parse_target_host_and_port("2606:4700:4700::1111", default_port=443) == ("2606:4700:4700::1111", 443)
    assert parse_target_host_and_port("[2606:4700:4700::1111]:8443", default_port=443) == (
        "2606:4700:4700::1111",
        8443,
    )
    assert parse_target_host_and_port("[::1]", default_port=443) == ("::1", 443)
    assert parse_target_host_and_port("https://[2606:4700:4700::1111]:9443/health") == (
        "2606:4700:4700::1111",
        9443,
    )
    assert _extract_host_from_target("[2606:4700:4700::1111]:443") == "2606:4700:4700::1111"
    assert _extract_host_from_target("2606:4700:4700::1111") == "2606:4700:4700::1111"

    iperf_v6 = build_iperf3_command("[2606:4700:4700::1111]:5202", duration_sec=3)
    assert iperf_v6[:4] == ["iperf3", "-J", "-c", "2606:4700:4700::1111"]
    assert "-p" in iperf_v6 and "5202" in iperf_v6

    # Live IPv6 loopback (`[::1]:port`) TCP probe verification if host has IPv6 loopback enabled
    has_ipv6 = socket.has_ipv6
    if has_ipv6:
        try:
            async def _v6_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                writer.close()
                await writer.wait_closed()

            srv = await asyncio.start_server(_v6_echo, "::1", 0)
            v6_port = srv.sockets[0].getsockname()[1]
            try:
                v6_res = await TcpConnectProbe().execute(f"[::1]:{v6_port}")
                assert v6_res.succeeded is True
                assert v6_res.executed_command == f"tcp://[::1]:{v6_port}"
            finally:
                srv.close()
                await srv.wait_closed()
        except OSError:
            pass

    udp_fail = await UdpDataPlaneProbe().execute("[::1]:65530", count=1, timeout_sec=0.05)
    assert "udp://[::1]:65530" in udp_fail.executed_command


def test_windows_and_macos_ping_portability_gitattributes_and_dockerfile_setcap(
    project_root: Path,
) -> None:
    # 1. Windows `ping.exe` command flags & output parser
    win_cmd = build_ping_command("8.8.8.8", source_binding="eth0", count=4, timeout_sec=2, platform_name="win32")
    assert win_cmd == ["ping", "-n", "4", "-w", "2000", "8.8.8.8"]

    win_ip_cmd = build_ping_command(
        "8.8.8.8", source_binding="10.0.0.5", count=3, timeout_sec=2, platform_name="win32"
    )
    assert win_ip_cmd == ["ping", "-n", "3", "-w", "2000", "-S", "10.0.0.5", "8.8.8.8"]

    mac_cmd = build_ping_command("1.1.1.1", count=4, timeout_sec=2, platform_name="darwin")
    assert mac_cmd == ["ping", "-n", "-c", "4", "-W", "2000", "1.1.1.1"]

    win_stdout_ok = (
        "\r\nPinging 8.8.8.8 with 32 bytes of data:\r\n"
        "Reply from 8.8.8.8: bytes=32 time=11ms TTL=118\r\n"
        "Reply from 8.8.8.8: bytes=32 time=15ms TTL=118\r\n\r\n"
        "Ping statistics for 8.8.8.8:\r\n"
        "    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),\r\n"
        "Approximate round trip times in milli-seconds:\r\n"
        "    Minimum = 11ms, Maximum = 15ms, Average = 12ms\r\n"
    )
    parsed_win_ok = parse_ping_output(win_stdout_ok)
    assert parsed_win_ok.succeeded is True
    assert parsed_win_ok.packet_loss_pct == pytest.approx(0.0)
    assert parsed_win_ok.latency_ms == pytest.approx(12.0)
    assert parsed_win_ok.jitter_ms == pytest.approx(2.0)

    win_stdout_down = (
        "\r\nPing statistics for 8.8.8.8:\r\n"
        "    Packets: Sent = 4, Received = 0, Lost = 4 (100% loss),\r\n"
    )
    parsed_win_down = parse_ping_output(win_stdout_down)
    assert parsed_win_down.succeeded is False
    assert parsed_win_down.packet_loss_pct == pytest.approx(100.0)

    # 2. `.gitattributes` enforces LF line endings for shell scripts & Dockerfile applies `setcap`
    gitattributes = (project_root / ".gitattributes").read_text(encoding="utf-8")
    assert "*.sh text eol=lf" in gitattributes

    dockerfile = (project_root / "Dockerfile").read_text(encoding="utf-8")
    assert "setcap cap_net_raw+ep" in dockerfile
    assert dockerfile.index("setcap cap_net_raw+ep") < dockerfile.index("USER slapunk")


async def test_cwd_templates_shadowing_guard_config_wiring_and_oidc_proxy_hardening(
    project_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Unrelated `./templates/` directory in CWD (e.g. a Flask/Jinja app) MUST NOT shadow bundled presets!
    unrelated_cwd = tmp_path / "some_flask_project"
    (unrelated_cwd / "templates").mkdir(parents=True)
    (unrelated_cwd / "templates" / "index.html").write_text("<h1>Not SLA Punk</h1>", encoding="utf-8")
    monkeypatch.chdir(unrelated_cwd)

    resolved_tmpl = resolve_bundled_path("templates")
    assert (resolved_tmpl / "providers").is_dir()

    # 2. `derive_interval_from_sla` is live when `recommended_interval_sec` is omitted in YAML
    five_nines = validate_contract_dict(
        {
            "name": "Five Nines Circuit",
            "service_category": "isp_circuit",
            "provider": "Carrier",
            "sla_tier_mode": "contractual",
            "service_identifier": "CIR-5N",
            "probe_config": {"target": "1.1.1.1"},
            "sla_targets": {"availability_pct": 99.999},
            "credit_rules": {"credit_tiers": [{"downtime_min": 1, "credit_value": 10}]},
        }
    )
    best_eff = validate_contract_dict(
        {
            "name": "Best Effort Coax",
            "service_category": "isp_circuit",
            "provider": "Carrier",
            "sla_tier_mode": "best_effort",
            "service_identifier": "CIR-BE",
            "probe_config": {"target": "1.1.1.1"},
        }
    )
    slots = compute_staggered_offsets(
        [five_nines, best_eff],
        default_intervals_by_sla_pct={"99.999": 120, "best_effort": 600},
    )
    slot_map = {s.service_id: s.interval_sec for s in slots}
    assert slot_map == {"CIR-5N": 120, "CIR-BE": 600}

    # 3. `heartbeat_interval_sec: 30` -> `max_heartbeat_gap_sec == 90` (NOT 3600!), so a 15-min reboot gap is caught
    hb_db = SqliteStorageEngine(tmp_path / "hb_gap.db")
    hb_db.init_schema()
    t0 = datetime(2026, 12, 31, 10, 0, tzinfo=UTC)
    hb_db.record_heartbeat(t0)

    class DownProbe:
        name = "icmp"

        async def execute(self, target: str, source_binding: str | None = None, **opts: Any) -> ProbeResult:
            return ProbeResult("icmp", t0 + timedelta(minutes=15), False, packet_loss_pct=100.0, raw_output="down")

    hb_mon = AutomaticSlaMonitor(
        storage=hb_db,
        master_key=generate_master_key(),
        probe_resolver=lambda _: DownProbe(),
        heartbeat_interval_sec=30,
        auto_detect_gateway_canary=False,
    )
    assert hb_mon.max_heartbeat_gap_sec == 90
    five_nines.probe_config.lightweight_probes = ["icmp"]
    assert await hb_mon.run_service_cycle(five_nines, now_utc=t0 + timedelta(minutes=15)) == "probe_offline_gap"

    # 4. US floating federal holiday (Thanksgiving Day: Thu Nov 26, 2026) is skipped in business-day deadlines
    wed_before_tg = datetime(2026, 11, 25, 14, 0, tzinfo=UTC)
    dl = compute_claim_deadlines(wed_before_tg, CreditRules(initial_notice_business_days=2))
    # Thu Nov 26 is Thanksgiving (skipped), Fri Nov 27 is Day 1, Sat/Sun skipped, Mon Nov 30 is Day 2!
    assert dl["initial_notice_deadline"] == datetime(2026, 11, 30, 14, 0, tzinfo=UTC)

    # 5. `security.break_glass_admin.enabled: false` blocks `/auth/break-glass` (403) & reverse-proxy HTTPS sets Secure + https:// redirect_uri
    custom_cfg = tmp_path / "custom_sys.yaml"
    custom_cfg.write_text(
        "security:\n  break_glass_admin:\n    enabled: false\nsso:\n  active_providers: ['google_workspace']\n",
        encoding="utf-8",
    )
    key = generate_master_key()
    bg_hash = hash_break_glass_password("ValidPass!123")
    db_path = tmp_path / "policy.db"
    db = SqliteStorageEngine(db_path)
    db.init_schema()
    db.save_sso_connector(
        provider=SsoProviderType.GOOGLE_WORKSPACE.value,
        tenant_or_domain="acme.org",
        client_id="g-cid",
        encrypted_client_secret=db.encrypt_value("g-sec", key),
        auto_sla_service_identifier=None,
        now_utc=t0,
    )

    app = create_app(
        db_path=db_path,
        templates_root=project_root / "templates",
        master_key=key,
        enforce_auth=True,
        break_glass_username="admin",
        break_glass_password_hash=bg_hash,
        system_config_path=custom_cfg,
    )
    client = TestClient(app)

    bg_disabled = client.post(
        "/auth/break-glass",
        data={"username": "admin", "password": "ValidPass!123"},
        follow_redirects=False,
    )
    assert bg_disabled.status_code == 403

    # Non-allowlisted provider (`okta`) is blocked by `sso.active_providers`
    assert client.get("/auth/oidc/okta/start", follow_redirects=False).status_code == 403

    # Allowlisted provider behind `X-Forwarded-Proto: https` upgrades `redirect_uri` to `https://`
    oidc_redir = client.get(
        "/auth/oidc/google_workspace/start",
        headers={"X-Forwarded-Proto": "https"},
        follow_redirects=False,
    )
    assert oidc_redir.status_code == 302
    assert "redirect_uri=https%3A%2F%2F" in oidc_redir.headers["location"]

    # 6. `.env.example` has zero dead OIDC/SMTP secret vars and `auth_and_mail` has zero NotImplementedError stubs
    env_example = (project_root / ".env.example").read_text(encoding="utf-8")
    for dead_var in ("ENTRA_CLIENT_SECRET=", "GOOGLE_OIDC_CLIENT_SECRET=", "M365_MAIL_CLIENT_SECRET="):
        assert dead_var not in env_example
    assert "SLA_PUNK_ITSM_WEBHOOK_KEY=" in env_example
    assert not hasattr(auth_and_mail, "send_breach_notification_m365_graph")
    assert not hasattr(auth_and_mail, "send_breach_notification_google_relay")
