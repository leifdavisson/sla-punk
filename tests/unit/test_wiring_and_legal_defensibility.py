# SPDX-License-Identifier: AGPL-3.0-or-later
"""TDD tests for Test -> Contract -> Dashboard wiring and Web UI / CLI legal defensibility."""

from __future__ import annotations

import io
import json
import sqlite3
import subprocess
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import UserRole, generate_master_key
from sla_punk.cli import run_cli
from sla_punk.evidence import (
    compute_contract_sha256,
    parse_chronyc_tracking_csv,
    read_local_ntp_status,
)
from sla_punk.incidents import ClaimStatus, estimate_service_credit
from sla_punk.monitor import (
    AutomaticSlaMonitor,
    evaluate_probe_against_sla_targets,
    evaluate_rolling_http_error_rate,
)
from sla_punk.probes import ProbePlugin, ProbeResult
from sla_punk.reporting import generate_monthly_cbo_report
from sla_punk.schema import resolve_system_config, validate_contract_yaml
from sla_punk.security import SessionTokenManager
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


def test_http_max_response_time_ms_and_rolling_error_rate_wire_into_sla_evaluation_and_dashboard(
    project_root: Path,
    tmp_path: Path,
) -> None:
    contract = validate_contract_yaml(
        project_root / "templates/providers/websites_and_apis/generic_website_or_rest_api.yaml"
    )
    assert contract.probe_config.http_config is not None
    contract.service_identifier = "WEB-PROD-1"
    contract.probe_config.target = "https://status.example.org/healthz"
    contract.probe_config.http_config.max_response_time_ms = 250
    contract.sla_targets.max_http_error_rate_pct = 5.0

    # Slow HTTP 200 (420 ms > 250 ms contractual ceiling) MUST violate SLA target!
    slow_ok = ProbeResult(
        probe_type="http_endpoint",
        timestamp_utc=datetime(2026, 12, 28, 12, 0, tzinfo=UTC),
        succeeded=True,
        latency_ms=420.0,
        http_status_code=200,
        executed_command="GET https://status.example.org/healthz",
        raw_output="GET https://status.example.org/healthz -> HTTP 200 (420.0 ms)",
    )
    passed, reasons = evaluate_probe_against_sla_targets(slow_ok, contract)
    assert passed is False
    assert any("250" in r and "420" in r for r in reasons)

    # Rolling HTTP error rate: 2 failures out of 10 probes = 20.0% > 5.0% max_http_error_rate_pct
    samples = [
        ProbeResult(
            probe_type="http_endpoint",
            timestamp_utc=datetime(2026, 12, 28, 12, i, tzinfo=UTC),
            succeeded=(i >= 2),
            http_status_code=503 if i < 2 else 200,
            raw_output="sample",
        )
        for i in range(10)
    ]
    rate_ok, err_rate_pct, rate_reason = evaluate_rolling_http_error_rate(samples, contract)
    assert rate_ok is False
    assert err_rate_pct == pytest.approx(20.0)
    assert "5" in (rate_reason or "")

    # Dashboard renders DEGRADED badge + availability target + legal disclaimer when slow probe is stored
    db_path = tmp_path / "http_degraded.db"
    db = SqliteStorageEngine(db_path)
    db.init_schema()
    db.upsert_contract(contract)
    db.record_probe_result(contract.service_identifier, slow_ok)

    client = TestClient(create_app(db_path=db_path, templates_root=project_root / "templates"))
    dash = client.get("/")
    assert dash.status_code == 200
    assert "DEGRADED" in dash.text
    assert "not formal legal advice" in dash.text.lower()


def test_min_continuous_outage_minutes_gates_single_incident_and_monthly_report_eligibility(
    project_root: Path,
    tmp_path: Path,
) -> None:
    twilio = validate_contract_yaml(
        project_root / "templates/providers/websites_and_apis/twilio_api.yaml"
    )
    twilio.service_identifier = "TWILIO-AC999"
    twilio.billing.monthly_recurring_charge = 1000.0
    assert twilio.sla_targets.min_continuous_outage_minutes == pytest.approx(5.0)

    # 3-minute blip (< 5.0 min contractual minimum continuous outage) is NOT eligible for credit
    short_est = estimate_service_credit(
        claimable_downtime_min=3.0,
        monthly_uptime_pct=99.90,
        contract=twilio,
        single_incident_minutes=3.0,
    )
    assert short_est.eligible is False
    assert short_est.credit_amount == 0.0

    # In Monthly CBO Report, a 3-minute blip below min_continuous_outage_minutes is excluded from claimable_min
    db = SqliteStorageEngine(tmp_path / "min_outage.db")
    db.init_schema()
    db.upsert_contract(twilio)

    from sla_punk.incidents import IncidentRecord

    t0 = datetime(2026, 12, 10, 14, 0, tzinfo=UTC)
    db.upsert_incident(
        IncidentRecord(
            incident_id="INC-SHORT-3M",
            service_id="TWILIO-AC999",
            started_at_utc=t0,
            last_failure_utc=t0 + timedelta(minutes=3),
            resolved_at_utc=t0 + timedelta(minutes=3),
        ),
        contract=twilio,
    )
    rep_short = generate_monthly_cbo_report(db, year=2026, month=12)
    assert rep_short.rows[0].claimable_downtime_minutes == pytest.approx(0.0)
    assert rep_short.rows[0].excluded_downtime_minutes == pytest.approx(3.0)

    # A 60-minute continuous outage (>= 5.0 min) IS counted as claimable and triggers 10% credit ($100.00)
    db.upsert_incident(
        IncidentRecord(
            incident_id="INC-LONG-60M",
            service_id="TWILIO-AC999",
            started_at_utc=t0 + timedelta(hours=2),
            last_failure_utc=t0 + timedelta(hours=3),
            resolved_at_utc=t0 + timedelta(hours=3),
        ),
        contract=twilio,
    )
    rep_long = generate_monthly_cbo_report(db, year=2026, month=12)
    assert rep_long.rows[0].claimable_downtime_minutes == pytest.approx(60.0)
    assert rep_long.rows[0].estimated_credit_usd == pytest.approx(100.0)


async def test_heavy_probe_iperf3_executes_in_monitor_and_cli_probe_run_covers_all_plugins(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "heavy_monitor.db"
    db = SqliteStorageEngine(db_path)
    db.init_schema()

    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/verizon_internet_dedicated.yaml"
    )
    contract.service_identifier = "VZ-DIA-500"
    contract.probe_config.target = "198.51.100.25"
    contract.probe_config.heavy_probes = ["iperf3"]
    contract.sla_targets.min_throughput_mbps = 100.0
    db.upsert_contract(contract)

    class FakeIperfProbe:
        name = "iperf3"

        async def execute(
            self,
            target: str,
            source_binding: str | None = None,
            **options: Any,
        ) -> ProbeResult:
            return ProbeResult(
                probe_type="iperf3",
                timestamp_utc=datetime(2026, 12, 28, 15, 0, tzinfo=UTC),
                succeeded=True,
                throughput_mbps=42.5,  # Below 100.0 Mbps SLA floor!
                packet_loss_pct=0.0,
                executed_command=f"iperf3 -J -c {target} -t 5 -b 50M",
                raw_output='{"end":{"sum_received":{"bits_per_second":42500000}}}',
            )

    def _resolver(name: str) -> ProbePlugin:
        assert name == "iperf3"
        return FakeIperfProbe()

    mon = AutomaticSlaMonitor(storage=db, master_key=generate_master_key(), probe_resolver=_resolver)
    outcome = await mon.run_heavy_probe_cycle(
        contract,
        now_utc=datetime(2026, 12, 28, 15, 0, tzinfo=UTC),
    )
    assert outcome in ("anomaly_staging", "incident_open")
    stored = db.get_recent_probe_results("VZ-DIA-500", limit=5)
    assert len(stored) == 1
    assert stored[0].throughput_mbps == pytest.approx(42.5)
    assert "iperf3 -J -c 198.51.100.25" in stored[0].executed_command


def test_cli_probe_run_covers_dns_and_records_executed_command(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_dns.db"
    db = SqliteStorageEngine(db_path)
    db.init_schema()

    dns_contract_path = tmp_path / "localhost_dns.yaml"
    dns_contract_path.write_text(
        """
monitored_service:
  name: "Localhost DNS Sanity"
  service_category: "web_app"
  provider: "Internal"
  sla_tier_mode: "best_effort"
  service_identifier: "LOCAL-DNS-1"
  probe_config:
    target: "127.0.0.1"
    lightweight_probes: ["dns_check"]
""".strip(),
        encoding="utf-8",
    )
    rc = run_cli(["probe", "run", "--contract", str(dns_contract_path), "--db", str(db_path)])
    assert rc == 0
    dns_results = db.get_recent_probe_results("LOCAL-DNS-1", limit=5)
    assert len(dns_results) == 1
    assert dns_results[0].probe_type == "dns_check"
    assert dns_results[0].executed_command != ""


def test_system_config_yaml_loads_default_and_local_override(project_root: Path, tmp_path: Path) -> None:
    default_cfg = project_root / "config/sla-punk.default.yaml"
    local_override = tmp_path / "sla-punk.local.yaml"
    local_override.write_text(
        """
sso:
  role_mapping:
    default_role: "cbo"
    group_claims:
      neteng: ["Custom-NetEng-Group"]
      cbo: ["Custom-Finance-Group"]
evidence_and_retention:
  max_warn_ntp_offset_ms: 120
""".strip(),
        encoding="utf-8",
    )
    cfg = resolve_system_config(default_path=default_cfg, local_override_path=local_override)
    assert cfg.sso.role_mapping.default_role == "cbo"
    assert cfg.sso.role_mapping.group_claims["neteng"] == ["Custom-NetEng-Group"]
    assert cfg.evidence_and_retention.max_warn_ntp_offset_ms == 120


def test_ntp_clock_reader_parses_chronyc_and_flags_unsynced_or_drifted_clocks() -> None:
    # Field index 4 in `chronyc -c tracking` is System time offset in seconds
    sample_synced_csv = (
        "7F7F0101,192.168.1.1,2,1766934000.123,0.001420000,0.000510,0.00012,0.012,0.004,1.2,0.01,0.02,Normal"
    )
    parsed = parse_chronyc_tracking_csv(sample_synced_csv, max_warn_offset_ms=250.0)
    assert parsed.synchronized is True
    assert parsed.offset_ms == pytest.approx(1.42)
    assert parsed.source == "chronyc"
    assert parsed.warning is None

    # Excessive drift (> 250 ms) produces an arbitration warning!
    drifted_csv = (
        "7F7F0101,192.168.1.1,2,1766934000.123,-0.410000000,0.000510,0.00012,0.012,0.004,1.2,0.01,0.02,Normal"
    )
    drifted = parse_chronyc_tracking_csv(drifted_csv, max_warn_offset_ms=250.0)
    assert drifted.synchronized is True
    assert drifted.offset_ms == pytest.approx(-410.0)
    assert drifted.warning is not None
    assert "250" in drifted.warning

    # Unsynchronised leap status is explicitly flagged (never fabricated as synced 0.0 ms!)
    unsynced_csv = "00000000,,0,0.0,0.000000000,0.0,0.0,0.0,0.0,0.0,0.0,0.0,Not synchronised"
    unsynced = parse_chronyc_tracking_csv(unsynced_csv, max_warn_offset_ms=250.0)
    assert unsynced.synchronized is False
    assert unsynced.offset_ms is None
    assert unsynced.warning is not None

    # Host fallback never crashes even in minimal containers
    host_ntp = read_local_ntp_status(max_warn_offset_ms=250.0)
    assert isinstance(host_ntp.source, str) and len(host_ntp.source) > 0


def test_negative_zero_ntp_offset_roundtrips_sqlite_without_breaking_sha256_chain(tmp_path: Path) -> None:
    from sla_punk.evidence import GENESIS_HASH, freeze_evidence_bundle, verify_evidence_chain

    # Sub-microsecond negative chronyc offset (-12 ns) rounds to IEEE 754 `-0.0` in Python
    sub_us_neg_csv = (
        "7F7F0101,169.254.169.123,3,1766965000.000,-0.000000012,0.000010,0.00001,0.001,0.001,0.1,0.01,0.01,Normal"
    )
    ntp = parse_chronyc_tracking_csv(sub_us_neg_csv, max_warn_offset_ms=250.0)
    assert ntp.synchronized is True
    assert ntp.offset_ms is not None

    db = SqliteStorageEngine(tmp_path / "neg_zero.db")
    db.init_schema()
    bundle = freeze_evidence_bundle(
        bundle_id="EV-NEGZERO1",
        incident_id="INC-NEGZERO",
        raw_logs=["PING 8.8.8.8: 100% packet loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=datetime(2026, 12, 28, 23, 47, tzinfo=UTC),
        ntp_clock_offset_ms=ntp.offset_ms,
        ntp_sync_status="chronyc",
        provenance="automated_probe",
        vantage_host="runnervmee2he",
        contract_sha256="e9d00e15abd6a22f110853e99a35e1c7401cb892cd4ccc6cfea48c5f7602c2f2",
    )
    db.append_evidence_bundle(bundle)
    reloaded = db.list_evidence_bundles("INC-NEGZERO")
    assert verify_evidence_chain(reloaded) is True


def test_contract_snapshot_sha256_survives_contract_edit_and_deletion_for_arbitration_export(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "custody.db"
    key = generate_master_key()
    app = create_app(
        db_path=db_path,
        templates_root=project_root / "templates",
        contracts_out_dir=tmp_path / "contracts",
        master_key=key,
        enforce_auth=True,
    )
    client = TestClient(app)
    client.cookies.set(
        "slapunk_session",
        SessionTokenManager(key).issue_token("neteng@acme.org", UserRole.NETENG, auth_method="oidc"),
    )

    # 1. Import Comcast EDI at $1,450.00 MRC and record a breach
    original_yaml = (
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    ).read_text(encoding="utf-8").replace("REPLACE-WITH-EDI-CIRCUIT-ID", "EDI-CUSTODY-99")
    client.post("/contracts/import", data={"yaml_content": original_yaml})

    db = SqliteStorageEngine(db_path)
    original_contract = db.get_contract("EDI-CUSTODY-99")
    assert original_contract is not None
    expected_sha = compute_contract_sha256(original_contract)

    client.post(
        "/services/EDI-CUSTODY-99/record-outage",
        data={"downtime_minutes": "40", "raw_probe_log": "4 packets transmitted, 0 received, 100% packet loss"},
    )
    inc_id = db.list_incidents()[0]["incident_id"]

    # 2. Edit the live contract MRC to $9,999.00, THEN delete the contract completely!
    edited_yaml = original_yaml.replace("1450.00", "9999.00")
    client.post("/contracts/import", data={"yaml_content": edited_yaml})
    del_resp = client.post("/contracts/EDI-CUSTODY-99/delete", follow_redirects=False)
    assert del_resp.status_code == 303
    assert db.get_contract("EDI-CUSTODY-99") is None

    # 3. Incident Detail page AND Arbitration ZIP MUST STILL WORK using the breach-time frozen contract snapshot!
    detail = client.get(f"/incidents/{inc_id}")
    assert detail.status_code == 200
    assert "$145.00" in detail.text  # 10% of original $1,450.00, NOT $999.90!
    assert expected_sha[:16] in detail.text
    assert "neteng@acme.org" in detail.text

    zip_resp = client.get(f"/incidents/{inc_id}/arbitration.zip")
    assert zip_resp.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zip_resp.content), "r") as zf:
        verify_md = zf.read("VERIFY.md").decode("utf-8")
        snapshot_yaml = zf.read("contract_snapshot.yaml").decode("utf-8")
        audit_json = json.loads(zf.read("claim_audit_log.json").decode("utf-8"))
        chain_json = json.loads(zf.read("evidence_chain.json").decode("utf-8"))

    assert expected_sha in verify_md
    assert "not formal legal advice" in verify_md.lower()
    assert "1450.0" in snapshot_yaml and "9999.0" not in snapshot_yaml
    assert len(audit_json) >= 1
    assert audit_json[0]["actor_email"] == "neteng@acme.org"
    assert chain_json[0]["provenance"] == "manual_operator_entry"
    assert chain_json[0]["vantage_host"] != ""

    # 4. CLI `sla-punk export-evidence` exports the same standalone ZIP and passes `sha256sum -c`!
    cli_out = tmp_path / "cli_export"
    rc = run_cli(["export-evidence", "--incident-id", inc_id, "--out-dir", str(cli_out), "--db", str(db_path)])
    assert rc == 0
    exported_zip = cli_out / f"arbitration_{inc_id}.zip"
    assert exported_zip.exists()

    unzip_dir = tmp_path / "cli_unzipped"
    with zipfile.ZipFile(exported_zip, "r") as zf:
        zf.extractall(unzip_dir)
    chk = subprocess.run(
        ["sha256sum", "-c", "sha256sums.txt"],
        cwd=unzip_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert chk.returncode == 0, chk.stdout + chk.stderr


async def test_append_only_claim_audit_trail_and_ongoing_probe_does_not_clobber_ticket_opened_status(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "audit_trail.db"
    key = generate_master_key()
    app = create_app(
        db_path=db_path,
        templates_root=project_root / "templates",
        contracts_out_dir=tmp_path / "contracts",
        master_key=key,
        enforce_auth=True,
    )
    db = SqliteStorageEngine(db_path)

    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    )
    contract.service_identifier = "EDI-FLAP-77"
    contract.probe_config.target = "198.51.100.77"
    contract.probe_config.local_gateway_canary = None
    contract.probe_config.breach_consecutive_failures = 2
    contract.probe_config.lightweight_probes = ["icmp"]
    db.upsert_contract(contract)

    class AlwaysDownProbe:
        name = "icmp"

        async def execute(self, target: str, source_binding: str | None = None, **opts: Any) -> ProbeResult:
            return ProbeResult(
                probe_type="icmp",
                timestamp_utc=datetime.now(UTC),
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=f"ping -n -c 4 -W 2 {target}",
                raw_output="100% packet loss",
            )

    mon = AutomaticSlaMonitor(storage=db, master_key=key, probe_resolver=lambda _: AlwaysDownProbe())
    t0 = datetime(2026, 12, 28, 8, 0, tzinfo=UTC)
    assert await mon.run_service_cycle(contract, now_utc=t0) == "anomaly_staging"
    assert await mon.run_service_cycle(contract, now_utc=t0 + timedelta(minutes=3)) == "incident_open"

    inc_id = db.list_incidents()[0]["incident_id"]

    # Help Desk logs Carrier Ticket # while the circuit is STILL DOWN
    hd_client = TestClient(app)
    hd_client.cookies.set(
        "slapunk_session",
        SessionTokenManager(key).issue_token("tier1@acme.org", UserRole.HELPDESK, auth_method="oidc"),
    )
    resp = hd_client.post(
        f"/incidents/{inc_id}/claim",
        data={
            "status": "ticket_opened",
            "carrier_ticket_number": "CM-554433",
            "rfo_summary": "",
            "approved_credit_amount": "",
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303

    # Next failing probe tick MUST NOT clobber `ticket_opened` back to `detected`!
    assert await mon.run_service_cycle(contract, now_utc=t0 + timedelta(minutes=6)) == "incident_open"
    inc_after = db.get_incident(inc_id)
    assert inc_after is not None
    assert inc_after["status"] == ClaimStatus.TICKET_OPENED.value
    assert inc_after["carrier_ticket_number"] == "CM-554433"
    assert inc_after["ticket_opened_at_utc"] is not None

    # CBO approves credit -> recorded as second human audit event
    cbo_client = TestClient(app)
    cbo_client.cookies.set(
        "slapunk_session",
        SessionTokenManager(key).issue_token("cbo@acme.org", UserRole.CBO, auth_method="oidc"),
    )
    cbo_client.post(
        f"/incidents/{inc_id}/claim",
        data={
            "status": "credit_approved",
            "carrier_ticket_number": "CM-554433",
            "rfo_summary": "Aerial fiber damaged during storm",
            "approved_credit_amount": "145.00",
        },
    )

    events = db.list_incident_audit_events(inc_id)
    assert len(events) >= 3  # automated creation + tier1 ticket_opened + cbo credit_approved
    actors = [e["actor_email"] for e in events]
    assert "tier1@acme.org" in actors
    assert "cbo@acme.org" in actors

    # `incident_audit_log` MUST be append-only (rejecting UPDATE and DELETE via SQLite triggers!)
    with sqlite3.connect(db_path) as raw_conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            raw_conn.execute("UPDATE incident_audit_log SET actor_email = 'attacker@evil'")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            raw_conn.execute("DELETE FROM incident_audit_log")
