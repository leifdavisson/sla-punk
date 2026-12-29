# SPDX-License-Identifier: AGPL-3.0-or-later
"""TDD suite for 90%+ Courtroom Cross-Examination Hardening (`BKL-06`, `BKL-07` TSA, `BKL-08`, `BKL-13`, `BKL-14`)."""

from __future__ import annotations

import asyncio
import json
import subprocess
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import generate_master_key
from sla_punk.cli import run_cli
from sla_punk.evidence import (
    GENESIS_HASH,
    build_rfc3161_timestamp_query,
    export_arbitration_zip,
    freeze_evidence_bundle,
    request_rfc3161_timestamp_token,
)
from sla_punk.monitor import (
    AutomaticSlaMonitor,
    evaluate_multi_vantage_quorum,
    ingest_http_access_log_jsonl,
)
from sla_punk.probes import (
    ProbeResult,
    UdpDataPlaneProbe,
    build_ecmp_trace_command,
    build_ethr_command,
    get_probe_plugin,
    parse_ethr_json_output,
    parse_trippy_json_output,
)
from sla_punk.scheduler import detect_linux_default_gateway
from sla_punk.schema import validate_contract_yaml
from sla_punk.security import sign_vantage_report_hmac
from sla_punk.storage import PostgresStorageEngine, SqliteStorageEngine
from sla_punk.webapp import create_app


def _run_sync_cmd(cmd: list[str], cwd: Path | None = None, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        check=check,
    )


async def test_rfc3161_timestamp_query_and_token_pass_real_openssl_ts_verify_in_exported_zip(
    project_root: Path,
    tmp_path: Path,
) -> None:
    # 1. Generate a real ephemeral TSA CA & Time-Stamping signing certificate using OpenSSL 3.x
    openssl_cnf = tmp_path / "tsa_openssl.cnf"
    serial_file = tmp_path / "tsa_serial"
    serial_file.write_text("01\n", encoding="utf-8")
    openssl_cnf.write_text(
        f"""
[ ca_ext ]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign

[ tsa_ext ]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping

[ tsa ]
default_tsa = tsa_config1

[ tsa_config1 ]
serial = {serial_file}
crypto_device = builtin
signer_digest = sha256
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.5.6
digests = sha256, sha384, sha512
accuracy = secs:1, millisecs:500, microsecs:100
ordering = yes
tsa_name = yes
ess_cert_id_chain = yes
ess_cert_id_alg = sha256
""".strip(),
        encoding="utf-8",
    )

    ca_key = tmp_path / "tsa_ca.key"
    ca_pem = tmp_path / "tsa_ca.pem"
    tsa_key = tmp_path / "tsa_signer.key"
    tsa_csr = tmp_path / "tsa_signer.csr"
    tsa_pem = tmp_path / "tsa_signer.pem"

    _run_sync_cmd(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "2",
            "-subj", "/CN=SLAPunk Test TSA Root CA",
            "-config", str(openssl_cnf), "-extensions", "ca_ext",
        ],
        check=True,
    )
    _run_sync_cmd(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(tsa_key), "-out", str(tsa_csr),
            "-subj", "/CN=SLAPunk Test RFC3161 Signer",
        ],
        check=True,
    )
    _run_sync_cmd(
        [
            "openssl", "x509", "-req", "-in", str(tsa_csr),
            "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(tsa_pem), "-days", "2",
            "-extfile", str(openssl_cnf), "-extensions", "tsa_ext",
        ],
        check=True,
    )

    # 2. Mock TSA HTTP endpoint backed by real `openssl ts -reply`
    def _openssl_tsa_handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["content-type"] == "application/timestamp-query"
        qfile = tmp_path / "incoming.tsq"
        rfile = tmp_path / "outgoing.tsr"
        qfile.write_bytes(req.content)
        rep = subprocess.run(
            [
                "openssl", "ts", "-reply",
                "-config", str(openssl_cnf),
                "-queryfile", str(qfile),
                "-signer", str(tsa_pem),
                "-inkey", str(tsa_key),
                "-CAfile", str(ca_pem),
                "-out", str(rfile),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert rep.returncode == 0, rep.stderr
        return httpx.Response(
            200,
            headers={"Content-Type": "application/timestamp-reply"},
            content=rfile.read_bytes(),
        )

    b_base = freeze_evidence_bundle(
        bundle_id="EV-TSA-001",
        incident_id="INC-TSA-900",
        raw_logs=["PING 12.122.1.1: 4 transmitted, 0 received, 100% packet loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=datetime(2026, 12, 28, 18, 30, tzinfo=UTC),
        ntp_clock_offset_ms=0.12,
        ntp_sync_status="linux_kernel_ntp_adjtime",
        provenance="automated_probe",
        vantage_host="hq-wan-probe",
        contract_sha256="b" * 64,
    )

    # Pure-Python DER TimeStampReq must parse cleanly in `openssl ts -query -text`
    tsq_der = build_rfc3161_timestamp_query(b_base.chain_sha256, nonce=123456789)
    tsq_file = tmp_path / "check.tsq"
    tsq_file.write_bytes(tsq_der)
    inspect_q = _run_sync_cmd(["openssl", "ts", "-query", "-in", str(tsq_file), "-text"])
    assert inspect_q.returncode == 0, inspect_q.stderr
    assert "sha256" in inspect_q.stdout.lower()

    tsq_b64, tsr_b64 = await request_rfc3161_timestamp_token(
        chain_sha256=b_base.chain_sha256,
        tsa_url="https://tsa.example.org/tsr",
        transport=httpx.MockTransport(_openssl_tsa_handler),
    )
    b_stamped = freeze_evidence_bundle(
        bundle_id="EV-TSA-001",
        incident_id="INC-TSA-900",
        raw_logs=["PING 12.122.1.1: 4 transmitted, 0 received, 100% packet loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=datetime(2026, 12, 28, 18, 30, tzinfo=UTC),
        ntp_clock_offset_ms=0.12,
        ntp_sync_status="linux_kernel_ntp_adjtime",
        provenance="automated_probe",
        vantage_host="hq-wan-probe",
        contract_sha256="b" * 64,
        rfc3161_tsq_b64=tsq_b64,
        rfc3161_tsr_b64=tsr_b64,
    )

    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/verizon_internet_dedicated.yaml"
    )
    contract.service_identifier = "VZ-TSA-01"
    zip_path = export_arbitration_zip(
        incident_id="INC-TSA-900",
        contract=contract,
        bundles=[b_stamped],
        output_dir=tmp_path / "zip_out",
    )

    unzip_dir = tmp_path / "unzipped_tsa"
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(unzip_dir)

    exported_tsq = unzip_dir / "timestamps/EV-TSA-001.tsq"
    exported_tsr = unzip_dir / "timestamps/EV-TSA-001.tsr"
    assert exported_tsq.is_file()
    assert exported_tsr.is_file()

    # REAL OpenSSL RFC 3161 cryptographic timestamp verification!
    ver = _run_sync_cmd(
        [
            "openssl", "ts", "-verify",
            "-in", str(exported_tsr),
            "-queryfile", str(exported_tsq),
            "-CAfile", str(ca_pem),
            "-untrusted", str(tsa_pem),
        ]
    )
    assert ver.returncode == 0, f"openssl ts -verify failed: {ver.stdout} {ver.stderr}"
    assert "Verification: OK" in ver.stdout

    chk = _run_sync_cmd(["sha256sum", "-c", "sha256sums.txt"], cwd=unzip_dir)
    assert chk.returncode == 0, chk.stdout + chk.stderr


async def test_multi_vantage_signed_spoke_ingest_quorum_corroboration_and_local_tail_advisory(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "vantage.db"
    key = generate_master_key()
    app = create_app(db_path=db_path, templates_root=project_root / "templates", master_key=key)
    client = TestClient(app)
    db = SqliteStorageEngine(db_path)

    contract = validate_contract_yaml(
        project_root / "templates/providers/websites_and_apis/fastly_edge_cloud_cdn.yaml"
    )
    contract.service_identifier = "FASTLY-PROD-1"
    contract.probe_config.target = "https://cdn.example.org/healthz"
    contract.probe_config.breach_consecutive_failures = 1
    contract.probe_config.lightweight_probes = ["http_endpoint"]
    db.upsert_contract(contract)

    ts_now = datetime(2026, 12, 28, 19, 0, tzinfo=UTC)
    payload_aws = {
        "service_identifier": "FASTLY-PROD-1",
        "vantage_id": "spoke-aws-us-west-2",
        "asn_or_network": "AS16509",
        "timestamp_utc": ts_now.isoformat(),
        "probe_type": "http_endpoint",
        "succeeded": False,
        "latency_ms": 145.0,
        "packet_loss_pct": 100.0,
        "http_status_code": 503,
        "captured_headers": {"x-served-by": "cache-sea4421"},
        "executed_command": "GET https://cdn.example.org/healthz",
        "raw_output": "GET https://cdn.example.org/healthz -> HTTP 503 headers={'x-served-by': 'cache-sea4421'}",
    }

    # Unsigned or forged HMAC MUST be rejected with 401
    bad_resp = client.post(
        "/api/v1/vantage/report",
        json=payload_aws,
        headers={"X-SLA-Punk-Signature": "forged-hmac"},
    )
    assert bad_resp.status_code == 401

    # Valid HMAC spoke report from AS16509 is accepted & stored
    valid_sig = sign_vantage_report_hmac(payload_aws, key)
    ok_resp = client.post(
        "/api/v1/vantage/report",
        json=payload_aws,
        headers={"X-SLA-Punk-Signature": valid_sig},
    )
    assert ok_resp.status_code == 201

    recent_spokes = db.get_recent_vantage_reports("FASTLY-PROD-1", since_utc=datetime(2026, 12, 28, 18, 50, tzinfo=UTC))
    assert len(recent_spokes) == 1
    quorum = evaluate_multi_vantage_quorum(local_failed=True, recent_spoke_reports=recent_spokes, min_quorum=2)
    assert quorum.corroborated is True
    assert quorum.verdict == "multi_vantage_corroborated_breach"
    assert "AS16509" in quorum.failing_asns

    # When AutomaticSlaMonitor opens the breach locally, it embeds the AS16509 spoke proof into the SHA-256 bundle!
    class Local503Probe:
        name = "http_endpoint"

        async def execute(self, target: str, source_binding: str | None = None, **opts: Any) -> ProbeResult:
            return ProbeResult(
                probe_type="http_endpoint",
                timestamp_utc=ts_now,
                succeeded=False,
                http_status_code=503,
                captured_headers={"x-served-by": "cache-pdx1200"},
                executed_command=f"GET {target}",
                raw_output="HTTP 503 cache-pdx1200",
            )

    mon = AutomaticSlaMonitor(storage=db, master_key=key, probe_resolver=lambda _: Local503Probe())
    assert await mon.run_service_cycle(contract, now_utc=ts_now) == "incident_open"
    inc_id = db.list_incidents()[0]["incident_id"]
    bundle_text = "\n".join(db.list_evidence_bundles(inc_id)[0].raw_logs)
    assert "multi_vantage_corroborated_breach" in bundle_text
    assert "spoke-aws-us-west-2" in bundle_text
    assert "AS16509" in bundle_text

    # Conversely, if external spoke on AS16509 succeeded while local failed -> flags local transit suspicion!
    healthy_spoke = [{**payload_aws, "succeeded": True, "http_status_code": 200}]
    isolated_q = evaluate_multi_vantage_quorum(local_failed=True, recent_spoke_reports=healthy_spoke, min_quorum=2)
    assert isolated_q.corroborated is False
    assert isolated_q.verdict == "local_tail_isolated_spoke_healthy"


async def test_udp_dataplane_dscp_probe_ecmp_locked_trace_and_microsoft_ethr_parser() -> None:
    # 1. Start a real local asyncio UDP echo reflector (TWAMP-lite / RFC 862 style)
    class UdpEchoProtocol(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            self.transport.sendto(data, addr)  # type: ignore[attr-defined]

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        UdpEchoProtocol,
        local_addr=("127.0.0.1", 0),
    )
    udp_port = transport.get_extra_info("sockname")[1]

    try:
        udp_probe = get_probe_plugin("udp_dataplane")
        assert isinstance(udp_probe, UdpDataPlaneProbe)
        res = await udp_probe.execute(
            f"127.0.0.1:{udp_port}",
            count=4,
            dscp=46,  # DSCP EF (Voice / Real-time data plane)
            timeout_sec=1.0,
        )
        assert res.succeeded is True
        assert res.latency_ms is not None and res.latency_ms >= 0.0
        assert res.jitter_ms is not None and res.jitter_ms >= 0.0
        assert res.packet_loss_pct == pytest.approx(0.0)
        assert "dscp=46" in res.executed_command
    finally:
        transport.close()

    # 2. ECMP-locked Paris flow traceroute command & Trippy JSON parser
    ecmp_cmd = build_ecmp_trace_command("198.51.100.1", source_binding="eth1", fixed_port=33434)
    assert any(tok in ecmp_cmd[0] for tok in ("trip", "mtr"))
    sample_trippy = json.dumps(
        {
            "info": {"target": {"hostname": "198.51.100.1"}},
            "hops": [
                {"ttl": 1, "hosts": ["192.168.1.1"], "loss_pct": 0.0, "avg_ms": 0.8, "stddev_ms": 0.1},
                {"ttl": 2, "hosts": ["198.51.100.1"], "loss_pct": 0.0, "avg_ms": 14.2, "stddev_ms": 0.4},
            ],
        }
    )
    trippy_res = parse_trippy_json_output(sample_trippy)
    assert trippy_res.succeeded is True
    assert trippy_res.latency_ms == pytest.approx(14.2)
    assert trippy_res.jitter_ms == pytest.approx(0.4)

    # 3. Microsoft `ethr` command builder & JSONL output parser (ExpressRoute / Azure VM validation)
    ethr_cmd = build_ethr_command("10.50.0.4", test_type="l", protocol="tcp", duration_sec=5)
    assert ethr_cmd[:3] == ["ethr", "-c", "10.50.0.4"]
    sample_ethr = '{"Type":"TestResult","Protocol":"TCP","Avg":"1.45ms","Min":"1.20ms","Max":"1.95ms"}\n'
    ethr_res = parse_ethr_json_output(sample_ethr)
    assert ethr_res.succeeded is True
    assert ethr_res.latency_ms == pytest.approx(1.45)


def test_passive_5xx_production_access_log_window_importer_and_linux_proc_net_route_auto_canary(
    project_root: Path,
    tmp_path: Path,
) -> None:
    # 1. Linux `/proc/net/route` hex gateway auto-detection (little-endian IPv4 hex on x86_64/ARM64)
    sample_proc_route = (
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "eth1\t00000000\t0100140A\t0003\t0\t0\t200\t00000000\t0\t0\t0\n"
    )
    assert detect_linux_default_gateway(interface="eth0", route_table_text=sample_proc_route) == "192.168.1.1"
    assert detect_linux_default_gateway(interface="eth1", route_table_text=sample_proc_route) == "10.20.0.1"
    assert detect_linux_default_gateway(interface=None, route_table_text=sample_proc_route) == "192.168.1.1"

    # 2. Passive production HTTP access-log 5xx error-rate importer (`N=200` requests, `24` 503s = `12.0%` > `5.0%` SLA)
    db_path = tmp_path / "access_logs.db"
    db = SqliteStorageEngine(db_path)
    db.init_schema()

    contract = validate_contract_yaml(
        project_root / "templates/providers/websites_and_apis/cloudflare_enterprise_cdn_waf.yaml"
    )
    contract.service_identifier = "CF-ENT-PROD"
    contract.sla_targets.max_http_error_rate_pct = 5.0
    db.upsert_contract(contract)

    lines: list[str] = []
    base_ts = datetime(2026, 12, 28, 20, 0, tzinfo=UTC)
    for idx in range(200):
        is_503 = idx < 24
        lines.append(
            json.dumps(
                {
                    "timestamp": base_ts.isoformat(),
                    "method": "POST",
                    "path": "/v1/checkout",
                    "status": 503 if is_503 else 200,
                    "cf_ray": f"8f99aa{idx:04d}-SEA",
                    "x_request_id": f"req-prod-{idx:04d}",
                }
            )
        )
    jsonl_path = tmp_path / "envoy_prod.jsonl"
    jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    summary = ingest_http_access_log_jsonl(
        jsonl_text=jsonl_path.read_text(encoding="utf-8"),
        contract=contract,
        storage=db,
        master_key=generate_master_key(),
        interval_minutes=5,
    )
    assert summary["total_requests"] == 200
    assert summary["error_5xx_requests"] == 24
    assert summary["breached_windows"] == 1

    # Also test CLI `sla-punk ingest-logs`
    contract_file = tmp_path / "cf_contract.yaml"
    contract_file.write_text(
        yaml.safe_dump({"monitored_service": contract.model_dump(mode="json")}, sort_keys=False),
        encoding="utf-8",
    )
    rc = run_cli(
        [
            "ingest-logs",
            "--contract",
            str(contract_file),
            "--file",
            str(jsonl_path),
            "--interval-minutes",
            "5",
            "--db",
            str(db_path),
        ]
    )
    assert rc == 2  # Exit status 2 signals SLA breach detected in production access logs!
    incidents = db.list_incidents()
    assert len(incidents) >= 1
    ev_logs = "\n".join(db.list_evidence_bundles(incidents[0]["incident_id"])[0].raw_logs)
    assert "24/200" in ev_logs
    assert "8f99aa0000-SEA" in ev_logs


async def test_automatic_monitor_tsa_blackout_fallback_and_postgres_tsa_vantage_wiring(
    project_root: Path,
    tmp_path: Path,
) -> None:
    # 1. If external RFC 3161 TSA is unreachable during a total WAN blackout, local SHA-256 + Ed25519 still freezes!
    db = SqliteStorageEngine(tmp_path / "blackout.db")
    db.init_schema()
    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/att_dedicated_internet.yaml"
    )
    contract.service_identifier = "ATT-WAN-BLACKOUT"
    contract.probe_config.target = "12.122.1.1"
    contract.probe_config.breach_consecutive_failures = 1
    contract.probe_config.lightweight_probes = ["icmp"]
    db.upsert_contract(contract)

    class DownProbe:
        name = "icmp"

        async def execute(self, target: str, source_binding: str | None = None, **opts: Any) -> ProbeResult:
            is_local_lan = target == "192.168.1.1"
            return ProbeResult(
                probe_type="icmp",
                timestamp_utc=datetime(2026, 12, 28, 21, 0, tzinfo=UTC),
                succeeded=is_local_lan,
                latency_ms=0.4 if is_local_lan else None,
                packet_loss_pct=0.0 if is_local_lan else 100.0,
                executed_command=f"ping -c 4 {target}",
                raw_output="0% packet loss" if is_local_lan else "100% packet loss",
            )

    def _dead_tsa(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="WAN unreachable")

    mon = AutomaticSlaMonitor(
        storage=db,
        master_key=generate_master_key(),
        probe_resolver=lambda _: DownProbe(),
        tsa_url="https://tsa.example.org/tsr",
        http_transport=httpx.MockTransport(_dead_tsa),
    )
    assert await mon.run_service_cycle(contract, now_utc=datetime(2026, 12, 28, 21, 0, tzinfo=UTC)) == "incident_open"
    inc_id = db.list_incidents()[0]["incident_id"]
    bundles = db.list_evidence_bundles(inc_id)
    assert len(bundles) == 1
    assert bundles[0].signature_ed25519 != ""
    assert bundles[0].rfc3161_tsr_b64 == ""

    # 2. Verify PostgresStorageEngine DDL & vantage_reports SQL statements
    executed_sql: list[str] = []

    class FakePgCursor:
        rowcount = 1

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def execute(self, sql: str, params: tuple[Any, ...] | None = None) -> None:
            executed_sql.append(sql.strip())

        def fetchall(self) -> list[dict[str, Any]]:
            return [
                {
                    "report_id": "VR-PG01",
                    "service_identifier": "ATT-WAN-BLACKOUT",
                    "vantage_id": "spoke-gcp-us-central1",
                    "asn_or_network": "AS15169",
                    "timestamp_utc": "2026-12-28T21:00:00+00:00",
                    "probe_type": "icmp",
                    "succeeded": 0,
                    "latency_ms": None,
                    "packet_loss_pct": 100.0,
                    "http_status_code": None,
                    "captured_headers_json": "{}",
                    "executed_command": "ping -c 4 12.122.1.1",
                    "raw_output": "100% loss",
                    "received_at_utc": "2026-12-28T21:00:01+00:00",
                }
            ]

    class FakePgConn:
        def cursor(self) -> FakePgCursor:
            return FakePgCursor()

        def commit(self) -> None:
            pass

        def close(self) -> None:
            pass

    pg = PostgresStorageEngine("postgresql://slapunk:test@localhost:5432/slapunk", connector=lambda _: FakePgConn())
    pg.init_schema()
    pg.record_vantage_report(
        {
            "service_identifier": "ATT-WAN-BLACKOUT",
            "vantage_id": "spoke-gcp-us-central1",
            "asn_or_network": "AS15169",
            "probe_type": "icmp",
            "succeeded": False,
        }
    )
    rows = pg.get_recent_vantage_reports("ATT-WAN-BLACKOUT", since_utc=datetime(2026, 12, 28, 20, 45, tzinfo=UTC))
    assert rows[0]["succeeded"] is False
    assert rows[0]["asn_or_network"] == "AS15169"
    assert any("rfc3161_tsr_b64" in stmt for stmt in executed_sql)
    assert any("CREATE TABLE IF NOT EXISTS vantage_reports" in stmt for stmt in executed_sql)
