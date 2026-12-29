# SPDX-License-Identifier: AGPL-3.0-or-later
"""TDD tests for High-ROI Courtroom Hardening & CBO Contract Precision features:

- BKL-07 / BKL-17: Ed25519 asymmetric bundle signing (defeating root Genesis-replay attacks) + real-time off-host witness streaming
- BKL-15: Container-native Linux kernel `ntp_adjtime()` (`adjtimex`) clock reader
- BKL-12: Automated FRE Rule 902(13) & 902(14) (`28 U.S.C. § 1746`) Custodian Certification inside Arbitration ZIPs
- BKL-16: Default `--enforce-auth` (`SLA_PUNK_ENFORCE_AUTH=1`) in `Dockerfile` and `docker-compose.yml`
- BKL-11 & BKL-02: Chronic Outage penalty-free ETF termination detector + `mttr_hours` fiber-cut breach detection
- BKL-01: Custom `billing_cycle_anchor_day`, `rolling_30d_prior_to_incident` PAYG windowing, and per-currency CBO totals
"""

from __future__ import annotations

import json
import shutil
import subprocess
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import generate_master_key
from sla_punk.cli import run_cli
from sla_punk.evidence import (
    GENESIS_HASH,
    export_arbitration_zip,
    freeze_evidence_bundle,
    generate_ed25519_keypair_pem,
    read_linux_kernel_ntp_adjtime,
    read_local_ntp_status,
    verify_evidence_chain,
)
from sla_punk.exporters import WebhookTargetType
from sla_punk.incidents import (
    IncidentRecord,
    evaluate_chronic_outage_exit_eligibility,
    evaluate_mttr_breach,
)
from sla_punk.monitor import AutomaticSlaMonitor
from sla_punk.probes import ProbeResult
from sla_punk.reporting import generate_monthly_cbo_report
from sla_punk.schema import (
    BillingPeriodType,
    ChronicOutageRule,
    validate_contract_yaml,
)
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


def test_ed25519_bundle_signing_cli_keygen_genesis_replay_rejection_and_fre_902_certificate(
    project_root: Path,
    tmp_path: Path,
) -> None:
    priv_file = tmp_path / "evidence_ed25519.key"
    pub_file = tmp_path / "evidence_ed25519.pub"
    rc = run_cli(
        [
            "init-signing-key",
            "--private-out",
            str(priv_file),
            "--public-out",
            str(pub_file),
        ]
    )
    assert rc == 0
    priv_pem = priv_file.read_text(encoding="utf-8")
    pub_pem = pub_file.read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" in priv_pem
    assert "BEGIN PUBLIC KEY" in pub_pem

    b1 = freeze_evidence_bundle(
        bundle_id="EV-SIG-1",
        incident_id="INC-SIG-100",
        raw_logs=["PING 12.122.1.1: 100% packet loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=datetime(2026, 12, 28, 18, 0, tzinfo=UTC),
        ntp_clock_offset_ms=0.25,
        ntp_sync_status="linux_kernel_ntp_adjtime",
        provenance="automated_probe",
        vantage_host="wan-probe-01",
        contract_sha256="a" * 64,
        signing_private_key_pem=priv_pem,
    )
    assert b1.signature_ed25519 != ""
    assert b1.public_key_ed25519 != ""
    assert verify_evidence_chain([b1], expected_public_key_pem=pub_pem) is True

    # Simulate a rogue root admin dropping DB triggers and recomputing SHA-256 from GENESIS_HASH with a different key!
    rogue_priv, _ = generate_ed25519_keypair_pem()
    forged_rehashed = freeze_evidence_bundle(
        bundle_id="EV-SIG-1",
        incident_id="INC-SIG-100",
        raw_logs=["PING 12.122.1.1: 0% packet loss (FORGED BY ROOT)"],
        prev_hash=GENESIS_HASH,
        created_at_utc=datetime(2026, 12, 28, 18, 0, tzinfo=UTC),
        ntp_clock_offset_ms=0.25,
        ntp_sync_status="linux_kernel_ntp_adjtime",
        provenance="automated_probe",
        vantage_host="wan-probe-01",
        contract_sha256="a" * 64,
        signing_private_key_pem=rogue_priv,
    )
    # Unkeyed SHA-256 matches its own forged payload, BUT pinned escrowed Ed25519 public key catches the forgery!
    assert verify_evidence_chain([forged_rehashed], expected_public_key_pem=pub_pem) is False

    # Export Arbitration ZIP -> must contain FRE_902_13_14_CERTIFICATION.txt + evidence_public_key.pem + pass sha256sum -c
    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/att_dedicated_internet.yaml"
    )
    contract.service_identifier = "ATT-ADI-SIG-1"
    zip_path = export_arbitration_zip(
        incident_id="INC-SIG-100",
        contract=contract,
        bundles=[b1],
        output_dir=tmp_path / "out_zip",
    )
    extract_dir = tmp_path / "extracted"
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(extract_dir)

    cert_file = extract_dir / "FRE_902_13_14_CERTIFICATION.txt"
    pub_exported = extract_dir / "evidence_public_key.pem"
    assert cert_file.is_file()
    assert pub_exported.is_file()
    cert_text = cert_file.read_text(encoding="utf-8")
    assert "902(13)" in cert_text and "902(14)" in cert_text
    assert "28 U.S.C." in cert_text
    assert b1.chain_sha256 in cert_text

    chk = subprocess.run(
        ["sha256sum", "-c", "sha256sums.txt"],
        cwd=extract_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert chk.returncode == 0, chk.stdout + chk.stderr


def test_container_native_linux_kernel_ntp_adjtime_fallback_when_chronyc_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kernel_ntp = read_linux_kernel_ntp_adjtime(max_warn_offset_ms=250.0)
    assert kernel_ntp is not None
    assert kernel_ntp.source == "linux_kernel_ntp_adjtime"

    # Simulate running inside slim Docker container (`chronyc` and `timedatectl` absent)
    monkeypatch.setattr(shutil, "which", lambda _cmd: None)
    fallback_ntp = read_local_ntp_status(max_warn_offset_ms=250.0)
    assert fallback_ntp.source == "linux_kernel_ntp_adjtime"
    if fallback_ntp.synchronized:
        assert fallback_ntp.offset_ms is not None


async def test_realtime_off_host_evidence_witness_webhook_streams_signed_sha256_receipt(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db = SqliteStorageEngine(tmp_path / "witness.db")
    db.init_schema()
    key = generate_master_key()

    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/verizon_internet_dedicated.yaml"
    )
    contract.service_identifier = "VZ-WITNESS-1"
    contract.probe_config.target = "198.51.100.88"
    contract.probe_config.local_gateway_canary = None
    contract.probe_config.breach_consecutive_failures = 1
    contract.probe_config.lightweight_probes = ["icmp"]
    db.upsert_contract(contract)

    db.save_webhook_target(
        name="Off-Host WORM Witness Vault",
        target_type=WebhookTargetType.EVIDENCE_WITNESS.value,
        encrypted_url=db.encrypt_value("https://worm-witness.example.org/v1/ingest", key),
    )

    witness_receipts: list[dict[str, Any]] = []

    def _witness_transport(req: httpx.Request) -> httpx.Response:
        witness_receipts.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(201, json={"anchored": True})

    class DownProbe:
        name = "icmp"

        async def execute(self, target: str, source_binding: str | None = None, **opts: Any) -> ProbeResult:
            return ProbeResult(
                probe_type="icmp",
                timestamp_utc=datetime.now(UTC),
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=f"ping -n -c 4 {target}",
                raw_output="100% packet loss",
            )

    mon = AutomaticSlaMonitor(
        storage=db,
        master_key=key,
        probe_resolver=lambda _: DownProbe(),
        http_transport=httpx.MockTransport(_witness_transport),
    )
    outcome = await mon.run_service_cycle(contract, now_utc=datetime(2026, 12, 28, 19, 0, tzinfo=UTC))
    assert outcome == "incident_open"
    assert len(witness_receipts) == 1
    receipt = witness_receipts[0]
    assert receipt["event"] == "evidence_bundle_frozen"
    assert len(receipt["chain_sha256"]) == 64
    assert len(receipt["contract_sha256"]) == 64
    assert receipt["signature_ed25519"] != ""


def test_chronic_outage_etf_exit_detector_and_mttr_fiber_cut_breach_alerts(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "chronic.db"
    db = SqliteStorageEngine(db_path)
    db.init_schema()

    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/lumen_dia_gold.yaml"
    )
    contract.service_identifier = "LUMEN-CHRONIC-1"
    contract.sla_targets.mttr_hours = 4.0
    contract.credit_rules.chronic_outage_rule = ChronicOutageRule(
        rolling_window_days=30,
        max_qualifying_incidents=3,
        single_outage_hours_trigger=8.0,
    )
    db.upsert_contract(contract)

    base = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
    # 3 qualifying outages in December, with Incident #3 lasting 5.5 hours (> 4.0h MTTR!)
    durations_min = [45, 60, 330]
    last_inc: IncidentRecord | None = None
    for idx, dur in enumerate(durations_min, start=1):
        st = base + timedelta(days=idx * 5)
        inc = IncidentRecord(
            incident_id=f"INC-CHR-{idx}",
            service_id="LUMEN-CHRONIC-1",
            started_at_utc=st,
            last_failure_utc=st + timedelta(minutes=dur),
            resolved_at_utc=st + timedelta(minutes=dur),
        )
        db.upsert_incident(inc, contract=contract)
        last_inc = inc

    assert last_inc is not None
    mttr = evaluate_mttr_breach(last_inc, contract)
    assert mttr.breached is True
    assert mttr.exceeded_by_hours == pytest.approx(1.5)

    chronic = evaluate_chronic_outage_exit_eligibility(
        contract=contract,
        service_incidents=db.list_incidents(),
        anchor_utc=base + timedelta(days=20),
    )
    assert chronic.eligible_for_etf_free_termination is True
    assert len(chronic.qualifying_incident_ids) == 3

    client = TestClient(create_app(db_path=db_path, templates_root=project_root / "templates"))
    dash = client.get("/")
    assert dash.status_code == 200
    assert "CHRONIC BREACH" in dash.text
    assert "ETF-FREE EXIT ELIGIBLE" in dash.text


def test_custom_billing_cycle_anchor_day_rolling_30d_payg_and_multi_currency_cbo_report(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db = SqliteStorageEngine(tmp_path / "cbo_cycles.db")
    db.init_schema()

    # Service 1: USD fiber contract anchored on the 15th of each month (Dec 15 -> Jan 15)
    usd_fiber = validate_contract_yaml(
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    )
    usd_fiber.service_identifier = "EDI-ANCHOR-15"
    usd_fiber.billing.billing_cycle_anchor_day = 15
    usd_fiber.billing.currency = "USD"
    usd_fiber.billing.monthly_recurring_charge = 1000.0
    db.upsert_contract(usd_fiber)

    # Outage on Dec 10 is BEFORE the Dec 15 cycle start; outage on Dec 20 (60m) IS inside Dec 15 -> Jan 15!
    db.upsert_incident(
        IncidentRecord(
            incident_id="INC-DEC10-OUTSIDE",
            service_id="EDI-ANCHOR-15",
            started_at_utc=datetime(2026, 12, 10, 12, 0, tzinfo=UTC),
            last_failure_utc=datetime(2026, 12, 10, 13, 0, tzinfo=UTC),
            resolved_at_utc=datetime(2026, 12, 10, 13, 0, tzinfo=UTC),
        ),
        contract=usd_fiber,
    )
    db.upsert_incident(
        IncidentRecord(
            incident_id="INC-DEC20-INSIDE",
            service_id="EDI-ANCHOR-15",
            started_at_utc=datetime(2026, 12, 20, 12, 0, tzinfo=UTC),
            last_failure_utc=datetime(2026, 12, 20, 13, 0, tzinfo=UTC),
            resolved_at_utc=datetime(2026, 12, 20, 13, 0, tzinfo=UTC),
        ),
        contract=usd_fiber,
    )

    # Service 2: CNY rolling 30-day PAYG contract (21Vianet Azure VMs)
    cny_payg = validate_contract_yaml(
        project_root / "templates/providers/cloud_saas/azure_21vianet_vms_iaas.yaml"
    )
    cny_payg.service_identifier = "21V-PAYG-CNY"
    cny_payg.billing.period_type = BillingPeriodType.ROLLING_30D_PRIOR_TO_INCIDENT
    cny_payg.billing.currency = "CNY"
    cny_payg.billing.monthly_recurring_charge = 5000.0
    cny_payg.billing.billing_cycle_anchor_day = None
    db.upsert_contract(cny_payg)

    db.upsert_incident(
        IncidentRecord(
            incident_id="INC-CNY-PAYG",
            service_id="21V-PAYG-CNY",
            started_at_utc=datetime(2026, 12, 22, 8, 0, tzinfo=UTC),
            last_failure_utc=datetime(2026, 12, 22, 9, 0, tzinfo=UTC),
            resolved_at_utc=datetime(2026, 12, 22, 9, 0, tzinfo=UTC),
        ),
        contract=cny_payg,
    )

    rep = generate_monthly_cbo_report(db, year=2026, month=12)
    rows_by_id = {r.service_identifier: r for r in rep.rows}
    assert rows_by_id["EDI-ANCHOR-15"].claimable_downtime_minutes == pytest.approx(60.0)
    assert rows_by_id["21V-PAYG-CNY"].currency == "CNY"

    # Separate per-currency totals prevent mixing CNY into USD!
    assert "USD" in rep.totals_by_currency
    assert "CNY" in rep.totals_by_currency
    assert rep.totals_by_currency["USD"]["estimated"] == pytest.approx(100.0)
    assert rep.totals_by_currency["CNY"]["estimated"] > 0.0
    assert rep.total_estimated_usd == pytest.approx(100.0)


def test_dockerfile_and_compose_enforce_authenticated_custodian_attribution_by_default(
    project_root: Path,
) -> None:
    dockerfile = (project_root / "Dockerfile").read_text(encoding="utf-8")
    compose = (project_root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "--enforce-auth" in dockerfile or "SLA_PUNK_ENFORCE_AUTH=1" in dockerfile
    assert "SLA_PUNK_ENFORCE_AUTH" in compose
