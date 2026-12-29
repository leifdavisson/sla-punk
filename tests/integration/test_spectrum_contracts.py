# SPDX-License-Identifier: AGPL-3.0-or-later
"""End-to-end test suite for all Spectrum contracts: Dedicated Fiber (DFI/FIA), Ethernet MAN, and Business Coax."""

from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import time
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sla_punk.auth_and_mail import generate_master_key
from sla_punk.incidents import (
    IncidentRecord,
    compute_claim_deadlines,
    estimate_service_credit,
    evaluate_chronic_outage_exit_eligibility,
    evaluate_mttr_breach,
)
from sla_punk.monitor import evaluate_probe_against_sla_targets
from sla_punk.notifications import build_breach_notification_packages, evaluate_due_reminders
from sla_punk.probes import ProbeResult, get_probe_plugin
from sla_punk.reporting import generate_monthly_cbo_report
from sla_punk.scheduler import compute_staggered_offsets
from sla_punk.schema import (
    ClaimDeadlineAnchor,
    ClockStartsOn,
    ServiceCategory,
    SlaTierMode,
    validate_contract_dict,
    validate_contract_yaml,
)
from sla_punk.storage import SqliteStorageEngine


def test_all_three_spectrum_contracts_and_240_5_minute_bracket_dead_zone_protection(
    project_root: Path,
) -> None:
    isp_dir = project_root / "templates/providers/isp"
    dfi = validate_contract_yaml(isp_dir / "spectrum_enterprise_dfi.yaml")
    man = validate_contract_yaml(isp_dir / "spectrum_enterprise_ethernet_man.yaml")
    coax = validate_contract_yaml(isp_dir / "spectrum_business_coax_internet.yaml")

    # 1. Spectrum Enterprise Dedicated Fiber Internet (DFI / FIA)
    assert dfi.service_category == ServiceCategory.ISP_CIRCUIT
    assert dfi.sla_tier_mode == SlaTierMode.CONTRACTUAL
    assert dfi.sla_targets.availability_pct == pytest.approx(100.0)
    assert dfi.sla_targets.max_packet_loss_pct == pytest.approx(0.01)
    assert dfi.sla_targets.max_jitter_ms == pytest.approx(2.0)
    assert dfi.sla_targets.mttr_hours == pytest.approx(4.0)
    assert dfi.credit_rules.clock_starts_on == ClockStartsOn.TICKET_OPEN
    assert dfi.credit_rules.claim_deadline_anchor == ClaimDeadlineAnchor.END_OF_FOLLOWING_MONTH
    assert dfi.credit_rules.monthly_credit_cap_pct == pytest.approx(50.0)

    # Verify all 6 Spectrum Enterprise sliding-scale credit tiers + sub-5-minute floor
    dfi.billing.monthly_recurring_charge = 1000.0
    assert estimate_service_credit(3.0, 99.99, dfi, single_incident_minutes=3.0).eligible is False
    assert estimate_service_credit(30.0, 99.93, dfi, single_incident_minutes=30.0).matched_credit_value == pytest.approx(10.0)
    assert estimate_service_credit(300.0, 99.30, dfi, single_incident_minutes=300.0).matched_credit_value == pytest.approx(15.0)
    assert estimate_service_credit(600.0, 98.60, dfi, single_incident_minutes=600.0).matched_credit_value == pytest.approx(20.0)
    assert estimate_service_credit(800.0, 98.10, dfi, single_incident_minutes=800.0).matched_credit_value == pytest.approx(30.0)
    assert estimate_service_credit(1200.0, 97.20, dfi, single_incident_minutes=1200.0).matched_credit_value == pytest.approx(40.0)
    assert estimate_service_credit(1600.0, 96.20, dfi, single_incident_minutes=1600.0).matched_credit_value == pytest.approx(50.0)

    # CRITICAL REGRESSION CHECK: 240.45 minutes (4h 00m 27s) MUST NOT fall into a $0.00 dead zone!
    assert estimate_service_credit(240.45, 99.44, dfi, single_incident_minutes=240.45).eligible is True

    # Also test a raw BYO-LLM contract with integer `downtime_max: 240` + `downtime_min: 241` gap!
    llm_gapped = validate_contract_dict(
        {
            "monitored_service": {
                "name": "BYO-LLM Integer Bracket Test",
                "service_category": "isp_circuit",
                "provider": "Spectrum Enterprise",
                "service_identifier": "SPEC-GAP-TEST",
                "billing": {"monthly_recurring_charge": 1000.0},
                "probe_config": {"target": "1.1.1.1"},
                "credit_rules": {
                    "credit_tiers": [
                        {"downtime_min": 1, "downtime_max": 240, "credit_value": 10},
                        {"downtime_min": 241, "credit_value": 25},
                    ]
                },
            }
        }
    )
    gapped_est = estimate_service_credit(240.45, 99.44, llm_gapped)
    assert gapped_est.eligible is True
    assert gapped_est.matched_credit_value == pytest.approx(10.0)

    # 2. Spectrum Enterprise Ethernet Services (E-Line / EP-LAN / Metro Area Network)
    assert man.service_category == ServiceCategory.PRIVATE_CIRCUIT
    assert man.sla_targets.availability_pct == pytest.approx(99.99)
    assert man.sla_targets.max_latency_ms == pytest.approx(10.0)
    assert man.sla_targets.max_jitter_ms == pytest.approx(2.0)
    assert man.sla_targets.max_packet_loss_pct == pytest.approx(0.01)
    assert "udp_dataplane" in man.probe_config.lightweight_probes
    assert "iperf3" in man.probe_config.heavy_probes

    # 3. Spectrum Business / Residential High-Speed Internet (Coax / HFC — Best-Effort)
    assert coax.sla_tier_mode == SlaTierMode.BEST_EFFORT
    coax_est = estimate_service_credit(720.0, 95.0, coax)
    assert coax_est.eligible is False
    assert coax_est.credit_amount == pytest.approx(0.0)


async def test_spectrum_dual_circuit_man_plus_dfi_staggered_probes_mttr_and_chronic_exit(
    project_root: Path,
    tmp_path: Path,
) -> None:
    isp_dir = project_root / "templates/providers/isp"
    dfi = validate_contract_yaml(isp_dir / "spectrum_enterprise_dfi.yaml")
    man = validate_contract_yaml(isp_dir / "spectrum_enterprise_ethernet_man.yaml")
    coax = validate_contract_yaml(isp_dir / "spectrum_business_coax_internet.yaml")

    dfi.service_identifier = "SPEC-DFI-WAN1"
    man.service_identifier = "SPEC-MAN-HQ-BR1"
    coax.service_identifier = "SPEC-COAX-WAN2"

    # 1. Staggered non-colliding offsets across shared/multi-NIC endpoint
    slots = compute_staggered_offsets([dfi, man, coax], min_gap_sec=15)
    light_offsets = [s.offset_sec for s in slots if not s.is_heavy_probe]
    assert len(set(light_offsets)) == 3  # Non-colliding staggered offsets (+0s, +15s, +30s)!

    # 2. Live UDP TWAMP-lite DSCP EF probe against Spectrum Ethernet MAN private circuit
    class UdpEcho(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            self.transport.sendto(data, addr)  # type: ignore[attr-defined]

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(UdpEcho, local_addr=("127.0.0.1", 0))
    udp_port = transport.get_extra_info("sockname")[1]
    try:
        udp_res = await get_probe_plugin("udp_dataplane").execute(
            f"127.0.0.1:{udp_port}", count=5, dscp=46, timeout_sec=1.0
        )
        ok_man, reasons = evaluate_probe_against_sla_targets(udp_res, man)
        assert ok_man is True, reasons

        # Subtle Service Degradation: 3.5 ms jitter (> 2.0 ms Spectrum Metro SLA) triggers violation!
        jitter_spike = ProbeResult(
            probe_type="udp_dataplane",
            timestamp_utc=datetime.now(UTC),
            succeeded=True,
            latency_ms=4.2,
            jitter_ms=3.5,
            packet_loss_pct=0.0,
        )
        ok_deg, deg_reasons = evaluate_probe_against_sla_targets(jitter_spike, man)
        assert ok_deg is False
        assert any("Jitter 3.50 ms exceeded contractual max 2 ms" in r for r in deg_reasons)
    finally:
        transport.close()

    # 3. 5-hour fiber cut (300m > 4h MTTR): urgent ticket-open nag + MTTR breach + Chronic Outage ETF exit!
    db = SqliteStorageEngine(tmp_path / "spectrum.db")
    db.init_schema()
    for c in (dfi, man, coax):
        db.upsert_contract(c)

    base = datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
    for idx in range(3):
        s_t = base + timedelta(days=idx * 7)
        e_t = s_t + timedelta(hours=5)  # 300 minutes (> 4h Priority 1 outage)
        inc = IncidentRecord(
            incident_id=f"INC-SPEC-{idx + 1}",
            service_id="SPEC-DFI-WAN1",
            started_at_utc=s_t,
            last_failure_utc=e_t,
            resolved_at_utc=e_t if idx < 2 else None,
        )
        assert evaluate_mttr_breach(inc, dfi).breached is True
        db.upsert_incident(inc, now_utc=e_t, contract=dfi)

    all_incs = db.list_incidents()
    # Unopened ticket on active Incident #3 triggers 30-min urgent ticket-clock nag reminder!
    open_row = next(r for r in all_incs if r["incident_id"] == "INC-SPEC-3")
    rems = evaluate_due_reminders(open_row, dfi, now_utc=base + timedelta(days=14, minutes=45))
    assert any(r.reminder_type == "ticket_open_clock_nag" for r in rems)

    # 3 Priority 1 outages (>4h each = 15h cumulative) within 90d triggers Chronic Outage ETF-free termination!
    chron = evaluate_chronic_outage_exit_eligibility(dfi, all_incs, anchor_utc=base + timedelta(days=20))
    assert chron.eligible_for_etf_free_termination is True

    # Help Desk package displays Spectrum ENOC phone 888-812-2591 & end-of-following-month claim deadline (Jan 31)
    sample_inc = IncidentRecord(
        incident_id="INC-SPEC-3",
        service_id="SPEC-DFI-WAN1",
        started_at_utc=base,
        last_failure_utc=base + timedelta(hours=5),
    )
    dl = compute_claim_deadlines(base + timedelta(hours=5), dfi.credit_rules)
    assert dl["final_claim_deadline"] == datetime(2027, 1, 31, 23, 59, 59, tzinfo=UTC)
    pkgs = build_breach_notification_packages(
        dfi, sample_inc, [], estimate_service_credit(300.0, 99.3, dfi), dl
    )
    assert "888-812-2591" in pkgs[0].body_html
    assert "ACTION REQUIRED IMMEDIATELY" in pkgs[0].body_html

    # Monthly CBO Report counts MTTR breaches = 3 on DFI and $0.00 on Best-Effort Coax
    rep = generate_monthly_cbo_report(db, year=2026, month=12)
    dfi_row = next(r for r in rep.rows if r.service_identifier == "SPEC-DFI-WAN1")
    coax_row = next(r for r in rep.rows if r.service_identifier == "SPEC-COAX-WAN2")
    assert dfi_row.mttr_breach_count == 3
    assert coax_row.estimated_credit_usd == pytest.approx(0.0)


def test_playwright_all_spectrum_contracts_ticket_clock_chronic_exit_and_best_effort_coax(
    project_root: Path,
    tmp_path: Path,
) -> None:
    pw_api = pytest.importorskip("playwright.sync_api")
    sync_playwright = pw_api.sync_playwright

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        app_port = s.getsockname()[1]

    db_path = tmp_path / "spectrum_pw.sqlite3"
    daemon = subprocess.Popen(
        [
            "python3",
            "-m",
            "sla_punk.cli",
            "daemon",
            "start",
            "--host",
            "127.0.0.1",
            "--port",
            str(app_port),
            "--db",
            str(db_path),
            "--no-auto-monitor",
        ],
        cwd=project_root,
        env={**os.environ, "PYTHONPATH": str(project_root / "src"), "SLA_PUNK_MASTER_KEY": generate_master_key()},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    base_url = f"http://127.0.0.1:{app_port}"
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", app_port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            ctx = browser.new_context(accept_downloads=True)
            page = ctx.new_page()

            # 1. Load all 3 Spectrum presets through /contracts/new
            for preset, cid in (
                ("isp/spectrum_enterprise_dfi.yaml", "SPEC-DFI-77001"),
                ("isp/spectrum_enterprise_ethernet_man.yaml", "SPEC-MAN-77002"),
                ("isp/spectrum_business_coax_internet.yaml", "SPEC-COAX-77003"),
            ):
                page.goto(base_url + "/contracts/new")
                page.select_option('select[name="preset_relpath"]', preset)
                page.fill('input[name="service_identifier"]', cid)
                page.click('button:has-text("Load Preset")')
                page.wait_for_url(base_url + "/")

            # 2. Log 3 Priority 1 (>4h = 300m) outages on Spectrum DFI -> Urgent Ticket Banner + Chronic ETF Exit Banner!
            for idx in range(3):
                page.goto(base_url + "/")
                page.locator('form[action="/services/SPEC-DFI-77001/record-outage"] input[name="downtime_minutes"]').evaluate(
                    "el => el.value = '300'"
                )
                page.locator('form[action="/services/SPEC-DFI-77001/record-outage"] button').click()
                inc_txt = page.locator("main").inner_text()
                assert "ACTION REQUIRED IMMEDIATELY" in inc_txt
                assert "888-812-2591" in inc_txt
                assert "$180.00" in inc_txt  # 15% of $1,200 MRC for >4h..8h Spectrum tier!

                if idx == 0:
                    # Enter Spectrum ENOC ticket # -> silences red ticket-clock urgency banner on this incident!
                    page.select_option('select[name="status"]', "ticket_opened")
                    page.fill('input[name="carrier_ticket_number"]', "ENOC-8844221")
                    page.click('button:has-text("Save Claim Update")')
                    assert "ACTION REQUIRED IMMEDIATELY" not in page.locator("main").inner_text()

            # 3. Log a 120-minute outage on Spectrum Business Coax -> Best-Effort / $0.00 (NO urgent ticket-clock banner!)
            page.goto(base_url + "/")
            page.locator('form[action="/services/SPEC-COAX-77003/record-outage"] input[name="downtime_minutes"]').evaluate(
                "el => el.value = '120'"
            )
            page.locator('form[action="/services/SPEC-COAX-77003/record-outage"] button').click()
            coax_inc_txt = page.locator("main").inner_text()
            assert "Best-Effort / $0.00" in coax_inc_txt
            assert "ACTION REQUIRED IMMEDIATELY" not in coax_inc_txt

            # 4. Dashboard displays CHRONIC BREACH — ETF-FREE EXIT ELIGIBLE for SPEC-DFI-77001!
            page.goto(base_url + "/")
            dash_txt = page.locator("main").inner_text()
            assert "CHRONIC BREACH — ETF-FREE EXIT ELIGIBLE" in dash_txt
            assert "SPEC-DFI-77001" in dash_txt

            # 5. Download Spectrum DFI Arbitration ZIP and verify SHA-256 checksums
            dfi_zip_link = page.locator("tr:has-text('SPEC-DFI-77001') a[href$='/arbitration.zip']").first
            with page.expect_download() as dl_info:
                dfi_zip_link.click()
            z_path = tmp_path / "spectrum_dfi_arb.zip"
            dl_info.value.save_as(str(z_path))
            unzip_d = tmp_path / "spec_unzip"
            with zipfile.ZipFile(z_path, "r") as zf:
                zf.extractall(unzip_d)
            chk = subprocess.run(["sha256sum", "-c", "sha256sums.txt"], cwd=unzip_d, capture_output=True, text=True, check=False)
            assert chk.returncode == 0, chk.stdout + chk.stderr
            browser.close()
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)
