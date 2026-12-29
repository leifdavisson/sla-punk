# SPDX-License-Identifier: AGPL-3.0-or-later
"""Comprehensive Microsoft (M365, Entra ID, Azure, 21Vianet) & Google (Workspace, Cloud Identity, GCE) test suite."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import time
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import generate_master_key
from sla_punk.cli import run_cli
from sla_punk.evidence import freeze_evidence_bundle
from sla_punk.incidents import (
    ClaimStatus,
    IncidentRecord,
    compute_claim_deadlines,
    estimate_service_credit,
)
from sla_punk.monitor import ingest_http_access_log_jsonl
from sla_punk.notifications import build_breach_notification_packages
from sla_punk.reporting import generate_monthly_cbo_report, render_monthly_report_csv
from sla_punk.schema import ClaimDeadlineAnchor, validate_contract_yaml
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


def test_microsoft_global_and_21vianet_contracts_match_official_csla_tiers_and_deadlines(
    project_root: Path,
    tmp_path: Path,
) -> None:
    # 1. Global Microsoft 365 & 21Vianet M365: OWA Front-End returns HTTP 302 when healthy (with request-id & x-feserver)!
    m365 = validate_contract_yaml(project_root / "templates/providers/cloud_saas/microsoft_365.yaml")
    m365_cn = validate_contract_yaml(project_root / "templates/providers/cloud_saas/m365_21vianet_exchange_teams.yaml")
    assert m365.probe_config.http_config is not None
    assert m365_cn.probe_config.http_config is not None
    assert 302 in m365.probe_config.http_config.expected_status_codes
    assert 302 in m365_cn.probe_config.http_config.expected_status_codes
    assert m365.credit_rules.claim_deadline_anchor == ClaimDeadlineAnchor.END_OF_FOLLOWING_MONTH
    nov_12_outage = datetime(2026, 11, 12, 14, 30, tzinfo=UTC)
    m365_dl = compute_claim_deadlines(nov_12_outage, m365.credit_rules)
    assert m365_dl["final_claim_deadline"] == datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)

    # Dec 18 outage rolls cleanly across year boundary to Jan 31 of next year
    dec_18_outage = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
    m365_dec_dl = compute_claim_deadlines(dec_18_outage, m365.credit_rules)
    assert m365_dec_dl["final_claim_deadline"] == datetime(2027, 1, 31, 23, 59, 59, tzinfo=UTC)
    assert len(m365.credit_rules.required_claim_fields) >= 4

    # 2. Global Microsoft Entra ID: MUST enforce all 4 official tiers (<99.99%=10%, <99.9%=25%, <99%=50%, <95%=100%)
    entra = validate_contract_yaml(project_root / "templates/providers/sso_identity/microsoft_entra_id.yaml")
    entra.billing.monthly_recurring_charge = 1000.0
    assert estimate_service_credit(10.0, 99.98, entra).matched_credit_value == pytest.approx(10.0)
    assert estimate_service_credit(60.0, 99.85, entra).matched_credit_value == pytest.approx(25.0)
    assert estimate_service_credit(500.0, 98.50, entra).matched_credit_value == pytest.approx(50.0)
    assert estimate_service_credit(2500.0, 94.00, entra).matched_credit_value == pytest.approx(100.0)

    # 3. Global Azure IaaS (60d claim window, 10%/25%/100%) & 21Vianet ExpressRoute (0.5m continuous floor, 25% cap, CNY)
    azure = validate_contract_yaml(project_root / "templates/providers/cloud_saas/microsoft_azure_iaas.yaml")
    az_dl = compute_claim_deadlines(nov_12_outage, azure.credit_rules)
    assert az_dl["final_claim_deadline"] == nov_12_outage + timedelta(days=60)

    er_cn = validate_contract_yaml(project_root / "templates/providers/isp/azure_expressroute_21vianet.yaml")
    # 20-second blip (< 0.5m floor) is excluded; 120-minute outage triggers 25% CNY cap
    assert estimate_service_credit(0.3, 99.94, er_cn, single_incident_minutes=0.3).eligible is False
    er_hit = estimate_service_credit(120.0, 99.70, er_cn, single_incident_minutes=120.0)
    assert er_hit.eligible is True
    assert er_hit.credit_unit == "CNY"
    assert er_hit.matched_credit_value == pytest.approx(25.0)

    # 4. CLI `setup-sso` for Microsoft Entra ID auto-provisions tenant-specific OIDC SLA contract
    db_path = tmp_path / "ms_sso.db"
    out_dir = tmp_path / "contracts"
    rc = run_cli(
        [
            "setup-sso",
            "--provider", "microsoft_entra_id",
            "--tenant", "11111111-2222-3333-4444-555555555555",
            "--client-id", "entra-app-id",
            "--client-secret", "entra-secret-placeholder",
            "--mrc", "1600.0",
            "--out-dir", str(out_dir),
            "--db", str(db_path),
        ]
    )
    assert rc == 0
    db = SqliteStorageEngine(db_path)
    provisioned = db.get_contract("11111111-2222-3333-4444-555555555555")
    assert provisioned is not None
    assert "11111111-2222-3333-4444-555555555555/v2.0/.well-known/openid-configuration" in (
        provisioned.probe_config.target or ""
    )
    assert provisioned.billing.monthly_recurring_charge == pytest.approx(1600.0)


def test_google_workspace_service_days_approval_accounting_and_gce_one_minute_downtime_floor(
    project_root: Path,
    tmp_path: Path,
) -> None:
    # 1. Google Cloud Compute Engine: verbatim "one or more consecutive minutes of Downtime" floor!
    gce = validate_contract_yaml(project_root / "templates/providers/cloud_saas/google_cloud_compute.yaml")
    assert gce.sla_targets.min_continuous_outage_minutes == pytest.approx(1.0)
    # 45-second blip (0.75 min < 1.0 min) MUST be excluded from credit eligibility!
    assert estimate_service_credit(0.75, 99.98, gce, single_incident_minutes=0.75).eligible is False
    # 45-minute multi-zone outage (< 99.99%) earns 10% of $1,800 = $180.00 USD with 60-day claim window
    gce_hit = estimate_service_credit(45.0, 99.89, gce, single_incident_minutes=45.0)
    assert gce_hit.eligible is True
    assert gce_hit.credit_amount == pytest.approx(180.0)
    assert gce.credit_rules.claim_window_days == 60

    # 2. Google Workspace: 5% server-side error rate passive log ingestion + 3 / 7 / 15 service_days approval!
    db_path = tmp_path / "google_suite.db"
    key = generate_master_key()
    app = create_app(db_path=db_path, templates_root=project_root / "templates", master_key=key)
    client = TestClient(app)
    db = SqliteStorageEngine(db_path)

    # Auto-provision Google Workspace SSO SLA via CLI
    rc = run_cli(
        [
            "setup-sso",
            "--provider", "google_workspace",
            "--tenant", "example.org",
            "--client-id", "google-client-id.apps.googleusercontent.com",
            "--client-secret", "google-secret-placeholder",
            "--mrc", "2400.0",
            "--out-dir", str(tmp_path / "g_contracts"),
            "--db", str(db_path),
        ]
    )
    assert rc == 0
    gws_sso = db.get_contract("example.org")
    assert gws_sso is not None
    assert gws_sso.probe_config.target == "https://accounts.google.com/.well-known/openid-configuration"

    gws = validate_contract_yaml(project_root / "templates/providers/cloud_saas/google_workspace.yaml")
    gws.service_identifier = "GWS-CORE-PROD"
    db.upsert_contract(gws)

    # Simulate a 550-minute Google Workspace outage (< 99.0% monthly uptime -> 7 service days!)
    t_end = datetime(2026, 12, 20, 18, 0, tzinfo=UTC)
    t_start = t_end - timedelta(minutes=550)
    inc = IncidentRecord(
        incident_id="INC-GWS-7DAYS",
        service_id="GWS-CORE-PROD",
        started_at_utc=t_start,
        last_failure_utc=t_end,
        resolved_at_utc=t_end,
    )
    db.upsert_incident(inc, now_utc=t_end, contract=gws)
    ev = freeze_evidence_bundle(
        bundle_id="EV-GWS-01",
        incident_id="INC-GWS-7DAYS",
        raw_logs=["HEAD https://mail.google.com/mail/u/0/ -> HTTP 503"],
        created_at_utc=t_end,
    )
    db.append_evidence_bundle(ev)

    # Verify Help Desk & CBO notification packages say "7 extra service days" (NOT "$7.00")
    est = estimate_service_credit(550.0, 98.76, gws)
    assert est.credit_unit == "service_days"
    assert est.credit_amount == pytest.approx(7.0)
    pkgs = build_breach_notification_packages(
        gws, inc, [ev], est, compute_claim_deadlines(t_end, gws.credit_rules)
    )
    cbo_pkg = next(p for p in pkgs if p.audience == "internal_cbo")
    assert "7 extra service days" in cbo_pkg.body_html

    # Approve 7 service days via Web UI POST /incidents/INC-GWS-7DAYS/claim
    claim_resp = client.post(
        "/incidents/INC-GWS-7DAYS/claim",
        data={
            "status": ClaimStatus.CREDIT_APPROVED.value,
            "carrier_ticket_number": "GCP-CASE-998811",
            "rfo_summary": "Google Workspace Gmail/Drive regional 503 error rate > 5%",
            "approved_credit_amount": "7",
        },
        follow_redirects=False,
    )
    assert claim_resp.status_code == 303

    # CRITICAL ACCOUNTING CHECK: 7 approved service days MUST NOT pollute USD ($) totals!
    rep = generate_monthly_cbo_report(db, year=2026, month=12)
    gws_row = next(r for r in rep.rows if r.service_identifier == "GWS-CORE-PROD")
    assert gws_row.estimated_service_days == 7
    assert gws_row.approved_service_days == 7
    assert gws_row.approved_credit_usd == pytest.approx(0.0)
    assert rep.total_approved_usd == pytest.approx(0.0)
    assert rep.total_approved_service_days == 7

    csv_txt = render_monthly_report_csv(rep)
    assert "approved_service_days" in csv_txt

    dash_html = client.get("/").text
    assert "7 service days" in dash_html or "7 days" in dash_html
    assert "$7.00" not in dash_html

    rep_html = client.get("/reports/monthly?year=2026&month=12").text
    assert "7 days" in rep_html
    assert "$7.00" not in rep_html

    # Also test Google Workspace >5% error-rate passive access-log ingestion (`10/100` = 10% > 5.0%)
    log_lines = [
        json.dumps(
            {
                "timestamp": datetime(2026, 12, 21, 10, 0, tzinfo=UTC).isoformat(),
                "method": "GET",
                "path": "/drive/v3/files",
                "status": 503 if i < 10 else 200,
                "x_request_id": f"gws-req-{i:03d}",
            }
        )
        for i in range(100)
    ]
    stats = ingest_http_access_log_jsonl(
        jsonl_text="\n".join(log_lines),
        contract=gws,
        storage=db,
        master_key=key,
        interval_minutes=5,
    )
    assert stats["breached_windows"] == 1

    # Export Arbitration ZIP for Google Workspace incident and verify contents
    zip_resp = client.get("/incidents/INC-GWS-7DAYS/arbitration.zip")
    assert zip_resp.status_code == 200
    zip_file = tmp_path / "gws_arb.zip"
    zip_file.write_bytes(zip_resp.content)
    with zipfile.ZipFile(zip_file, "r") as zf:
        assert "FRE_902_13_14_CERTIFICATION.txt" in zf.namelist()
        assert "Google Workspace" in zf.read("VERIFY.md").decode("utf-8")


def test_playwright_microsoft_and_google_sso_presets_relays_and_cbo_reconciliation(
    project_root: Path,
    tmp_path: Path,
) -> None:
    pw_api = pytest.importorskip("playwright.sync_api")
    sync_playwright = pw_api.sync_playwright

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        app_port = s.getsockname()[1]

    db_path = tmp_path / "ms_google_pw.sqlite3"
    env = {
        **os.environ,
        "PYTHONPATH": str(project_root / "src"),
        "SLA_PUNK_MASTER_KEY": generate_master_key(),
    }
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
        env=env,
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

            # 1. Auto-provision BOTH Microsoft Entra ID & Google Workspace SSO SLAs via /admin/sso-setup UI
            page.goto(base_url + "/admin/sso-setup")
            page.select_option('select[name="provider"]', "microsoft_entra_id")
            page.fill('input[name="tenant_or_domain"]', "contoso-entra-guid")
            page.fill('input[name="client_id"]', "entra-client-1")
            page.fill('input[name="client_secret"]', "entra-secret-test")
            page.fill('input[name="monthly_identity_spend_usd"]', "1000.00")
            page.click('button:has-text("Save SSO Connector & Provision SLA")')
            page.wait_for_url(base_url + "/")

            page.goto(base_url + "/admin/sso-setup")
            page.select_option('select[name="provider"]', "google_workspace")
            page.fill('input[name="tenant_or_domain"]', "workspace.example.org")
            page.fill('input[name="client_id"]', "google-client-1")
            page.fill('input[name="client_secret"]', "google-secret-test")
            page.fill('input[name="monthly_identity_spend_usd"]', "2400.00")
            page.click('button:has-text("Save SSO Connector & Provision SLA")')
            page.wait_for_url(base_url + "/")

            # 2. Load Microsoft 365, Google Cloud Compute Engine, and 21Vianet Azure presets via /contracts/new
            for preset, svc_id in (
                ("cloud_saas/microsoft_365.yaml", "M365-TENANT-PROD"),
                ("cloud_saas/google_cloud_compute.yaml", "GCP-PROD-US-WEST1"),
                ("cloud_saas/azure_21vianet_vms_iaas.yaml", "21V-AZURE-CN-01"),
            ):
                page.goto(base_url + "/contracts/new")
                page.select_option('select[name="preset_relpath"]', preset)
                page.fill('input[name="service_identifier"]', svc_id)
                page.click('button:has-text("Load Preset")')
                page.wait_for_url(base_url + "/")

            dash_body = page.locator("main").inner_text()
            for expected_id in (
                "contoso-entra-guid",
                "workspace.example.org",
                "M365-TENANT-PROD",
                "GCP-PROD-US-WEST1",
                "21V-AZURE-CN-01",
            ):
                assert expected_id in dash_body

            # 3. Log an outage on Microsoft 365 ($3,500/mo -> 30m <99.9% = 25% = $875.00 USD) & approve $875.00
            page.locator('form[action="/services/M365-TENANT-PROD/record-outage"] input[name="downtime_minutes"]').evaluate(
                "el => el.value = '60'"
            )
            page.locator('form[action="/services/M365-TENANT-PROD/record-outage"] button').click()
            m365_inc_text = page.locator("main").inner_text()
            assert "$875.00" in m365_inc_text
            assert "user-minutes calculation" in m365_inc_text

            page.select_option('select[name="status"]', "credit_approved")
            page.fill('input[name="carrier_ticket_number"]', "MS-ADMIN-44019")
            page.fill('input[name="approved_credit_amount"]', "875.00")
            page.click('button:has-text("Save Claim Update")')

            # 4. Log a 600-minute outage on Google Workspace SSO (<99.0% = 7 service days) & approve 7 service days
            page.goto(base_url + "/")
            page.locator('form[action="/services/workspace.example.org/record-outage"] input[name="downtime_minutes"]').evaluate(
                "el => el.value = '600'"
            )
            page.locator('form[action="/services/workspace.example.org/record-outage"] button').click()
            gws_inc_text = page.locator("main").inner_text()
            assert "7 service days" in gws_inc_text

            page.select_option('select[name="status"]', "credit_approved")
            page.fill('input[name="carrier_ticket_number"]', "GWS-CASE-77012")
            page.fill('input[name="approved_credit_amount"]', "7")
            page.click('button:has-text("Save Claim Update")')

            # 5. Log a 60-minute outage on 21Vianet Azure China (3,000 CNY * 10% = 300.00 CNY) & approve 300.00 CNY
            page.goto(base_url + "/")
            page.locator('form[action="/services/21V-AZURE-CN-01/record-outage"] input[name="downtime_minutes"]').evaluate(
                "el => el.value = '60'"
            )
            page.locator('form[action="/services/21V-AZURE-CN-01/record-outage"] button').click()
            cn_inc_text = page.locator("main").inner_text()
            assert "300.00 CNY" in cn_inc_text
            assert "Azure Monitor Log Analytics" in cn_inc_text

            page.select_option('select[name="status"]', "credit_approved")
            page.fill('input[name="carrier_ticket_number"]', "21V-CN-88001")
            page.fill('input[name="approved_credit_amount"]', "300.00")
            page.click('button:has-text("Save Claim Update")')

            # 6. Verify Dashboard & Monthly CBO Report isolate USD ($875.00), Service Days (+ 7), and CNY (300.00 CNY)!
            page.goto(base_url + "/")
            final_dash = page.locator("main").inner_text()
            assert "$875.00" in final_dash
            assert "+ 7 service days" in final_dash
            assert "300.00 CNY" in final_dash

            page.goto(base_url + "/reports/monthly")
            rep_text = page.locator("main").inner_text()
            assert "Total Approved (USD): $875.00" in rep_text
            assert "Approved Service Days: 7 days" in rep_text
            assert "CNY Subtotals: Est. 300.00 CNY / Approved 300.00 CNY" in rep_text

            prom_resp = page.request.get(base_url + "/metrics")
            assert "sla_punk_approved_credit_usd_total 875.0" in prom_resp.text()
            browser.close()
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)

