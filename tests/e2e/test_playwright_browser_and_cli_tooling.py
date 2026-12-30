# SPDX-License-Identifier: AGPL-3.0-or-later
"""Playwright headless Chromium E2E suite & multi-SKU / hash-password CLI tooling tests."""

from __future__ import annotations

import http.server
import os
import socket
import subprocess
import threading
import time
import zipfile
from pathlib import Path

import pytest

from sla_punk.auth_and_mail import generate_master_key, verify_break_glass_password
from sla_punk.cli import run_cli
from sla_punk.storage import SqliteStorageEngine


def test_cli_hash_password_and_multi_sku_schedule_preview_and_probe_run(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    # 1. `sla-punk hash-password --password <pw>` outputs a valid RFC 7914 scrypt hash
    rc_hash = run_cli(["hash-password", "--password", "BreakGlass-Offline-99!"])
    assert rc_hash == 0
    encoded = capsys.readouterr().out.strip()
    assert encoded.startswith("scrypt$16384$8$1$")
    assert verify_break_glass_password("BreakGlass-Offline-99!", encoded) is True

    # 2. Multi-SKU `monitored_services:` YAML works in `validate`, `schedule preview`, AND `probe run`!
    class OkHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("X-Request-Id", "multi-req-1")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, *args: object) -> None:
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OkHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        multi_yaml = tmp_path / "multi_bundle.yaml"
        multi_yaml.write_text(
            f"""```yaml
monitored_services:
  - name: "Multi Web Portal"
    service_category: "web_app"
    provider: "Acme Cloud"
    sla_tier_mode: "best_effort"
    service_identifier: "MULTI-WEB-1"
    probe_config:
      target: "http://127.0.0.1:{port}/health"
      lightweight_probes: ["http_endpoint"]
  - name: "Multi API Gateway"
    service_category: "api_provider"
    provider: "Acme Cloud"
    sla_tier_mode: "best_effort"
    service_identifier: "MULTI-API-2"
    probe_config:
      target: "http://127.0.0.1:{port}/health"
      lightweight_probes: ["http_endpoint"]
```
**Trailing LLM notes ignored!**
""",
            encoding="utf-8",
        )
        db_path = tmp_path / "multi.db"
        assert run_cli(["validate", str(multi_yaml)]) == 0
        assert run_cli(["schedule", "preview", str(multi_yaml)]) == 0
        assert run_cli(["probe", "run", "--contract", str(multi_yaml), "--db", str(db_path)]) == 0

        db = SqliteStorageEngine(db_path)
        assert len(db.get_recent_probe_results("MULTI-WEB-1")) == 1
        assert len(db.get_recent_probe_results("MULTI-API-2")) == 1
    finally:
        srv.shutdown()


def test_playwright_real_browser_full_webui_offline_resilience_and_punk_zine(
    project_root: Path,
    tmp_path: Path,
) -> None:
    pw_api = pytest.importorskip("playwright.sync_api")
    sync_playwright = pw_api.sync_playwright

    # 1. Start local target HTTP server for live "Probe Now" execution
    class TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Request-Id", "pw-trace-777")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')

        def log_message(self, *args: object) -> None:
            pass

    target_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    target_port = target_srv.server_address[1]
    threading.Thread(target=target_srv.serve_forever, daemon=True).start()

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        app_port = s.getsockname()[1]

    # Generate Break-Glass password hash via CLI subprocess just like a real sysadmin
    bg_pw = "PunkRock-BreakGlass-2026!"
    hash_proc = subprocess.run(
        ["python3", "-m", "sla_punk.cli", "hash-password", "--password", bg_pw],
        cwd=project_root,
        env={**os.environ, "PYTHONPATH": "src"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert hash_proc.returncode == 0, hash_proc.stderr
    bg_hash = hash_proc.stdout.strip()

    env = {
        **os.environ,
        "PYTHONPATH": "src",
        "SLA_PUNK_MASTER_KEY": generate_master_key(),
        "SLA_PUNK_BREAKGLASS_USER": "punkadmin",
        "SLA_PUNK_BREAKGLASS_PASSWORD_HASH": bg_hash,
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
            str(tmp_path / "pw_e2e.sqlite3"),
            "--enforce-auth",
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

    external_requests: list[str] = []
    page_js_errors: list[str] = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            ctx = browser.new_context(accept_downloads=True)
            page = ctx.new_page()

            def _track_req(req: object) -> None:
                url = getattr(req, "url", "")
                if url.startswith(("http://", "https://")) and not url.startswith(base_url):
                    external_requests.append(url)

            page.on("request", _track_req)
            page.on("pageerror", lambda err: page_js_errors.append(str(err)))

            # A. Unauthenticated access redirects to /auth/login with ZERO external CDN requests!
            page.goto(base_url + "/")
            assert "/auth/login" in page.url
            assert external_requests == [], f"Portal made external WAN requests during offline login: {external_requests}"

            # B. Wrong Break-Glass password stays on styled /auth/login form with clear error banner
            page.fill('input[name="username"]', "punkadmin")
            page.fill('input[name="password"]', "wrong-password")
            page.click('button:has-text("Break-Glass Sign In")')
            assert "Invalid break-glass" in page.locator("main").inner_text()
            assert page.locator('input[name="username"]').count() == 1

            # C. Valid Break-Glass login lands on clean Office Dashboard showing "31 provider presets" + first-boot rotation bar
            page.fill('input[name="username"]', "punkadmin")
            page.fill('input[name="password"]', bg_pw)
            page.click('button:has-text("Break-Glass Sign In")')
            page.wait_for_url(base_url + "/")
            assert "punkadmin (neteng)" in page.locator("header").inner_text()
            assert "31 provider presets" in page.locator("main").inner_text()
            assert "Rotate Break-Glass Password" in page.locator("main").inner_text()

            # Rotate Break-Glass password right inside the browser -> warning bar disappears!
            rotated_pw = "PunkRock-Rotated-2027!"
            page.fill('input[name="current_password"]', bg_pw)
            page.fill('input[name="new_password"]', rotated_pw)
            page.click('button:has-text("Rotate Break-Glass Password")')
            page.wait_for_url(base_url + "/")
            assert "Rotate Break-Glass Password" not in page.locator("main").inner_text()

            # C2. Exercise v0.2.0 /admin/maintenance (.ics calendar import) & /admin/webhooks (encrypted Uptime Kuma target)
            page.click('a[href="/admin/maintenance"]')
            page.wait_for_url(base_url + "/admin/maintenance")
            ics_sample = (
                "BEGIN:VCALENDAR\nBEGIN:VEVENT\n"
                "DTSTART:20261231T020000Z\nDTEND:20261231T040000Z\n"
                "SUMMARY:Playwright Carrier Splice CHG-77\nEND:VEVENT\nEND:VCALENDAR"
            )
            page.fill('textarea[name="ics_content"]', ics_sample)
            page.click('button:has-text("Import .ics Calendar Windows")')
            page.wait_for_url(base_url + "/admin/maintenance")
            assert "Playwright Carrier Splice CHG-77" in page.locator("main").inner_text()

            page.click('a[href="/admin/webhooks"]')
            page.wait_for_url(base_url + "/admin/webhooks")
            page.fill('input[name="name"]', "Playwright Uptime Kuma Push")
            page.select_option('select[name="target_type"]', "uptime_kuma")
            page.fill('input[name="url"]', "https://kuma.local/api/push/SECRET-PW-KUMA-TOKEN")
            page.click('button:has-text("Save Encrypted Webhook Target")')
            page.wait_for_url(base_url + "/admin/webhooks")
            page.fill('input[name="name"]', "Playwright ServiceNow ITSM")
            page.select_option('select[name="target_type"]', "servicenow")
            page.fill('input[name="url"]', "https://instance.service-now.com/api/now/table/incident")
            page.click('button:has-text("Save Encrypted Webhook Target")')
            page.wait_for_url(base_url + "/admin/webhooks")
            wh_html = page.content()
            assert "Playwright Uptime Kuma Push" in wh_html
            assert "Playwright ServiceNow ITSM" in wh_html
            assert "SECRET-PW-KUMA-TOKEN" not in wh_html

            # D. Contract Import Page: Copy buttons update state cleanly even without clipboard permission
            page.click('a[href="/contracts/new"]')
            page.wait_for_url(base_url + "/contracts/new")
            page.fill("#services-filter-input", "ExpressRoute, Microsoft 365")
            page.click("#btn-copy-prompt")
            page.wait_for_function(
                "document.getElementById('btn-copy-prompt').textContent.includes('Copied')"
            )
            page.click("#btn-copy-test-plan-prompt")
            page.wait_for_function(
                "document.getElementById('btn-copy-test-plan-prompt').textContent.includes('Copied')"
            )

            # E. Invalid YAML shows Plain-English error card; valid YAML imports & runs live "Probe Now"
            page.fill("#yaml-import-box", "monitored_service:\n  name: ''\n  service_category: 'nope'\n")
            page.click('button:has-text("Save Contract to Dashboard")')
            assert "Almost there!" in page.locator("main").inner_text()

            valid_yaml = f"""```yaml
monitored_service:
  name: "Playwright Live API"
  service_category: "api_provider"
  provider: "Local Test Cloud"
  sla_tier_mode: "contractual"
  service_identifier: "PW-API-01"
  account_number: "ACCT-9001"
  billing:
    monthly_recurring_charge: "$1,450.00"
    currency: "USD"
  probe_config:
    target: "http://127.0.0.1:{target_port}/healthz"
    recommended_interval_sec: 300
    breach_consecutive_failures: 2
    lightweight_probes: ["http_endpoint"]
    http_config:
      method: "GET"
      expected_status_codes: [200]
      expected_body_substring: "ok"
      capture_response_headers: ["x-request-id"]
  sla_targets:
    availability_pct: "99.99%"
    max_latency_ms: 500
  credit_rules:
    clock_starts_on: "ticket_open"
    credit_issuance: "manual_claim"
    credit_unit: "pct_mrc"
    claim_window_days: 30
    monthly_credit_cap_pct: 50
    credit_tiers:
      - downtime_min: 10
        credit_value: 10
  internal_contacts:
    helpdesk_email: "hd@example.org"
    business_office_email: "cbo@example.org"
```"""
            page.fill("#yaml-import-box", valid_yaml)
            page.click('button:has-text("Save Contract to Dashboard")')
            page.wait_for_url(base_url + "/")
            page.click('button:has-text("Probe Now")')
            page.wait_for_url(base_url + "/")
            page.click('button:has-text("Probe Now")')
            page.wait_for_url(base_url + "/")
            assert "UP" in page.locator("main").inner_text()

            # E2. Service Detail Page (`/services/PW-API-01`): Zero-CDN inline SVG sparklines + dual UTC/local TZ
            page.click('a[href="/services/PW-API-01"]')
            page.wait_for_url(base_url + "/services/PW-API-01")
            assert page.locator("svg polyline").count() >= 1
            assert "Display Timezone:" in page.locator("main").inner_text()
            page.click('a:has-text("Back to Dashboard")')
            page.wait_for_url(base_url + "/")

            # F. Log Breach -> Verify urgent ticket banner -> Approve $145.00 credit -> Verify Audit Trail & ZIP
            page.click('button:has-text("Log Breach")')
            assert "ACTION REQUIRED IMMEDIATELY" in page.locator("main").inner_text()

            page.select_option('select[name="status"]', "credit_approved")
            page.fill('input[name="carrier_ticket_number"]', "TKT-PW-100")
            page.fill('input[name="rfo_summary"]', "Verified in headless Chromium")
            page.fill('input[name="approved_credit_amount"]', "145.00")
            page.click('button:has-text("Save Claim Update")')
            main_after = page.locator("main").inner_text()
            assert "ACTION REQUIRED IMMEDIATELY" not in main_after
            assert "punkadmin" in main_after and "break_glass" in main_after

            with page.expect_download() as zip_dl:
                page.click('a:has-text("Download SHA-256 Arbitration ZIP")')
            zip_path = tmp_path / zip_dl.value.suggested_filename
            zip_dl.value.save_as(str(zip_path))
            unzip_dir = tmp_path / "pw_unzip"
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(unzip_dir)
            assert (unzip_dir / "FRE_902_13_14_CERTIFICATION.txt").is_file()
            assert (unzip_dir / "evidence_public_key.pem").is_file()
            chk = subprocess.run(
                ["sha256sum", "-c", "sha256sums.txt"],
                cwd=unzip_dir,
                capture_output=True,
                text=True,
                check=False,
            )
            assert chk.returncode == 0, chk.stdout + chk.stderr

            # G. Monthly Report CSV + Executive PDF Board Packet, Sign Out, and Punk Zine Landing Page (`docs/index.html`)
            page.click('a[href="/reports/monthly"]')
            with page.expect_download() as csv_dl:
                page.click('a:has-text("Download CSV")')
            csv_path = tmp_path / csv_dl.value.suggested_filename
            csv_dl.value.save_as(str(csv_path))
            assert "PW-API-01" in csv_path.read_text(encoding="utf-8")

            with page.expect_download() as pdf_dl:
                page.click('a:has-text("Download Executive PDF")')
            pdf_path = tmp_path / pdf_dl.value.suggested_filename
            pdf_dl.value.save_as(str(pdf_path))
            pdf_bytes = pdf_path.read_bytes()
            assert pdf_bytes.startswith(b"%PDF-1.4")
            assert b"PW-API-01" in pdf_bytes
            assert pdf_bytes.rstrip().endswith(b"%%EOF")

            page.click('a[href="/auth/logout"]')
            page.wait_for_url(base_url + "/auth/login")

            zine_uri = (project_root / "docs/index.html").resolve().as_uri()
            page.goto(zine_uri)
            assert "31 Provider Presets" in page.content()

            assert external_requests == [], f"Unexpected external WAN requests: {external_requests}"
            assert page_js_errors == [], f"JavaScript runtime exceptions: {page_js_errors}"
            browser.close()
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)
        target_srv.shutdown()
