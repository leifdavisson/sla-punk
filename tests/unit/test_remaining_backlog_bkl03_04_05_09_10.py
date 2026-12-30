# SPDX-License-Identifier: AGPL-3.0-or-later
"""TDD suite for the final 5 backlog items: BKL-03 (ITSM), BKL-04 (Deep OIDC), BKL-05 (Inbound Mail), BKL-09 (Sparklines/TZ/PDF), BKL-10 (Postgres 19 CI)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import generate_master_key
from sla_punk.cli import run_cli
from sla_punk.exporters import WebhookTargetType, build_webhook_payload
from sla_punk.incidents import ClaimStatus, IncidentRecord
from sla_punk.notifications import process_inbound_carrier_mime_message
from sla_punk.probes import OidcDeepHealthProbe, ProbeResult, get_probe_plugin
from sla_punk.reporting import (
    format_utc_with_display_tz,
    generate_monthly_cbo_report,
    render_inline_svg_sparkline,
    render_monthly_report_pdf,
)
from sla_punk.schema import validate_contract_yaml
from sla_punk.security import sign_vantage_report_hmac
from sla_punk.setup_wizard import (
    SsoConnectorSetupInput,
    SsoProviderType,
    configure_sso_and_provision_sla,
)
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


def test_bkl09_service_detail_svg_sparklines_display_timezone_and_cbo_pdf_export(
    project_root: Path,
    tmp_path: Path,
) -> None:
    # 1. Pure-Python inline SVG sparkline & local display timezone helper
    svg = render_inline_svg_sparkline([11.2, 14.5, 48.9, 12.1], label="Latency", unit="ms")
    assert svg.startswith("<svg") and "<polyline" in svg and "Latency" in svg

    dual_ts = format_utc_with_display_tz("2026-12-29T18:00:00+00:00", "America/Los_Angeles")
    assert "2026-12-29T18:00:00+00:00" in dual_ts
    assert "10:00:00" in dual_ts and ("PST" in dual_ts or "PDT" in dual_ts)

    # 2. `/services/{service_id}` detail page & `/reports/monthly.pdf` binary PDF 1.4 board packet
    db_path = tmp_path / "bkl09.db"
    key = generate_master_key()
    app = create_app(db_path=db_path, templates_root=project_root / "templates", master_key=key)
    client = TestClient(app)
    db = SqliteStorageEngine(db_path)

    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/spectrum_enterprise_dfi.yaml"
    )
    contract.service_identifier = "SPEC-SVG-01"
    db.upsert_contract(contract)

    base = datetime(2026, 12, 29, 18, 0, tzinfo=UTC)
    for idx, rtt in enumerate((12.4, 15.1, 49.8, 11.9)):
        db.record_probe_result(
            "SPEC-SVG-01",
            ProbeResult(
                probe_type="icmp",
                timestamp_utc=base + timedelta(minutes=idx * 3),
                succeeded=True,
                latency_ms=rtt,
                jitter_ms=0.8 + idx * 0.2,
                packet_loss_pct=0.0,
                throughput_mbps=940.0,
                executed_command="ping -c 4 1.1.1.1",
                raw_output="0% packet loss",
            ),
        )

    svc_resp = client.get("/services/SPEC-SVG-01")
    assert svc_resp.status_code == 200
    assert "<svg" in svc_resp.text
    assert "<polyline" in svc_resp.text
    assert "PST" in svc_resp.text or "America/Los_Angeles" in svc_resp.text

    rep = generate_monthly_cbo_report(db, year=2026, month=12)
    pdf_bytes = render_monthly_report_pdf(rep)
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"SPEC-SVG-01" in pdf_bytes
    assert pdf_bytes.rstrip().endswith(b"%%EOF")

    pdf_resp = client.get("/reports/monthly.pdf?year=2026&month=12")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"].startswith("application/pdf")
    assert pdf_resp.content.startswith(b"%PDF-1.4")


def test_bkl03_two_way_itsm_outbound_payloads_and_inbound_signed_ticket_sync(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "bkl03.db"
    key = generate_master_key()
    app = create_app(db_path=db_path, templates_root=project_root / "templates", master_key=key)
    client = TestClient(app)
    db = SqliteStorageEngine(db_path)

    comcast = validate_contract_yaml(
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    )
    comcast.service_identifier = "EDI-ITSM-01"
    db.upsert_contract(comcast)

    now = datetime(2026, 12, 29, 19, 0, tzinfo=UTC)
    inc = IncidentRecord(
        incident_id="INC-ITSM-900",
        service_id="EDI-ITSM-01",
        started_at_utc=now - timedelta(minutes=45),
        last_failure_utc=now,
    )
    db.upsert_incident(inc, now_utc=now, contract=comcast)

    # 1. Verify outbound native payloads across all 5 ITSM platforms
    for ttype in (
        WebhookTargetType.JIRA_SERVICE_MANAGEMENT,
        WebhookTargetType.SERVICENOW,
        WebhookTargetType.ZENDESK,
        WebhookTargetType.HALOPSA,
        WebhookTargetType.FRESHSERVICE,
    ):
        built = build_webhook_payload(ttype, comcast, inc, "$145.00 USD")
        assert "INC-ITSM-900" in str(built)

    # Before ITSM inbound sync, Comcast `ticket_open` urgency banner is active on Dashboard!
    assert "ACTION REQUIRED IMMEDIATELY" in client.get("/").text

    # 2. Unsigned inbound ITSM sync MUST be rejected with 401
    sync_body = {
        "result": {
            "correlation_id": "INC-ITSM-900",
            "u_carrier_ticket": "ETS-774411",
            "close_notes": "Comcast fiber splice restored at aerial pole 14",
        }
    }
    assert client.post("/api/v1/itsm/ticket-sync", json=sync_body).status_code == 401

    # 3. Valid HMAC-signed inbound ServiceNow/Jira/PSA payload updates ticket # & silences red alarm!
    sig = sign_vantage_report_hmac(sync_body, key)
    ok = client.post(
        "/api/v1/itsm/ticket-sync",
        json=sync_body,
        headers={"X-SLA-Punk-Signature": sig},
    )
    assert ok.status_code == 200
    updated = db.get_incident("INC-ITSM-900")
    assert updated is not None
    assert updated["carrier_ticket_number"] == "ETS-774411"
    assert updated["ticket_opened_at_utc"] is not None
    assert updated["status"] == ClaimStatus.RFO_RECEIVED.value
    assert "ACTION REQUIRED IMMEDIATELY" not in client.get("/").text


async def test_bkl04_multi_endpoint_synthetic_oidc_deep_health_probe_catches_token_503(
    project_root: Path,
    tmp_path: Path,
) -> None:
    probe = get_probe_plugin("oidc_deep_health")
    assert isinstance(probe, OidcDeepHealthProbe)

    discovery_url = "https://idp.example.org/.well-known/openid-configuration"
    jwks_url = "https://idp.example.org/oauth2/v2.0/keys"
    token_url = "https://idp.example.org/oauth2/v2.0/token"

    # Case A: Discovery=200, JWKS=200 (1 signing key), Token=400 invalid_client -> HEALTHY!
    def _healthy_idp(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if u == discovery_url:
            return httpx.Response(
                200,
                headers={"x-ms-request-id": "disc-1"},
                json={"issuer": "https://idp.example.org", "jwks_uri": jwks_url, "token_endpoint": token_url},
            )
        if u == jwks_url:
            return httpx.Response(200, json={"keys": [{"kty": "RSA", "kid": "k1"}]})
        if u == token_url and req.method == "POST":
            return httpx.Response(400, headers={"x-ms-request-id": "tok-1"}, json={"error": "invalid_client"})
        return httpx.Response(404)

    ok_res = await OidcDeepHealthProbe(transport=httpx.MockTransport(_healthy_idp)).execute(discovery_url)
    assert ok_res.succeeded is True
    assert ok_res.latency_ms is not None

    # Case B: Discovery=200 (CDN cached!) & JWKS=200, BUT Token endpoint returns HTTP 503 -> BREACH CAUGHT!
    def _brownout_idp(req: httpx.Request) -> httpx.Response:
        if str(req.url) == token_url:
            return httpx.Response(503, headers={"x-ms-request-id": "tok-503"}, text="Token cluster overloaded")
        return _healthy_idp(req)

    fail_res = await OidcDeepHealthProbe(transport=httpx.MockTransport(_brownout_idp)).execute(discovery_url)
    assert fail_res.succeeded is False
    assert fail_res.http_status_code == 503

    # Verify SSO Setup Wizard automatically wires `oidc_deep_health` onto auto-provisioned SSO contracts!
    db = SqliteStorageEngine(tmp_path / "sso_deep.db")
    db.init_schema()
    configure_sso_and_provision_sla(
        setup_input=SsoConnectorSetupInput(
            provider=SsoProviderType.MICROSOFT_ENTRA_ID,
            tenant_or_domain="tenant-deep-1",
            client_id="cid",
            client_secret="sec",
            auto_enable_sso_sla_monitor=True,
        ),
        templates_root=project_root / "templates",
        output_contracts_dir=tmp_path / "c_out",
        storage=db,
        master_key=generate_master_key(),
    )
    c_loaded = db.get_contract("tenant-deep-1")
    assert c_loaded is not None
    assert "oidc_deep_health" in c_loaded.probe_config.lightweight_probes


def test_bkl05_inbound_carrier_mime_ics_maintenance_and_rfo_evidence_chain_freeze(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "bkl05.db"
    key = generate_master_key()
    db = SqliteStorageEngine(db_path)
    db.init_schema()

    spec = validate_contract_yaml(
        project_root / "templates/providers/isp/spectrum_enterprise_dfi.yaml"
    )
    spec.service_identifier = "SPEC-MAIL-01"
    db.upsert_contract(spec)

    t0 = datetime(2026, 12, 29, 15, 0, tzinfo=UTC)
    inc = IncidentRecord(
        incident_id="INC-MAIL-55",
        service_id="SPEC-MAIL-01",
        started_at_utc=t0 - timedelta(hours=3),
        last_failure_utc=t0,
        resolved_at_utc=t0,
        status=ClaimStatus.TICKET_OPENED,
        carrier_ticket_number="ENOC-559900",
    )
    db.upsert_incident(inc, now_utc=t0, contract=spec)

    # Craft a multi-part inbound carrier email containing BOTH an .ics maintenance notice AND RFO for ENOC-559900
    msg = EmailMessage()
    msg["From"] = "enoc-notifications@charter.com"
    msg["To"] = "sla-alerts@example.org"
    msg["Subject"] = "Resolution & RFO for Trouble Ticket ENOC-559900 + Upcoming Splice Window"
    msg["Message-ID"] = "<enoc-559900-rfo@charter.com>"
    msg.set_content(
        "Reason for Outage (RFO): Construction backhoe severed 144-count metro fiber Trunk B. "
        "Splicing completed and BGP session restored at 15:00 UTC."
    )
    ics_bytes = (
        b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\n"
        b"DTSTART:20270105T060000Z\r\nDTEND:20270105T080000Z\r\n"
        b"SUMMARY:Spectrum Permanent Splice Closure CHG-901\r\n"
        b"END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    msg.add_attachment(ics_bytes, maintype="text", subtype="calendar", filename="chg-901.ics")
    msg.add_attachment(b"%PDF-1.4 Fake Carrier RFO PDF", maintype="application", subtype="pdf", filename="RFO_ENOC_559900.pdf")

    eml_file = tmp_path / "inbound_enoc.eml"
    eml_file.write_bytes(msg.as_bytes())

    stats = process_inbound_carrier_mime_message(
        raw_mime_bytes=eml_file.read_bytes(),
        storage=db,
        master_key=key,
        default_service_id="SPEC-MAIL-01",
    )
    assert stats["imported_maintenance_windows"] == 1
    assert stats["matched_rfo_incidents"] == 1

    inc_after = db.get_incident("INC-MAIL-55")
    assert inc_after is not None
    assert inc_after["status"] == ClaimStatus.RFO_RECEIVED.value
    assert "backhoe" in (inc_after["rfo_summary"] or "").lower()

    bundles = db.list_evidence_bundles("INC-MAIL-55")
    assert len(bundles) == 1
    assert bundles[0].provenance == "inbound_carrier_email_rfo"
    assert "RFO_ENOC_559900.pdf" in "\n".join(bundles[0].raw_logs)

    # Also test CLI `sla-punk ingest-email --eml <path> --db <db>`
    eml_file2 = tmp_path / "maint_only.eml"
    msg2 = EmailMessage()
    msg2["From"] = "noc@zayo.com"
    msg2["Subject"] = "Scheduled Maintenance CHG-902"
    msg2.set_content("Planned maintenance attached.")
    msg2.add_attachment(
        b"BEGIN:VCALENDAR\nBEGIN:VEVENT\nDTSTART:20270110T020000Z\nDTEND:20270110T040000Z\nSUMMARY:Zayo Core Upgrade\nEND:VEVENT\nEND:VCALENDAR",
        maintype="text",
        subtype="calendar",
        filename="zayo.ics",
    )
    eml_file2.write_bytes(msg2.as_bytes())
    assert run_cli(["ingest-email", "--eml", str(eml_file2), "--db", str(db_path)]) == 0
    assert len(db.list_maintenance_windows()) == 2
