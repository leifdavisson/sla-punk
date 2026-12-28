# SPDX-License-Identifier: AGPL-3.0-or-later
"""Integration tests for Phase 2.3 & 2.6: M365 Graph OAuth2, Google SMTP Relay & Deadline Reminders."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from sla_punk.evidence import GENESIS_HASH, freeze_evidence_bundle
from sla_punk.incidents import (
    ClaimStatus,
    IncidentRecord,
    compute_claim_deadlines,
    estimate_service_credit,
)
from sla_punk.notifications import (
    GoogleSmtpRelayConfig,
    M365GraphMailConfig,
    build_breach_notification_packages,
    evaluate_due_reminders,
    send_via_google_workspace_relay,
    send_via_m365_graph,
)
from sla_punk.schema import validate_contract_yaml


def test_breach_packages_separate_internal_and_external_and_embed_real_evidence(
    project_root: Path,
) -> None:
    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    )
    contract.service_identifier = "EDI-5550199"
    contract.account_number = "ACCT-COMCAST-77"
    contract.internal_contacts.helpdesk_email = "tier1@punkcorp.org"
    contract.internal_contacts.neteng_email = "noc-internal@punkcorp.org"
    contract.internal_contacts.business_office_email = "cbo@punkcorp.org"
    contract.external_contacts.noc_email = "ets@comcast.example"

    t_start = datetime(2026, 12, 27, 14, 12, 5, tzinfo=UTC)
    t_end = datetime(2026, 12, 27, 14, 48, 5, tzinfo=UTC)
    inc = IncidentRecord(
        incident_id="INC-00042",
        service_id="EDI-5550199",
        started_at_utc=t_start,
        last_failure_utc=t_end,
        resolved_at_utc=t_end,
    )
    bundle = freeze_evidence_bundle(
        bundle_id="EV-00042-1",
        incident_id="INC-00042",
        raw_logs=["PING 8.8.8.8: 4 transmitted, 0 received, 100% packet loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=t_start,
        ntp_clock_offset_ms=0.9,
    )
    credit = estimate_service_credit(
        claimable_downtime_min=inc.downtime_minutes,
        monthly_uptime_pct=99.91,
        contract=contract,
    )
    deadlines = compute_claim_deadlines(t_end, contract.credit_rules)

    # Default: internal emails ONLY (no external email sent unless explicitly opted in)
    pkgs_internal_only = build_breach_notification_packages(
        contract=contract,
        incident=inc,
        evidence_bundles=[bundle],
        credit_estimate=credit,
        deadlines=deadlines,
        direct_notify_external=False,
    )
    audiences = {p.audience for p in pkgs_internal_only}
    assert audiences == {"internal_helpdesk", "internal_cbo"}

    hd_pkg = next(p for p in pkgs_internal_only if p.audience == "internal_helpdesk")
    assert set(hd_pkg.recipients) == {"tier1@punkcorp.org", "noc-internal@punkcorp.org"}
    assert "ACTION REQUIRED IMMEDIATELY" in hd_pkg.body_html
    assert "Outage clock does not start until NOC ticket is opened" in hd_pkg.body_html
    assert "2026-12-27T14:12:05+00:00" in hd_pkg.body_html
    assert "EDI-5550199" in hd_pkg.body_html
    assert len(hd_pkg.attachments) == 1
    assert b"100% packet loss" in hd_pkg.attachments[0].content

    cbo_pkg = next(p for p in pkgs_internal_only if p.audience == "internal_cbo")
    assert cbo_pkg.recipients == ["cbo@punkcorp.org"]
    assert "$145.00" in cbo_pkg.body_html

    # Opt-in external notification adds external_vendor package without leaking internal CBO details
    pkgs_with_ext = build_breach_notification_packages(
        contract=contract,
        incident=inc,
        evidence_bundles=[bundle],
        credit_estimate=credit,
        deadlines=deadlines,
        direct_notify_external=True,
    )
    ext_pkg = next(p for p in pkgs_with_ext if p.audience == "external_vendor")
    assert ext_pkg.recipients == ["ets@comcast.example"]
    assert "cbo@punkcorp.org" not in ext_pkg.body_html


async def test_m365_graph_oauth2_mailer_acquires_token_and_posts_sendmail() -> None:
    captured_requests: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        captured_requests.append(req)
        if "oauth2/v2.0/token" in str(req.url):
            return httpx.Response(200, json={"access_token": "entra-jwt-token-777", "expires_in": 3600})
        if "/sendMail" in str(req.url):
            assert req.headers["Authorization"] == "Bearer entra-jwt-token-777"
            payload = json.loads(req.content.decode("utf-8"))
            assert payload["message"]["subject"] == "[SLA PUNK] Breach Alert"
            assert len(payload["message"]["attachments"]) == 1
            return httpx.Response(202)
        return httpx.Response(404)

    cfg = M365GraphMailConfig(
        tenant_id="1111-2222",
        client_id="app-3333",
        client_secret="secret-4444",
        from_mailbox="sla-alerts@punkcorp.org",
    )
    diag = await send_via_m365_graph(
        config=cfg,
        recipients=["tier1@punkcorp.org"],
        subject="[SLA PUNK] Breach Alert",
        body_html="<p>Real outage at 2026-12-27T14:12:05Z</p>",
        attachments=[("evidence.log", b"PING 100% loss")],
        transport=httpx.MockTransport(handler),
    )
    assert diag.succeeded is True
    assert len(captured_requests) == 2


async def test_m365_graph_returns_clear_diagnostic_on_oauth_failure() -> None:
    def failing_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={"error": "invalid_client", "error_description": "Invalid client secret provided."},
        )

    cfg = M365GraphMailConfig(
        tenant_id="1111-2222",
        client_id="app-3333",
        client_secret="bad-secret",
        from_mailbox="sla-alerts@punkcorp.org",
    )
    diag = await send_via_m365_graph(
        config=cfg,
        recipients=["tier1@punkcorp.org"],
        subject="Test",
        body_html="<p>Test</p>",
        attachments=[],
        transport=httpx.MockTransport(failing_handler),
    )
    assert diag.succeeded is False
    assert "invalid_client" in diag.detail


async def test_google_workspace_smtp_relay_sends_mime_message_to_local_sink() -> None:
    received_data: list[str] = []

    async def smtp_sink(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"220 smtp-relay.gmail.com ESMTP ready\r\n")
        await writer.drain()
        in_data = False
        buf: list[str] = []
        while not reader.at_eof():
            line_bytes = await reader.readline()
            if not line_bytes:
                break
            line = line_bytes.decode("utf-8", errors="replace")
            if in_data:
                if line.strip() == ".":
                    in_data = False
                    received_data.append("".join(buf))
                    writer.write(b"250 2.0.0 OK\r\n")
                    await writer.drain()
                else:
                    buf.append(line)
                continue

            upper = line.upper()
            if upper.startswith(("EHLO", "HELO")):
                writer.write(b"250-smtp-relay.gmail.com\r\n250 SIZE 35882577\r\n")
            elif upper.startswith(("MAIL FROM", "RCPT TO")):
                writer.write(b"250 2.1.0 OK\r\n")
            elif upper.startswith("DATA"):
                in_data = True
                writer.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif upper.startswith("QUIT"):
                writer.write(b"221 2.0.0 Bye\r\n")
                await writer.drain()
                break
            await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(smtp_sink, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        cfg = GoogleSmtpRelayConfig(
            host="127.0.0.1",
            port=port,
            from_address="sla-punk@punkcorp.org",
            use_starttls=False,
            use_implicit_tls=False,
        )
        diag = await send_via_google_workspace_relay(
            config=cfg,
            recipients=["cbo@punkcorp.org"],
            subject="[SLA PUNK] Google Relay Check",
            body_html="<p>Credit exposure: $145.00</p>",
            attachments=[("mtr.json", b'{"hubs":[]}')],
        )
        assert diag.succeeded is True
    finally:
        server.close()
        await server.wait_closed()

    assert len(received_data) == 1
    assert "[SLA PUNK] Google Relay Check" in received_data[0]
    assert "mtr.json" in received_data[0]


def test_deadline_reminder_worker_nags_on_unopened_ticket_clock_and_stops_when_opened(
    project_root: Path,
) -> None:
    comcast = validate_contract_yaml(
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    )
    t0 = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
    inc_detected = {
        "incident_id": "INC-00099",
        "service_identifier": comcast.service_identifier,
        "started_at_utc": t0.isoformat(),
        "last_failure_utc": (t0 + timedelta(minutes=20)).isoformat(),
        "resolved_at_utc": None,
        "status": ClaimStatus.DETECTED.value,
        "carrier_ticket_number": None,
    }

    # 35 minutes after detection with no Carrier Ticket # -> fires urgent ticket_open_clock_nag!
    reminders = evaluate_due_reminders(
        incident_row=inc_detected,
        contract=comcast,
        now_utc=t0 + timedelta(minutes=35),
    )
    assert any(r.reminder_type == "ticket_open_clock_nag" for r in reminders)

    # Once Help Desk logs Carrier Ticket # and sets status=ticket_opened -> nag stops!
    inc_opened = {**inc_detected, "status": ClaimStatus.TICKET_OPENED.value, "carrier_ticket_number": "ETS-999"}
    reminders_after_ticket = evaluate_due_reminders(
        incident_row=inc_opened,
        contract=comcast,
        now_utc=t0 + timedelta(minutes=45),
    )
    assert not any(r.reminder_type == "ticket_open_clock_nag" for r in reminders_after_ticket)

    # 20 hours before 30-day claim window closes -> fires 24h claim deadline reminder!
    inc_near_deadline = {
        **inc_opened,
        "resolved_at_utc": t0.isoformat(),
    }
    reminders_24h = evaluate_due_reminders(
        incident_row=inc_near_deadline,
        contract=comcast,
        now_utc=t0 + timedelta(days=29, hours=4),
    )
    assert any(r.reminder_type == "claim_deadline_24h" for r in reminders_24h)

    # Once CBO marks credit_claimed -> all claim reminders stop!
    inc_claimed = {**inc_near_deadline, "status": ClaimStatus.CREDIT_CLAIMED.value}
    assert evaluate_due_reminders(inc_claimed, comcast, t0 + timedelta(days=29, hours=4)) == []
