# SPDX-License-Identifier: AGPL-3.0-or-later
"""M365 Graph OAuth2 & Google Workspace SMTP Relays, Breach Draft Builder & Reminder Worker."""

from __future__ import annotations

import asyncio
import base64
import email.policy
import hashlib
import html
import os
import smtplib
import ssl
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.message import EmailMessage
from email.parser import BytesParser
from typing import Any

import httpx

from sla_punk.evidence import (
    LEGAL_EVIDENTIARY_NOTICE,
    ArbitrationEvidenceBundle,
    compute_contract_sha256,
    current_vantage_hostname,
    derive_ed25519_private_key_pem_from_master_key,
    freeze_evidence_bundle,
    read_local_ntp_status,
)
from sla_punk.incidents import (
    ClaimStatus,
    CreditEstimate,
    IncidentRecord,
    compute_claim_deadlines,
)
from sla_punk.scheduler import parse_ics_maintenance_windows
from sla_punk.schema import (
    ClockStartsOn,
    CreditIssuance,
    CreditUnit,
    MonitoredServiceContract,
    SlaTierMode,
)


@dataclass(frozen=True, slots=True)
class EmailAttachment:
    filename: str
    content: bytes
    content_type: str = "text/plain"


@dataclass(frozen=True, slots=True)
class NotificationPackage:
    audience: str  # "internal_helpdesk" | "internal_cbo" | "external_vendor"
    recipients: list[str]
    subject: str
    body_html: str
    attachments: list[EmailAttachment] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class MailSendDiagnostic:
    succeeded: bool
    transport: str
    detail: str


@dataclass(frozen=True, slots=True)
class M365GraphMailConfig:
    tenant_id: str
    client_id: str
    client_secret: str
    from_mailbox: str
    graph_base_url: str = "https://graph.microsoft.com/v1.0"


@dataclass(frozen=True, slots=True)
class GoogleSmtpRelayConfig:
    host: str = "smtp-relay.gmail.com"
    port: int = 587
    from_address: str = "sla-punk@example.org"
    use_starttls: bool = True
    use_implicit_tls: bool = False
    username: str | None = None
    password: str | None = None


@dataclass(frozen=True, slots=True)
class DueReminder:
    incident_id: str
    reminder_type: str
    recipients: list[str]
    subject: str
    detail: str


def _format_credit_display(credit: CreditEstimate, credit_unit_mode: CreditUnit | None = None) -> str:
    if not credit.eligible:
        return "Not eligible (Best-Effort / below threshold)"
    if credit.credit_unit == "service_days":
        return f"{credit.credit_amount:g} extra service days"
    discretionary = (
        " (or vendor-discretionary service days)"
        if credit_unit_mode == CreditUnit.PCT_MRC_OR_SERVICE_DAYS
        else ""
    )
    if credit.credit_unit == "USD":
        return f"${credit.credit_amount:,.2f} USD ({credit.matched_credit_value:g}% MRC){discretionary}"
    return f"{credit.credit_amount:,.2f} {credit.credit_unit} ({credit.matched_credit_value:g}% MRC){discretionary}"


def build_breach_notification_packages(
    contract: MonitoredServiceContract,
    incident: IncidentRecord,
    evidence_bundles: list[ArbitrationEvidenceBundle],
    credit_estimate: CreditEstimate,
    deadlines: dict[str, datetime | None],
    direct_notify_external: bool = False,
) -> list[NotificationPackage]:
    """Build strictly separated Internal (Help Desk, CBO) and optional External (NOC/CSP) email packages."""
    raw_evidence_text = "\n\n".join(
        f"=== Bundle {b.bundle_id} @ {b.created_at_utc} (NTP offset {b.ntp_clock_offset_ms} ms) ===\n"
        f"SHA-256 Chain: {b.chain_sha256}\n" + "\n".join(b.raw_logs)
        for b in evidence_bundles
    )
    evidence_attachment = EmailAttachment(
        filename=f"{incident.incident_id}_arbitration_evidence.log",
        content=raw_evidence_text.encode("utf-8"),
    )

    esc = html.escape
    started_iso = incident.started_at_utc.isoformat()
    end_iso = (incident.resolved_at_utc or incident.last_failure_utc).isoformat()
    credit_str = _format_credit_display(credit_estimate, contract.credit_rules.credit_unit)

    urgency_banner = ""
    if (
        contract.credit_rules.clock_starts_on == ClockStartsOn.TICKET_OPEN
        and incident.status == ClaimStatus.DETECTED
        and not incident.carrier_ticket_number
    ):
        urgency_banner = (
            '<div style="background:#b91c1c;color:#fff;padding:12px;font-weight:bold;">'
            "ACTION REQUIRED IMMEDIATELY — Outage clock does not start until NOC ticket is opened!"
            "</div>"
        )

    ext = contract.external_contacts
    vendor_channel = (
        ext.reseller_csp_email
        or ext.noc_email
        or ext.support_portal_url
        or ext.noc_phone
        or "Vendor Support Portal"
    )

    ticket_deadline_iso = (
        deadlines["ticket_open_deadline"].isoformat() if deadlines.get("ticket_open_deadline") else "Immediate"
    )
    notice_deadline_iso = (
        deadlines["initial_notice_deadline"].isoformat()
        if deadlines.get("initial_notice_deadline")
        else "N/A"
    )
    claim_deadline_iso = (
        deadlines["final_claim_deadline"].isoformat() if deadlines.get("final_claim_deadline") else "N/A"
    )

    hd_recipients = [contract.internal_contacts.helpdesk_email]
    if (
        contract.internal_contacts.neteng_email
        and contract.internal_contacts.neteng_email not in hd_recipients
    ):
        hd_recipients.append(contract.internal_contacts.neteng_email)

    portal_items = ""
    if ext.support_portal_url:
        portal_items += f'<li><strong>Support Portal:</strong> <a href="{esc(ext.support_portal_url)}">{esc(ext.support_portal_url)}</a></li>'
    for p_label, p_url in ext.additional_support_portals.items():
        portal_items += f'<li><strong>{esc(p_label)} Portal:</strong> <a href="{esc(p_url)}">{esc(p_url)}</a></li>'
    if ext.billing_dispute_email:
        portal_items += f"<li><strong>Billing Dispute Contact:</strong> {esc(ext.billing_dispute_email)}</li>"
    if ext.account_rep_email:
        portal_items += f"<li><strong>Account Representative:</strong> {esc(ext.account_rep_email)}</li>"

    hd_html = f"""
    {urgency_banner}
    <h2>[SLA PUNK] SLA Breach Detected — {esc(contract.name)} ({esc(contract.provider)})</h2>
    <ul>
      <li><strong>Incident ID:</strong> {esc(incident.incident_id)}</li>
      <li><strong>Service / Circuit ID:</strong> {esc(contract.service_identifier)}</li>
      <li><strong>Account Number:</strong> {esc(contract.account_number or "N/A")}</li>
      <li><strong>Measured Outage Start (UTC):</strong> {esc(started_iso)}</li>
      <li><strong>Latest / Resolved Timestamp (UTC):</strong> {esc(end_iso)}</li>
      <li><strong>Measured Duration:</strong> {incident.downtime_minutes:.1f} minutes</li>
      <li><strong>Vendor Escalation Target:</strong> {esc(vendor_channel)} (Phone: {esc(ext.noc_phone or "N/A")})</li>
      <li><strong>Initial Notice / Claim Deadlines (UTC):</strong> Notice: <code>{esc(notice_deadline_iso)}</code> | Final Claim: <code>{esc(claim_deadline_iso)}</code></li>
      {portal_items}
    </ul>
    <h3>Help Desk Next-Steps Checklist</h3>
    <ol>
      <li>Open a trouble ticket with <strong>{esc(contract.provider)}</strong> before <code>{esc(ticket_deadline_iso)}</code>.</li>
      <li>Attach the enclosed tamper-evident diagnostic log (<code>{esc(evidence_attachment.filename)}</code>).</li>
      <li>Enter the Vendor Ticket # in the SLA PUNK Web UI to pause urgent ticket-clock reminders.</li>
      <li>Request a formal Reason for Outage (RFO) upon restoration.</li>
    </ol>
    {
        "<h3>Mandatory Vendor Claim Evidence (Omission Results in Rejection)</h3><ul>"
        + "".join(f"<li>{esc(item)}</li>" for item in contract.credit_rules.required_claim_fields)
        + "</ul>"
        if contract.credit_rules.required_claim_fields
        else ""
    }
    <h3>Pre-Filled Vendor NOC / Support Draft</h3>
    <pre>Subject: Outage / SLA Degradation — {esc(contract.service_identifier)} (Account {esc(contract.account_number or "N/A")})
Please open a Priority 1 trouble ticket for {esc(contract.service_identifier)}.
Measured Outage Window (UTC): {esc(started_iso)} through {esc(end_iso)} ({incident.downtime_minutes:.1f} min).
Target Probed: {esc(contract.probe_config.target or "N/A")}
Raw diagnostic logs and SHA-256 verification digests are attached.</pre>
    <p style="font-size:0.8rem;color:#64748b;margin-top:0.75rem;">{esc(LEGAL_EVIDENTIARY_NOTICE)}</p>
    """.strip()

    packages: list[NotificationPackage] = [
        NotificationPackage(
            audience="internal_helpdesk",
            recipients=hd_recipients,
            subject=f"[SLA PUNK] ACTION REQUIRED: {contract.name} ({contract.service_identifier}) Breach",
            body_html=hd_html,
            attachments=[evidence_attachment],
        )
    ]

    if (
        contract.internal_contacts.business_office_email
        and contract.sla_tier_mode == SlaTierMode.CONTRACTUAL
    ):
        cbo_action = (
            "Verify automatic credit appears on the next monthly invoice."
            if contract.credit_rules.credit_issuance == CreditIssuance.AUTOMATIC_VERIFY
            else f"Submit formal SLA credit claim before {esc(claim_deadline_iso)} "
            f"(Initial notice deadline: {esc(notice_deadline_iso)})."
        )
        cbo_html = f"""
        <h2>[SLA PUNK] Business Office SLA Credit Exposure — {esc(contract.name)}</h2>
        <ul>
          <li><strong>Incident ID:</strong> {esc(incident.incident_id)}</li>
          <li><strong>Provider:</strong> {esc(contract.provider)} (Account: {esc(contract.account_number or "N/A")})</li>
          <li><strong>Service / Circuit ID:</strong> {esc(contract.service_identifier)}</li>
          <li><strong>Outage Window (UTC):</strong> {esc(started_iso)} to {esc(end_iso)} ({incident.downtime_minutes:.1f} min)</li>
          <li><strong>Estimated Service Credit:</strong> <strong>{esc(credit_str)}</strong></li>
          <li><strong>Required Billing Action:</strong> {cbo_action}</li>
        </ul>
        """.strip()
        packages.append(
            NotificationPackage(
                audience="internal_cbo",
                recipients=[contract.internal_contacts.business_office_email],
                subject=f"[SLA PUNK] Credit Exposure ({credit_str}): {contract.name}",
                body_html=cbo_html,
                attachments=[evidence_attachment],
            )
        )

    external_target = ext.reseller_csp_email or ext.noc_email
    if direct_notify_external and external_target:
        ext_html = f"""
        <p>Hello {esc(contract.provider)} Support,</p>
        <p>Please open an outage trouble ticket and log SLA notice for:</p>
        <ul>
          <li><strong>Service / Circuit ID:</strong> {esc(contract.service_identifier)}</li>
          <li><strong>Account Number:</strong> {esc(contract.account_number or "N/A")}</li>
          <li><strong>Measured Outage Start (UTC):</strong> {esc(started_iso)}</li>
          <li><strong>Latest / Resolved Timestamp (UTC):</strong> {esc(end_iso)}</li>
        </ul>
        <p>Tamper-evident probe logs are attached.</p>
        """.strip()
        packages.append(
            NotificationPackage(
                audience="external_vendor",
                recipients=[external_target],
                subject=f"Outage Report & SLA Notice — {contract.service_identifier}",
                body_html=ext_html,
                attachments=[evidence_attachment],
            )
        )

    return packages


async def send_via_m365_graph(
    config: M365GraphMailConfig,
    recipients: list[str],
    subject: str,
    body_html: str,
    attachments: list[tuple[str, bytes]],
    transport: httpx.AsyncBaseTransport | None = None,
) -> MailSendDiagnostic:
    """Send email via Microsoft Graph `Mail.Send` using Entra ID OAuth 2.0 Client Credentials."""
    token_url = f"https://login.microsoftonline.com/{config.tenant_id}/oauth2/v2.0/token"
    send_url = f"{config.graph_base_url.rstrip('/')}/users/{config.from_mailbox}/sendMail"

    try:
        async with httpx.AsyncClient(transport=transport, timeout=15.0) as client:
            tok_resp = await client.post(
                token_url,
                data={
                    "client_id": config.client_id,
                    "client_secret": config.client_secret,
                    "scope": "https://graph.microsoft.com/.default",
                    "grant_type": "client_credentials",
                },
            )
            if tok_resp.status_code != 200:
                return MailSendDiagnostic(
                    succeeded=False,
                    transport="m365_graph",
                    detail=f"Entra ID token exchange failed (HTTP {tok_resp.status_code}): {tok_resp.text}",
                )

            access_token = tok_resp.json()["access_token"]
            graph_attachments: list[dict[str, Any]] = [
                {
                    "@odata.type": "#microsoft.graph.fileAttachment",
                    "name": fname,
                    "contentType": "text/plain",
                    "contentBytes": base64.b64encode(raw).decode("ascii"),
                }
                for fname, raw in attachments
            ]
            payload = {
                "message": {
                    "subject": subject,
                    "body": {"contentType": "HTML", "content": body_html},
                    "toRecipients": [{"emailAddress": {"address": addr}} for addr in recipients],
                    "attachments": graph_attachments,
                },
                "saveToSentItems": True,
            }
            mail_resp = await client.post(
                send_url,
                headers={"Authorization": f"Bearer {access_token}"},
                json=payload,
            )
            if mail_resp.status_code not in (200, 202):
                return MailSendDiagnostic(
                    succeeded=False,
                    transport="m365_graph",
                    detail=f"Graph sendMail failed (HTTP {mail_resp.status_code}): {mail_resp.text}",
                )
            return MailSendDiagnostic(
                succeeded=True,
                transport="m365_graph",
                detail=f"Accepted by Microsoft Graph for {len(recipients)} recipient(s).",
            )
    except httpx.HTTPError as exc:
        return MailSendDiagnostic(
            succeeded=False,
            transport="m365_graph",
            detail=f"Microsoft Graph transport error: {exc}",
        )


def _send_smtp_sync(
    config: GoogleSmtpRelayConfig,
    msg: EmailMessage,
) -> MailSendDiagnostic:
    try:
        context = ssl.create_default_context()
        if config.use_implicit_tls:
            smtp: smtplib.SMTP = smtplib.SMTP_SSL(config.host, config.port, timeout=15.0, context=context)
        else:
            smtp = smtplib.SMTP(config.host, config.port, timeout=15.0)

        with smtp:
            smtp.ehlo()
            if config.use_starttls and not config.use_implicit_tls:
                smtp.starttls(context=context)
                smtp.ehlo()
            if config.username and config.password:
                smtp.login(config.username, config.password)
            smtp.send_message(msg)
        return MailSendDiagnostic(
            succeeded=True,
            transport="google_workspace_relay",
            detail=f"Delivered via {config.host}:{config.port}.",
        )
    except (smtplib.SMTPException, OSError) as exc:
        return MailSendDiagnostic(
            succeeded=False,
            transport="google_workspace_relay",
            detail=f"SMTP relay error ({config.host}:{config.port}): {exc}",
        )


async def send_via_google_workspace_relay(
    config: GoogleSmtpRelayConfig,
    recipients: list[str],
    subject: str,
    body_html: str,
    attachments: list[tuple[str, bytes]],
) -> MailSendDiagnostic:
    """Send MIME email via Google Workspace `smtp-relay.gmail.com` (Ports 587 STARTTLS, 465 SSL, or 25 IP-allowlist)."""
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = config.from_address
    msg["To"] = ", ".join(recipients)
    msg.set_content("View this SLA PUNK alert in an HTML-capable mail client.")
    msg.add_alternative(body_html, subtype="html")

    for filename, content in attachments:
        msg.add_attachment(content, maintype="text", subtype="plain", filename=filename)

    return await asyncio.to_thread(_send_smtp_sync, config, msg)


def evaluate_due_reminders(
    incident_row: dict[str, Any],
    contract: MonitoredServiceContract,
    now_utc: datetime,
    ticket_nag_after_minutes: int = 30,
) -> list[DueReminder]:
    """Evaluate active reminders for unopened `ticket_open` clocks and expiring SLA claim windows."""
    if contract.sla_tier_mode in (SlaTierMode.BEST_EFFORT, SlaTierMode.UMBRELLA_TEMPLATE):
        return []

    status = ClaimStatus(incident_row["status"])
    terminal_statuses = {
        ClaimStatus.CREDIT_CLAIMED,
        ClaimStatus.INVOICE_VERIFIED,
        ClaimStatus.CREDIT_APPROVED,
        ClaimStatus.CLOSED_EXCLUDED,
    }
    if status in terminal_statuses:
        return []

    reminders: list[DueReminder] = []
    started = datetime.fromisoformat(incident_row["started_at_utc"])
    inc_id = str(incident_row["incident_id"])

    # 1. Urgent 30-min nag if carrier outage clock doesn't start until NOC ticket is opened!
    if (
        contract.credit_rules.clock_starts_on == ClockStartsOn.TICKET_OPEN
        and status == ClaimStatus.DETECTED
        and not incident_row.get("carrier_ticket_number")
        and (now_utc - started).total_seconds() >= ticket_nag_after_minutes * 60
    ):
        reminders.append(
            DueReminder(
                incident_id=inc_id,
                reminder_type="ticket_open_clock_nag",
                recipients=[contract.internal_contacts.helpdesk_email],
                subject=f"[URGENT] Open {contract.provider} Ticket Now — SLA Clock Not Running ({inc_id})",
                detail=(
                    f"{contract.name} ({contract.service_identifier}) has been in breach since "
                    f"{started.isoformat()}, and {contract.provider}'s SLA clock only starts at ticket creation."
                ),
            )
        )

    # 2. Claim-window countdown reminders (24h, 72h, 168h before final_claim_deadline)
    if contract.credit_rules.credit_issuance == CreditIssuance.AUTOMATIC_VERIFY:
        return reminders

    anchor_str = incident_row.get("resolved_at_utc") or incident_row.get("last_failure_utc")
    if anchor_str:
        anchor_dt = datetime.fromisoformat(anchor_str)
        deadlines = compute_claim_deadlines(anchor_dt, contract.credit_rules)
        final_dl = deadlines.get("final_claim_deadline")
        if final_dl is not None:
            hours_left = (final_dl - now_utc).total_seconds() / 3600.0
            cbo_or_hd = [
                contract.internal_contacts.business_office_email
                or contract.internal_contacts.helpdesk_email
            ]
            if 0 < hours_left <= 24:
                reminders.append(
                    DueReminder(
                        incident_id=inc_id,
                        reminder_type="claim_deadline_24h",
                        recipients=cbo_or_hd,
                        subject=f"[24H DEADLINE] File SLA Credit Claim for {contract.name} ({inc_id})",
                        detail=f"Claim window closes at {final_dl.isoformat()} ({hours_left:.1f}h remaining).",
                    )
                )
            elif 24 < hours_left <= 72:
                reminders.append(
                    DueReminder(
                        incident_id=inc_id,
                        reminder_type="claim_deadline_72h",
                        recipients=cbo_or_hd,
                        subject=f"[3-DAY DEADLINE] File SLA Credit Claim for {contract.name} ({inc_id})",
                        detail=f"Claim window closes at {final_dl.isoformat()} ({hours_left:.1f}h remaining).",
                    )
                )
            elif 72 < hours_left <= 168:
                reminders.append(
                    DueReminder(
                        incident_id=inc_id,
                        reminder_type="claim_deadline_168h",
                        recipients=cbo_or_hd,
                        subject=f"[7-DAY REMINDER] Upcoming SLA Claim Deadline for {contract.name} ({inc_id})",
                        detail=f"Claim window closes at {final_dl.isoformat()}.",
                    )
                )

    return reminders


def process_inbound_carrier_mime_message(
    raw_mime_bytes: bytes,
    storage: Any,
    master_key: str,
    default_service_id: str = "*",
) -> dict[str, int]:
    """Ingest an RFC 5322 carrier `.eml` for `.ics` maintenance windows and ticket RFO attachments (`BKL-05`)."""
    msg = BytesParser(policy=email.policy.default).parsebytes(raw_mime_bytes)
    sender = str(msg.get("From") or "unknown-sender")
    subject = str(msg.get("Subject") or "")
    message_id = str(msg.get("Message-ID") or "")
    date_hdr = str(msg.get("Date") or "")

    plain_chunks: list[str] = []
    ics_blobs: list[str] = []
    attachment_digests: list[str] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type().lower()
        fname = (part.get_filename() or "").strip()
        payload_bytes = part.get_payload(decode=True) or b""

        if ctype == "text/calendar" or fname.lower().endswith(".ics"):
            ics_blobs.append(payload_bytes.decode("utf-8", errors="replace"))
        elif ctype == "text/plain" and not fname:
            text_val = payload_bytes.decode("utf-8", errors="replace")
            plain_chunks.append(text_val)
            if "BEGIN:VCALENDAR" in text_val:
                ics_blobs.append(text_val)
        elif fname:
            sha = hashlib.sha256(payload_bytes).hexdigest()
            attachment_digests.append(f"Attachment `{fname}` ({ctype}, {len(payload_bytes)} bytes) sha256={sha}")

    imported_maint = 0
    for ics_text in ics_blobs:
        for win in parse_ics_maintenance_windows(ics_text, default_service_id=default_service_id):
            storage.add_maintenance_window(
                service_identifier=win.service_id,
                start_utc=win.start_utc,
                end_utc=win.end_utc,
                reason=win.reason,
                created_by=f"inbound-email:{sender[:60]}",
            )
            imported_maint += 1

    body_text = "\n".join(plain_chunks).strip()
    combined_search = f"{subject}\n{body_text}"
    matched_rfo = 0
    signing_pem = (
        os.environ.get("SLA_PUNK_EVIDENCE_PRIVATE_KEY", "").strip()
        or derive_ed25519_private_key_pem_from_master_key(master_key)
    )
    ntp = read_local_ntp_status()
    now_utc = datetime.now(UTC)

    for inc_row in storage.list_incidents():
        inc_id = str(inc_row["incident_id"])
        tkt_num = str(inc_row.get("carrier_ticket_number") or "").strip()
        matched_by_id = inc_id in combined_search
        matched_by_tkt = bool(tkt_num) and tkt_num in combined_search
        if not (matched_by_id or matched_by_tkt):
            continue

        rfo_excerpt = (body_text.splitlines()[0] if body_text else subject)[:240].strip()
        storage.update_incident_claim(
            incident_id=inc_id,
            status=ClaimStatus.RFO_RECEIVED,
            carrier_ticket_number=tkt_num or None,
            rfo_summary=rfo_excerpt or subject,
            now_utc=now_utc,
            actor_email=sender,
            actor_role="external_carrier",
            auth_method="inbound_email",
            event_note=f"Inbound carrier RFO email ingested ({message_id or subject})",
        )

        contract, _ = storage.get_incident_contract(inc_id)
        c_sha = compute_contract_sha256(contract) if contract is not None else ""
        prev_hash = storage.get_latest_evidence_hash(inc_id)
        raw_logs = [
            f"[Inbound Carrier Email RFO] From={sender} | Date={date_hdr} | Message-ID={message_id} | Subject={subject}",
            body_text or "(empty plain-text body)",
            *attachment_digests,
        ]
        bundle = freeze_evidence_bundle(
            bundle_id=f"EV-{uuid.uuid4().hex[:8].upper()}",
            incident_id=inc_id,
            raw_logs=raw_logs,
            prev_hash=prev_hash,
            created_at_utc=now_utc,
            ntp_clock_offset_ms=ntp.offset_ms if ntp.offset_ms is not None else 0.0,
            ntp_sync_status=ntp.source if ntp.synchronized else f"unsynced:{ntp.source}",
            provenance="inbound_carrier_email_rfo",
            vantage_host=current_vantage_hostname(),
            contract_sha256=c_sha,
            signing_private_key_pem=signing_pem,
        )
        storage.append_evidence_bundle(bundle)
        matched_rfo += 1

    return {
        "imported_maintenance_windows": imported_maint,
        "matched_rfo_incidents": matched_rfo,
    }
