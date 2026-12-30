# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prometheus `/metrics` Exposition & LibreNMS / Slack / Microsoft Teams / PagerDuty Webhooks."""

from __future__ import annotations

import asyncio
import re
from enum import StrEnum
from typing import Any

import httpx

from sla_punk.evidence import ArbitrationEvidenceBundle
from sla_punk.incidents import ClaimStatus, IncidentRecord
from sla_punk.schema import CreditUnit, MonitoredServiceContract


class WebhookTargetType(StrEnum):
    SLACK = "slack"
    MICROSOFT_TEAMS = "microsoft_teams"
    PAGERDUTY = "pagerduty"
    LIBRENMS = "librenms"
    UPTIME_KUMA = "uptime_kuma"
    EVIDENCE_WITNESS = "evidence_witness"
    JIRA_SERVICE_MANAGEMENT = "jira_service_management"
    SERVICENOW = "servicenow"
    ZENDESK = "zendesk"
    HALOPSA = "halopsa"
    FRESHSERVICE = "freshservice"


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus_metrics(storage: Any) -> str:
    """Render OpenMetrics / Prometheus text exposition v0.0.4 for monitored services, probes & credits."""
    contracts = storage.list_contracts()
    contract_map = {c.service_identifier: c for c in contracts}
    incidents = storage.list_incidents()

    terminal = {
        ClaimStatus.CREDIT_CLAIMED.value,
        ClaimStatus.INVOICE_VERIFIED.value,
        ClaimStatus.CREDIT_APPROVED.value,
        ClaimStatus.CLOSED_EXCLUDED.value,
    }
    open_incidents = sum(1 for inc in incidents if inc["status"] not in terminal)
    approved_usd = 0.0
    for inc in incidents:
        if inc.get("approved_credit_amount") is None:
            continue
        inc_c = contract_map.get(inc["service_identifier"])
        if inc_c is not None and (
            inc_c.credit_rules.credit_unit == CreditUnit.SERVICE_DAYS
            or inc_c.billing.currency.upper() != "USD"
        ):
            continue
        approved_usd += float(inc["approved_credit_amount"])

    lines: list[str] = [
        "# HELP sla_punk_monitored_services_total Total number of active SLA contracts monitored.",
        "# TYPE sla_punk_monitored_services_total gauge",
        f"sla_punk_monitored_services_total {len(contracts)}",
        "# HELP sla_punk_open_incidents_total Number of open SLA breach incidents awaiting resolution/claim.",
        "# TYPE sla_punk_open_incidents_total gauge",
        f"sla_punk_open_incidents_total {open_incidents}",
        "# HELP sla_punk_approved_credit_usd_total Cumulative approved SLA credits in USD.",
        "# TYPE sla_punk_approved_credit_usd_total gauge",
        f"sla_punk_approved_credit_usd_total {approved_usd}",
        "# HELP sla_punk_probe_success Most recent probe execution status (1=up, 0=down).",
        "# TYPE sla_punk_probe_success gauge",
        "# HELP sla_punk_probe_latency_ms Most recent probe latency in milliseconds.",
        "# TYPE sla_punk_probe_latency_ms gauge",
    ]

    for contract in contracts:
        recent = storage.get_recent_probe_results(contract.service_identifier, limit=20)
        seen_probes: set[str] = set()
        for res in recent:
            if res.probe_type in seen_probes:
                continue
            seen_probes.add(res.probe_type)
            labels = (
                f'probe="{_escape_prom_label(res.probe_type)}",'
                f'provider="{_escape_prom_label(contract.provider)}",'
                f'service_id="{_escape_prom_label(contract.service_identifier)}"'
            )
            lines.append(f"sla_punk_probe_success{{{labels}}} {1 if res.succeeded else 0}")
            if res.latency_ms is not None:
                lines.append(f"sla_punk_probe_latency_ms{{{labels}}} {res.latency_ms}")

    return "\n".join(lines) + "\n"


def build_webhook_payload(
    target_type: WebhookTargetType,
    contract: MonitoredServiceContract,
    incident: IncidentRecord,
    estimated_credit_str: str,
    routing_key: str | None = None,
    event_state: str = "breach",
) -> dict[str, Any]:
    """Serialize an SLA breach or recovery into Slack, Teams, PagerDuty v2, LibreNMS, or Uptime Kuma format."""
    is_resolved = event_state == "resolved"
    state_label = "SLA Recovered" if is_resolved else "SLA Breach"
    summary = (
        f"[SLA PUNK] {contract.name} ({contract.service_identifier}) {state_label} — "
        f"Provider: {contract.provider} | Duration: {incident.downtime_minutes:.1f}m | "
        f"Est. Credit: {estimated_credit_str}"
    )

    if target_type == WebhookTargetType.UPTIME_KUMA:
        return {
            "status": "up" if is_resolved else "down",
            "msg": summary,
            "ping": "",
            "incident_id": incident.incident_id,
            "service_identifier": contract.service_identifier,
        }

    if target_type == WebhookTargetType.SLACK:
        return {
            "text": summary,
            "blocks": [
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"*{summary}*\nIncident: `{incident.incident_id}`"},
                }
            ],
        }

    if target_type == WebhookTargetType.MICROSOFT_TEAMS:
        return {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "themeColor": "047857" if is_resolved else "B91C1C",
            "summary": summary,
            "title": f"SLA PUNK {state_label} — {contract.name}",
            "text": summary,
        }

    if target_type == WebhookTargetType.PAGERDUTY:
        return {
            "routing_key": routing_key or "",
            "event_action": "resolve" if is_resolved else "trigger",
            "dedup_key": incident.incident_id,
            "payload": {
                "summary": summary,
                "source": contract.service_identifier,
                "severity": "info" if is_resolved else "critical",
                "custom_details": {
                    "provider": contract.provider,
                    "estimated_credit": estimated_credit_str,
                    "started_at_utc": incident.started_at_utc.isoformat(),
                },
            },
        }

    noc_draft = (
        f"Incident ID: {incident.incident_id}\n"
        f"Provider: {contract.provider} | Service ID: {contract.service_identifier} | "
        f"Account: {contract.account_number or 'N/A'}\n"
        f"Outage Start (UTC): {incident.started_at_utc.isoformat()} | "
        f"Duration: {incident.downtime_minutes:.1f} min | Est. Credit: {estimated_credit_str}\n"
        f"Target: {contract.probe_config.target or 'N/A'} | NOC Phone: {contract.external_contacts.noc_phone or 'N/A'}"
    )

    if target_type == WebhookTargetType.JIRA_SERVICE_MANAGEMENT:
        return {
            "fields": {
                "summary": f"[{incident.incident_id}] {summary}",
                "description": noc_draft,
                "labels": ["sla-punk", contract.service_category.value, incident.incident_id],
            }
        }

    if target_type == WebhookTargetType.SERVICENOW:
        return {
            "short_description": f"[{incident.incident_id}] {summary}",
            "description": noc_draft,
            "correlation_id": incident.incident_id,
            "urgency": "3" if is_resolved else "1",
            "impact": "1",
        }

    if target_type == WebhookTargetType.ZENDESK:
        return {
            "ticket": {
                "subject": f"[{incident.incident_id}] {summary}",
                "external_id": incident.incident_id,
                "priority": "normal" if is_resolved else "urgent",
                "comment": {"body": noc_draft},
            }
        }

    if target_type == WebhookTargetType.HALOPSA:
        return [
            {
                "summary": f"[{incident.incident_id}] {summary}",
                "details": noc_draft,
                "slapunk_incident_id": incident.incident_id,
            }
        ]  # type: ignore[return-value]

    if target_type == WebhookTargetType.FRESHSERVICE:
        return {
            "subject": f"[{incident.incident_id}] {summary}",
            "description": noc_draft,
            "priority": 1 if is_resolved else 4,
            "status": 4 if is_resolved else 2,
            "custom_fields": {"slapunk_incident_id": incident.incident_id},
        }

    return {
        "source": "sla-punk",
        "event": "sla_recovered" if is_resolved else "sla_breach",
        "incident_id": incident.incident_id,
        "service_identifier": contract.service_identifier,
        "service_name": contract.name,
        "provider": contract.provider,
        "started_at_utc": incident.started_at_utc.isoformat(),
        "downtime_minutes": incident.downtime_minutes,
        "estimated_credit": estimated_credit_str,
    }


def build_evidence_witness_receipt(
    bundle: ArbitrationEvidenceBundle,
    contract: MonitoredServiceContract,
) -> dict[str, Any]:
    """Build a compact signed cryptographic hash-witness receipt for off-host WORM / syslog anchoring."""
    return {
        "source": "sla-punk",
        "event": "evidence_bundle_frozen",
        "bundle_id": bundle.bundle_id,
        "incident_id": bundle.incident_id,
        "service_identifier": contract.service_identifier,
        "provider": contract.provider,
        "created_at_utc": bundle.created_at_utc,
        "vantage_host": bundle.vantage_host,
        "provenance": bundle.provenance,
        "ntp_sync_status": bundle.ntp_sync_status,
        "ntp_clock_offset_ms": bundle.ntp_clock_offset_ms,
        "prev_bundle_sha256": bundle.prev_bundle_sha256,
        "payload_sha256": bundle.payload_sha256,
        "chain_sha256": bundle.chain_sha256,
        "contract_sha256": bundle.contract_sha256,
        "signature_ed25519": bundle.signature_ed25519,
        "public_key_ed25519": bundle.public_key_ed25519,
    }


_INC_ID_RE = re.compile(r"\b(INC-[A-Z0-9-]+)\b")


def extract_itsm_inbound_sync_fields(payload: dict[str, Any]) -> dict[str, str | None]:
    """Normalize inbound ServiceNow, Jira, Zendesk, HaloPSA, or Freshservice webhook fields (`BKL-03`)."""
    snow = payload.get("result") or payload.get("record") or {}
    jira_issue = payload.get("issue") or {}
    jira_fields = jira_issue.get("fields") if isinstance(jira_issue, dict) else {}
    zd_ticket = payload.get("ticket") if isinstance(payload.get("ticket"), dict) else {}

    inc_id = (
        payload.get("incident_id")
        or (snow.get("correlation_id") if isinstance(snow, dict) else None)
        or (zd_ticket.get("external_id") if isinstance(zd_ticket, dict) else None)
    )
    if not inc_id:
        haystack = " ".join(
            str(x)
            for x in (
                payload.get("summary", ""),
                snow.get("short_description", "") if isinstance(snow, dict) else "",
                jira_fields.get("summary", "") if isinstance(jira_fields, dict) else "",
                zd_ticket.get("subject", "") if isinstance(zd_ticket, dict) else "",
            )
        )
        m = _INC_ID_RE.search(haystack)
        if m:
            inc_id = m.group(1)

    carrier_tkt = (
        payload.get("carrier_ticket_number")
        or (snow.get("u_carrier_ticket") if isinstance(snow, dict) else None)
        or (snow.get("vendor_ticket") if isinstance(snow, dict) else None)
        or (jira_fields.get("customfield_carrier_ticket") if isinstance(jira_fields, dict) else None)
        or (zd_ticket.get("carrier_ticket_number") if isinstance(zd_ticket, dict) else None)
    )
    rfo = (
        payload.get("rfo_summary")
        or (snow.get("close_notes") if isinstance(snow, dict) else None)
        or (jira_fields.get("resolution_notes") if isinstance(jira_fields, dict) else None)
        or (zd_ticket.get("rfo_summary") if isinstance(zd_ticket, dict) else None)
    )
    return {
        "incident_id": str(inc_id).strip() if inc_id else None,
        "carrier_ticket_number": str(carrier_tkt).strip() if carrier_tkt else None,
        "rfo_summary": str(rfo).strip() if rfo else None,
    }


async def dispatch_webhook_with_retry(
    url: str,
    payload: dict[str, Any],
    max_attempts: int = 3,
    base_backoff_sec: float = 0.5,
    transport: httpx.AsyncBaseTransport | None = None,
) -> bool:
    """POST webhook JSON with exponential retry backoff on network errors or HTTP 429/5xx."""
    async with httpx.AsyncClient(transport=transport, timeout=10.0) as client:
        for attempt in range(max(1, max_attempts)):
            try:
                resp = await client.post(url, json=payload)
                if 200 <= resp.status_code < 300:
                    return True
                if resp.status_code not in (429, 500, 502, 503, 504):
                    return False
            except httpx.HTTPError:
                pass

            if attempt + 1 < max_attempts:
                await asyncio.sleep(base_backoff_sec * (2**attempt))
    return False
