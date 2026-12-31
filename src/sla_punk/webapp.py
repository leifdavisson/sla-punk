# SPDX-License-Identifier: AGPL-3.0-or-later
"""FastAPI 'Office' Web UI & REST API for Network Engineering, Help Desk & Business Office (CBO)."""

from __future__ import annotations

import hmac
import json
import os
import secrets
import tempfile
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from jinja2 import BaseLoader, Environment

from sla_punk.auth_and_mail import (
    UserRole,
    decrypt_secret,
    encrypt_secret,
    hash_break_glass_password,
    load_dotenv_file,
    resolve_or_persist_master_key,
    validate_break_glass_hash,
    validate_master_key,
    verify_break_glass_password,
)
from sla_punk.evidence import (
    LEGAL_EVIDENTIARY_NOTICE,
    compute_contract_sha256,
    current_vantage_hostname,
    derive_ed25519_private_key_pem_from_master_key,
    export_arbitration_zip,
    freeze_evidence_bundle,
    read_local_ntp_status,
    verify_evidence_chain,
)
from sla_punk.exporters import (
    WebhookTargetType,
    extract_itsm_inbound_sync_fields,
    render_prometheus_metrics,
)
from sla_punk.incidents import (
    ClaimStatus,
    IncidentRecord,
    compute_claim_deadlines,
    estimate_service_credit,
    evaluate_chronic_outage_exit_eligibility,
)
from sla_punk.monitor import (
    AutomaticSlaMonitor,
    evaluate_probe_against_sla_targets,
    evaluate_rolling_http_error_rate,
)
from sla_punk.notifications import (
    GoogleSmtpRelayConfig,
    M365GraphMailConfig,
    build_breach_notification_packages,
    send_via_google_workspace_relay,
    send_via_m365_graph,
)
from sla_punk.reporting import (
    format_utc_with_display_tz,
    generate_monthly_cbo_report,
    render_inline_svg_sparkline,
    render_monthly_report_csv,
    render_monthly_report_pdf,
)
from sla_punk.scheduler import compute_staggered_offsets, parse_ics_maintenance_windows
from sla_punk.schema import (
    ClockStartsOn,
    ContractImportError,
    CreditUnit,
    MonitoredServiceContract,
    resolve_bundled_path,
    resolve_system_config,
    validate_contract_yaml,
    validate_contracts_yaml_str,
)
from sla_punk.security import (
    OidcValidationError,
    SessionClaims,
    SessionTokenManager,
    build_oidc_authorization_url,
    exchange_oidc_code_and_map_role,
    generate_pkce_pair,
    verify_vantage_report_hmac,
)
from sla_punk.setup_wizard import (
    SsoConnectorSetupInput,
    SsoProviderType,
    configure_sso_and_provision_sla,
)
from sla_punk.storage import create_storage_engine

_BASE_LAYOUT = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ title }} — SLA PUNK Operations Portal</title>
  <style>
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #f8fafc; color: #0f172a; }
    .card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 0.5rem; padding: 1.25rem; margin-bottom: 1.25rem; }
    .badge { display: inline-block; padding: 0.15rem 0.55rem; border-radius: 9999px; font-size: 0.78rem; font-weight: 600; }
    .btn { display: inline-block; padding: 0.45rem 0.9rem; border-radius: 0.375rem; font-weight: 600; font-size: 0.875rem; cursor: pointer; }
    .btn-primary { background: #1e40af; color: #ffffff; border: none; }
    .btn-secondary { background: #e2e8f0; color: #1e293b; border: none; }
    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
    th, td { text-align: left; padding: 0.6rem 0.75rem; border-bottom: 1px solid #e2e8f0; }
    th { background: #f1f5f9; font-weight: 600; color: #334155; }
    input, select, textarea { width: 100%; border: 1px solid #cbd5e1; border-radius: 0.375rem; padding: 0.45rem 0.6rem; font-size: 0.9rem; }
  </style>
</head>
<body>
  <header style="background:#0f172a;color:#ffffff;padding:0.9rem 1.5rem;display:flex;justify-content:space-between;align-items:center;">
    <div>
      <strong style="font-size:1.15rem;letter-spacing:0.03em;">SLA PUNK</strong>
      <span style="color:#94a3b8;margin-left:0.6rem;font-size:0.9rem;">Operations &amp; Credit Recovery Portal</span>
    </div>
    <nav style="display:flex;gap:1.1rem;font-size:0.9rem;align-items:center;">
      <a href="/" style="color:#f8fafc;text-decoration:none;">Dashboard</a>
      <a href="/reports/monthly" style="color:#cbd5e1;text-decoration:none;">CBO Monthly Report</a>
      <a href="/contracts/new" style="color:#cbd5e1;text-decoration:none;">+ Add Contract / Preset</a>
      <a href="/admin/maintenance" style="color:#cbd5e1;text-decoration:none;">Maintenance</a>
      <a href="/admin/webhooks" style="color:#cbd5e1;text-decoration:none;">Webhooks</a>
      <a href="/admin/email-setup" style="color:#cbd5e1;text-decoration:none;">Email Relays</a>
      <a href="/admin/sso-setup" style="color:#cbd5e1;text-decoration:none;">SSO &amp; Identity SLA</a>
      <span class="badge" style="background:{% if monitor_active %}#065f46;color:#a7f3d0{% else %}#334155;color:#cbd5e1{% endif %};">
        Auto-Monitor: {% if monitor_active %}ACTIVE{% else %}STANDBY{% endif %}
      </span>
      {% if current_user %}
        <span class="badge" style="background:#1e293b;color:#93c5fd;">{{ current_user.email }} ({{ current_user.role.value }})</span>
        <a href="/auth/logout" style="color:#fca5a5;text-decoration:none;">Sign Out</a>
      {% endif %}
    </nav>
  </header>
  <main style="max-width:1240px;margin:1.5rem auto;padding:0 1.25rem;">
    {% if flash %}
      <div style="background:#ecfdf5;border:1px solid #10b981;color:#065f46;padding:0.75rem 1rem;border-radius:0.375rem;margin-bottom:1rem;">
        {{ flash }}
      </div>
    {% endif %}
    {% if needs_breakglass_rotation %}
      <div style="background:#fffbeb;border:1px solid #f59e0b;color:#92400e;padding:0.9rem 1.1rem;border-radius:0.5rem;margin-bottom:1.1rem;">
        <div style="font-weight:700;margin-bottom:0.45rem;">First-Boot Security Policy: Rotate Break-Glass Password</div>
        <form method="post" action="/admin/security/rotate-break-glass" style="display:grid;grid-template-columns:1fr 1fr auto;gap:0.65rem;align-items:end;">
          <div>
            <label style="font-size:0.8rem;font-weight:600;">Current Break-Glass Password</label>
            <input type="password" name="current_password" required>
          </div>
          <div>
            <label style="font-size:0.8rem;font-weight:600;">New Break-Glass Password</label>
            <input type="password" name="new_password" minlength="8" required>
          </div>
          <button type="submit" class="btn btn-primary">Rotate Break-Glass Password</button>
        </form>
      </div>
    {% endif %}
    {{ content | safe }}
    <footer style="margin:2rem 0 1.5rem;padding-top:0.85rem;border-top:1px solid #cbd5e1;color:#64748b;font-size:0.78rem;line-height:1.45;">
      {{ legal_notice }}
    </footer>
  </main>
</body>
</html>
"""

_DASHBOARD_TMPL = """
{% for banner in urgent_banners %}
  <div style="background:#b91c1c;color:#ffffff;padding:1rem 1.25rem;border-radius:0.5rem;margin-bottom:1rem;font-weight:600;">
    ACTION REQUIRED IMMEDIATELY — Outage clock does not start until NOC ticket is opened!
    ({{ banner.service_name }} / {{ banner.service_id }} — Incident <a href="/incidents/{{ banner.incident_id }}" style="color:#fef08a;text-decoration:underline;">{{ banner.incident_id }}</a>)
  </div>
{% endfor %}

{% for cb in chronic_breaches %}
  <div style="background:#7c2d12;color:#fef3c7;padding:1rem 1.25rem;border-radius:0.5rem;margin-bottom:1rem;font-weight:600;">
    CHRONIC BREACH — ETF-FREE EXIT ELIGIBLE: <strong>{{ cb.service_name }}</strong> (<code>{{ cb.service_id }}</code>)
    triggered contractual Chronic Outage threshold ({{ cb.reasons_text }}). Review multi-incident SHA-256 bundles with counsel.
  </div>
{% endfor %}

<div style="display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1rem;margin-bottom:1.25rem;">
  <div class="card">
    <div style="color:#64748b;font-size:0.8rem;font-weight:600;text-transform:uppercase;">Monitored Services</div>
    <div style="font-size:1.75rem;font-weight:700;">{{ contracts|length }}</div>
  </div>
  <div class="card">
    <div style="color:#64748b;font-size:0.8rem;font-weight:600;text-transform:uppercase;">Tracked Incidents</div>
    <div style="font-size:1.75rem;font-weight:700;">{{ incidents|length }}</div>
  </div>
  <div class="card">
    <div style="color:#64748b;font-size:0.8rem;font-weight:600;text-transform:uppercase;">Estimated Credit Exposure</div>
    <div style="font-size:1.75rem;font-weight:700;color:#b45309;">${{ "%.2f"|format(total_estimated_usd) }}</div>
    {% if total_service_days > 0 %}
      <div style="font-size:0.8rem;color:#64748b;">+ {{ total_service_days }} service days</div>
    {% endif %}
  </div>
  <div class="card">
    <div style="color:#64748b;font-size:0.8rem;font-weight:600;text-transform:uppercase;">Approved Credits (CBO)</div>
    <div style="font-size:1.75rem;font-weight:700;color:#047857;">${{ "%.2f"|format(total_approved_usd) }}</div>
    {% if total_approved_service_days > 0 %}
      <div style="font-size:0.8rem;color:#64748b;">+ {{ total_approved_service_days }} service days</div>
    {% endif %}
  </div>
</div>

<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.75rem;">
    <h2 style="font-size:1.1rem;font-weight:700;">Monitored Circuits, SSO, Cloud &amp; API Services</h2>
    <a href="/contracts/new" class="btn btn-primary">+ Import Contract / Preset</a>
  </div>
  {% if contracts %}
    <table>
      <thead>
        <tr>
          <th>Service</th>
          <th>Provider</th>
          <th>Category / Mode</th>
          <th>Identifier</th>
          <th>Live Status &amp; Telemetry</th>
          <th>Staggered Schedule</th>
          <th>Actions</th>
        </tr>
      </thead>
      <tbody>
        {% for item in service_rows %}
          <tr>
            <td><a href="/services/{{ item.contract.service_identifier }}" style="color:#1e3a8a;text-decoration:none;"><strong>{{ item.contract.name }}</strong></a></td>
            <td>{{ item.contract.provider }}</td>
            <td><span class="badge" style="background:#e2e8f0;">{{ item.contract.service_category.value }}</span> ({{ item.contract.sla_tier_mode.value }})</td>
            <td><code>{{ item.contract.service_identifier }}</code></td>
            <td>
              {% if item.health_state == "UP" %}
                <span class="badge" style="background:#dcfce7;color:#166534;">UP</span>
                <span style="font-size:0.82rem;color:#334155;margin-left:0.3rem;">{{ item.telemetry_summary }}</span>
              {% elif item.health_state == "DEGRADED" %}
                <span class="badge" style="background:#fef3c7;color:#92400e;">DEGRADED</span>
                <span style="font-size:0.82rem;color:#92400e;margin-left:0.3rem;">{{ item.telemetry_summary }}</span>
              {% elif item.health_state == "DOWN" %}
                <span class="badge" style="background:#fee2e2;color:#991b1b;">DOWN</span>
                <span style="font-size:0.82rem;color:#991b1b;margin-left:0.3rem;">{{ item.telemetry_summary }}</span>
              {% elif item.health_state == "DRAFT" %}
                <span class="badge" style="background:#fef3c7;color:#92400e;">DRAFT</span>
              {% else %}
                <span class="badge" style="background:#f1f5f9;color:#475569;">AWAITING PROBE</span>
              {% endif %}
            </td>
            <td>
              {% if item.contract.probe_config.is_probe_ready %}
                Every {{ item.interval_sec }}s (offset +{{ item.offset_sec }}s)
              {% else %}
                <span class="badge" style="background:#fef3c7;color:#92400e;">Draft — Needs Target IP/URL</span>
              {% endif %}
            </td>
            <td style="display:flex;gap:0.4rem;align-items:center;flex-wrap:wrap;">
              {% if item.contract.probe_config.is_probe_ready %}
                <form method="post" action="/services/{{ item.contract.service_identifier }}/probe" style="display:inline;">
                  <button type="submit" class="btn btn-primary">Probe Now</button>
                </form>
              {% endif %}
              <a href="/contracts/{{ item.contract.service_identifier }}/edit" class="btn btn-secondary" style="text-decoration:none;">Edit YAML</a>
              <form method="post" action="/services/{{ item.contract.service_identifier }}/record-outage" style="display:inline;">
                <input type="hidden" name="downtime_minutes" value="30">
                <input type="hidden" name="raw_probe_log" value="Manual/Diagnostic Outage Log Recorded via Web UI">
                <button type="submit" class="btn btn-secondary">Log Breach</button>
              </form>
              <form method="post" action="/contracts/{{ item.contract.service_identifier }}/delete" style="display:inline;" onsubmit="return confirm('Remove this contract from active monitoring? (Past arbitration evidence bundles are preserved.)');">
                <button type="submit" class="btn" style="background:#fee2e2;color:#991b1b;border:1px solid #fca5a5;">Delete</button>
              </form>
            </td>
          </tr>
        {% endfor %}
      </tbody>
    </table>
  {% else %}
    <p style="color:#64748b;">No services configured yet. Import a contract YAML or load one of the 31 provider presets.</p>
  {% endif %}
</div>

<div class="card">
  <h2 style="font-size:1.1rem;font-weight:700;margin-bottom:0.75rem;">SLA Incidents &amp; Credit Recovery Lifecycle</h2>
  {% if incident_rows %}
    <table>
      <thead>
        <tr>
          <th>Incident</th>
          <th>Service</th>
          <th>Status</th>
          <th>Vendor Ticket #</th>
          <th>Est. Credit</th>
          <th>Approved ($)</th>
          <th>Evidence</th>
        </tr>
      </thead>
      <tbody>
        {% for row in incident_rows %}
          <tr>
            <td><a href="/incidents/{{ row.incident_id }}" style="color:#1d4ed8;font-weight:600;">{{ row.incident_id }}</a></td>
            <td>{{ row.service_name }} (<code>{{ row.service_identifier }}</code>)</td>
            <td><span class="badge" style="background:#dbeafe;color:#1e40af;">{{ row.status }}</span></td>
            <td>{{ row.carrier_ticket_number or "—" }}</td>
            <td>{{ row.credit_display }}</td>
            <td>{{ row.approved_display }}</td>
            <td><a href="/incidents/{{ row.incident_id }}/arbitration.zip" style="color:#1d4ed8;">Arbitration ZIP</a></td>
          </tr>
        {% endfor %}
      </tbody>
    </table>
  {% else %}
    <p style="color:#64748b;">No SLA breaches recorded.</p>
  {% endif %}
</div>
"""

_NEW_CONTRACT_TMPL = """
<div class="card">
  <h2 style="font-size:1.15rem;font-weight:700;margin-bottom:0.35rem;">Quick-Load Built-In Provider Preset (31 Templates)</h2>
  <p style="color:#475569;font-size:0.88rem;margin-bottom:0.75rem;">
    Using a standard contract from Comcast, AT&amp;T, Spectrum, Verizon, Starlink, Fastly, Cloudflare, AWS, Azure, M365, or Google? Pick it here and type the Account or Circuit ID from your invoice.
  </p>
  <form method="post" action="/contracts/from-preset" style="display:grid;grid-template-columns:2fr 1fr auto;gap:0.75rem;align-items:end;">
    <div>
      <label style="font-size:0.85rem;font-weight:600;">Provider Template</label>
      <select name="preset_relpath">
        {% for p in presets %}
          <option value="{{ p }}">{{ p }}</option>
        {% endfor %}
      </select>
    </div>
    <div>
      <label style="font-size:0.85rem;font-weight:600;">Circuit / Tenant / API ID (from your bill)</label>
      <input type="text" name="service_identifier" placeholder="e.g. EDI-998877 or org-123" required>
    </div>
    <button type="submit" class="btn btn-primary">Load Preset</button>
  </form>
</div>

<div class="card">
  <h2 style="font-size:1.2rem;font-weight:700;margin-bottom:0.35rem;">Have a Custom PDF or Word Contract? Follow These 4 Easy Steps</h2>
  <p style="color:#475569;font-size:0.9rem;margin-bottom:1.1rem;">
    No coding or tech background needed. Your contract stays completely private inside your own company-approved AI chat—SLA PUNK never sees your confidential PDF.
  </p>

  <div style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:0.5rem;padding:1rem 1.15rem;margin-bottom:1rem;">
    <div style="font-weight:700;color:#1e3a8a;margin-bottom:0.35rem;">Step 1: Copy the AI Instructions</div>
    <p style="font-size:0.88rem;color:#334155;margin:0 0 0.65rem;">
      <em>Optional tip:</em> If your contract is a giant 60-page bundle covering dozens of products (like Microsoft or AWS), type just the services we actually pay for on our monthly invoice below so the AI focuses only on what matters to our bill. Otherwise leave it blank!
    </p>
    <div style="margin-bottom:0.75rem;">
      <label for="services-filter-input" style="font-size:0.83rem;font-weight:600;color:#334155;">Optional: Which services on this contract do we actually pay for?</label>
      <input id="services-filter-input" type="text" placeholder="Leave blank, OR type e.g. Dedicated Fiber Internet, Microsoft 365, Azure Virtual Machines">
    </div>
    <div style="display:flex;align-items:center;gap:0.75rem;flex-wrap:wrap;">
      <button type="button" id="btn-copy-prompt" onclick="copyAiPrompt()" class="btn btn-primary">
        Copy AI Instructions to Clipboard
      </button>
      <span id="copy-prompt-status" style="font-size:0.86rem;font-weight:600;color:#047857;"></span>
    </div>
    <details style="margin-top:0.75rem;">
      <summary style="cursor:pointer;font-size:0.84rem;color:#475569;font-weight:600;">Peek at the AI instructions text (optional)</summary>
      <textarea id="raw-byo-prompt" rows="10" readonly style="margin-top:0.5rem;background:#0f172a;color:#e2e8f0;font-family:monospace;font-size:0.8rem;">{{ byo_prompt }}</textarea>
    </details>
  </div>

  <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem;margin-bottom:1rem;">
    <div style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:0.5rem;padding:0.95rem 1.1rem;">
      <div style="font-weight:700;color:#1e3a8a;margin-bottom:0.3rem;">Step 2: Paste Into Your Approved AI + Attach Contract</div>
      <p style="font-size:0.87rem;color:#334155;margin:0;">
        Open your company's approved AI chat (Gemini, ChatGPT, Claude, or private office AI). Right-click in the message box and click <strong>Paste</strong>, attach or drop in your PDF / Word contract file, and hit <strong>Enter</strong>.
      </p>
    </div>
    <div style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:0.5rem;padding:0.95rem 1.1rem;">
      <div style="font-weight:700;color:#1e3a8a;margin-bottom:0.3rem;">Step 3: Click "Copy" on the AI's Answer</div>
      <p style="font-size:0.87rem;color:#334155;margin:0;">
        Wait for the AI to stop typing. Don't worry about highlighting just the code—simply click the AI's <strong>Copy</strong> icon at the bottom of its reply. Extra bullet points and notes won't hurt a thing!
      </p>
    </div>
  </div>

  <div style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:0.5rem;padding:1rem 1.15rem;">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.55rem;">
      <div>
        <div style="font-weight:700;color:#1e3a8a;">Step 4: Paste the AI's Answer Here &amp; Click Save</div>
        <div style="font-size:0.84rem;color:#475569;">Click <strong>Paste from Clipboard</strong> below (or click in the box and press <code>Ctrl+V</code> on Windows / <code>Cmd+V</code> on Mac).</div>
      </div>
      <div style="display:flex;gap:0.5rem;align-items:center;">
        <button type="button" id="btn-paste-yaml" onclick="pasteAiReply()" class="btn btn-primary">Paste from Clipboard</button>
        <button type="button" id="btn-clear-yaml" onclick="clearYamlBox()" class="btn btn-secondary">Clear Box</button>
      </div>
    </div>
    <div id="paste-yaml-status" style="font-size:0.84rem;font-weight:600;color:#b45309;margin-bottom:0.45rem;"></div>

    {% if import_errors %}
      <div style="background:#fef2f2;border:1px solid #ef4444;color:#991b1b;padding:0.9rem 1.1rem;border-radius:0.375rem;margin-bottom:0.85rem;">
        <strong>Almost there! We couldn't save that contract yet — here is what needs a quick fix in plain English:</strong>
        <ul style="margin:0.45rem 0 0 1.2rem;padding:0;">
          {% for issue in import_errors %}
            <li style="margin-bottom:0.25rem;">{{ issue }}</li>
          {% endfor %}
        </ul>
      </div>
    {% endif %}

    <form method="post" action="/contracts/import">
      <textarea id="yaml-import-box" name="yaml_content" rows="13" placeholder="Click 'Paste from Clipboard' above (or press Ctrl+V / Cmd+V here) to drop in what the AI gave you..." required style="font-family:monospace;background:#ffffff;">{{ yaml_prefill or '' }}</textarea>
      <div style="margin-top:0.75rem;">
        <button type="submit" class="btn btn-primary">Save Contract to Dashboard</button>
      </div>
    </form>
  </div>
</div>

<div class="card">
  <h2 style="font-size:1.1rem;font-weight:700;margin-bottom:0.35rem;">Bonus for QA &amp; NetEng: API / SLA Contract-Testing Analyst Prompt</h2>
  <p style="color:#475569;font-size:0.88rem;margin-bottom:0.75rem;">
    Want your AI to generate a runnable <code>pytest</code>, Jest, or JUnit contract test suite and verbatim SLA traceability table from a vendor contract + OpenAPI spec? Copy this prompt:
  </p>
  <div style="display:flex;align-items:center;gap:0.75rem;flex-wrap:wrap;">
    <button type="button" id="btn-copy-test-plan-prompt" onclick="copyTestPlanPrompt()" class="btn btn-secondary">
      Copy API/SLA Test-Plan Prompt
    </button>
    <span id="copy-test-plan-status" style="font-size:0.86rem;font-weight:600;color:#047857;"></span>
  </div>
  <details style="margin-top:0.75rem;">
    <summary style="cursor:pointer;font-size:0.84rem;color:#475569;font-weight:600;">Peek at the API/SLA Contract-Testing Analyst prompt</summary>
    <textarea id="raw-test-plan-prompt" rows="10" readonly style="margin-top:0.5rem;background:#0f172a;color:#e2e8f0;font-family:monospace;font-size:0.8rem;">{{ test_plan_prompt }}</textarea>
  </details>
</div>

<script>
function buildPromptWithSelectedServices() {
  const baseText = document.getElementById('raw-byo-prompt').value;
  const customServices = (document.getElementById('services-filter-input').value || '').trim();
  if (!customServices) {
    return baseText;
  }
  return baseText.replace(
    /\\[OPTIONAL — SERVICES WE ACTUALLY USE FROM THIS CONTRACT:[^\\]]*\\]/,
    '[SERVICES WE ACTUALLY USE FROM THIS CONTRACT — EXTRACT ONLY THESE: ' + customServices + ']'
  );
}

function fallbackCopyText(text) {
  const helper = document.createElement('textarea');
  helper.value = text;
  helper.setAttribute('readonly', '');
  helper.style.position = 'fixed';
  helper.style.left = '-9999px';
  document.body.appendChild(helper);
  helper.select();
  const ok = document.execCommand('copy');
  document.body.removeChild(helper);
  return ok;
}

async function copyAiPrompt() {
  const promptToCopy = buildPromptWithSelectedServices();
  const statusEl = document.getElementById('copy-prompt-status');
  const btn = document.getElementById('btn-copy-prompt');
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(promptToCopy);
    } else {
      fallbackCopyText(promptToCopy);
    }
    btn.textContent = 'Copied! Ready for Step 2';
    statusEl.textContent = 'Copied to your clipboard — now paste it into your AI chat along with your contract!';
    setTimeout(() => { btn.textContent = 'Copy AI Instructions to Clipboard'; }, 3500);
  } catch (err) {
    fallbackCopyText(promptToCopy);
    btn.textContent = 'Copied! Ready for Step 2';
    statusEl.textContent = 'Copied! (If nothing pastes, open the preview box above and press Ctrl+C.)';
    setTimeout(() => { btn.textContent = 'Copy AI Instructions to Clipboard'; }, 3500);
  }
}

async function pasteAiReply() {
  const box = document.getElementById('yaml-import-box');
  const statusEl = document.getElementById('paste-yaml-status');
  box.focus();
  try {
    if (navigator.clipboard && navigator.clipboard.readText) {
      const clipText = await navigator.clipboard.readText();
      if (clipText) {
        box.value = clipText;
        statusEl.style.color = '#047857';
        statusEl.textContent = 'Pasted! Now just click "Save Contract to Dashboard" below.';
        return;
      }
    }
    statusEl.style.color = '#b45309';
    statusEl.textContent = 'Your browser prefers manual paste over local HTTP — just click inside the box below and press Ctrl+V (Windows) or Cmd+V (Mac)!';
  } catch (err) {
    statusEl.style.color = '#b45309';
    statusEl.textContent = 'Browser blocked one-click clipboard read — click inside the box below and press Ctrl+V (Windows) or Cmd+V (Mac)!';
  }
}

function clearYamlBox() {
  document.getElementById('yaml-import-box').value = '';
  document.getElementById('paste-yaml-status').textContent = '';
}

async function copyTestPlanPrompt() {
  const text = document.getElementById('raw-test-plan-prompt').value;
  const statusEl = document.getElementById('copy-test-plan-status');
  const btn = document.getElementById('btn-copy-test-plan-prompt');
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      fallbackCopyText(text);
    }
    btn.textContent = 'Copied Test-Plan Prompt!';
    statusEl.textContent = 'Copied — paste into your AI alongside a contract template & OpenAPI spec.';
    setTimeout(() => { btn.textContent = 'Copy API/SLA Test-Plan Prompt'; }, 3500);
  } catch (err) {
    fallbackCopyText(text);
    btn.textContent = 'Copied Test-Plan Prompt!';
    statusEl.textContent = 'Copied!';
    setTimeout(() => { btn.textContent = 'Copy API/SLA Test-Plan Prompt'; }, 3500);
  }
}
</script>
"""

_INCIDENT_DETAIL_TMPL = """
{% if show_ticket_urgency %}
  <div style="background:#b91c1c;color:#ffffff;padding:1rem 1.25rem;border-radius:0.5rem;margin-bottom:1rem;font-weight:600;">
    ACTION REQUIRED IMMEDIATELY — Outage clock does not start until NOC ticket is opened!
  </div>
{% endif %}

<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;">
    <h2 style="font-size:1.2rem;font-weight:700;">Incident {{ inc.incident_id }} — {{ contract.name }}</h2>
    <a href="/incidents/{{ inc.incident_id }}/arbitration.zip" class="btn btn-primary">Download SHA-256 Arbitration ZIP</a>
  </div>
  <p style="color:#475569;margin-top:0.35rem;">
    Provider: <strong>{{ contract.provider }}</strong> | Identifier: <code>{{ contract.service_identifier }}</code> |
    Account: <code>{{ contract.account_number or 'N/A' }}</code> |
    Chain Integrity: <strong>{% if chain_valid %}VERIFIED (SHA-256){% else %}TAMPERED{% endif %}</strong> |
    Estimated Credit: <strong>{{ credit_display }}</strong>
  </p>
  <p style="color:#64748b;font-size:0.82rem;margin-top:0.3rem;">
    Breach-Time Contract Snapshot SHA-256: <code>{{ contract_sha256 }}</code>
    {% if inc.ticket_opened_at_utc %} | Ticket Opened (UTC): <code>{{ inc.ticket_opened_at_utc }}</code>{% endif %}
  </p>
</div>

<div class="card">
  <h3 style="font-size:1.05rem;font-weight:700;margin-bottom:0.75rem;">Update Ticket, RFO &amp; Credit Claim Lifecycle (Help Desk / CBO)</h3>
  <form method="post" action="/incidents/{{ inc.incident_id }}/claim" style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0.85rem;">
    <div>
      <label style="font-size:0.85rem;font-weight:600;">Lifecycle Stage</label>
      <select name="status">
        {% for st in statuses %}
          <option value="{{ st }}" {% if st == inc.status %}selected{% endif %}>{{ st }}</option>
        {% endfor %}
      </select>
    </div>
    <div>
      <label style="font-size:0.85rem;font-weight:600;">Vendor / Carrier Ticket #</label>
      <input type="text" name="carrier_ticket_number" value="{{ inc.carrier_ticket_number or '' }}" placeholder="e.g. ETS-889900">
    </div>
    <div>
      <label style="font-size:0.85rem;font-weight:600;">Reason for Outage (RFO) Summary</label>
      <input type="text" name="rfo_summary" value="{{ inc.rfo_summary or '' }}" placeholder="e.g. Fiber cut at splice vault">
    </div>
    <div>
      <label style="font-size:0.85rem;font-weight:600;">Approved Credit Amount ($ USD / Days)</label>
      <input type="text" name="approved_credit_amount" value="{{ inc.approved_credit_amount if inc.approved_credit_amount is not none else '' }}" placeholder="e.g. 145.00">
    </div>
    <div>
      <button type="submit" class="btn btn-primary">Save Claim Update</button>
    </div>
  </form>
</div>

<div class="card">
  <h3 style="font-size:1.05rem;font-weight:700;margin-bottom:0.5rem;">Pre-Filled Help Desk Escalation &amp; Checklist</h3>
  <div>{{ helpdesk_preview_html | safe }}</div>
</div>

<div class="card">
  <h3 style="font-size:1.05rem;font-weight:700;margin-bottom:0.5rem;">Immutable Chain-of-Custody &amp; Claim Audit Trail</h3>
  {% if audit_events %}
    <table>
      <thead>
        <tr>
          <th>Timestamp (UTC)</th>
          <th>Actor (Role / Auth)</th>
          <th>Transition</th>
          <th>Vendor Ticket #</th>
          <th>Approved Credit</th>
          <th>Event SHA-256</th>
        </tr>
      </thead>
      <tbody>
        {% for ev in audit_events %}
          <tr>
            <td><code>{{ ev.timestamp_utc }}</code></td>
            <td>{{ ev.actor_email }} (<code>{{ ev.actor_role }}</code> / <code>{{ ev.auth_method }}</code>)</td>
            <td><code>{{ ev.previous_status or 'created' }}</code> &rarr; <code>{{ ev.new_status }}</code></td>
            <td>{{ ev.carrier_ticket_number or '—' }}</td>
            <td>{% if ev.approved_credit_amount is not none %}{{ ev.approved_credit_amount }}{% else %}—{% endif %}</td>
            <td><code>{{ ev.event_sha256[:16] }}&hellip;</code></td>
          </tr>
        {% endfor %}
      </tbody>
    </table>
  {% else %}
    <p style="color:#64748b;font-size:0.88rem;">No claim audit events recorded yet.</p>
  {% endif %}
</div>
"""

_EMAIL_SETUP_TMPL = """
<div class="card">
  <h2 style="font-size:1.15rem;font-weight:700;margin-bottom:0.4rem;">Active Relay Status: <code>{{ active_transport }}</code></h2>
  <p style="color:#475569;font-size:0.9rem;">All client secrets and SMTP passwords are encrypted at rest via Fernet (<code>SLA_PUNK_MASTER_KEY</code>).</p>
</div>

<div class="card">
  <h2 style="font-size:1.1rem;font-weight:700;margin-bottom:0.5rem;">Option A: Microsoft 365 / Exchange Online (Microsoft Graph OAuth 2.0)</h2>
  <p style="color:#334155;font-size:0.88rem;margin-bottom:0.65rem;">
    Microsoft has deprecated Basic Authentication for SMTP AUTH (returning <code>550 5.7.30 Basic authentication is not supported</code>).
    Register SLA PUNK in <strong>Microsoft Entra ID &rarr; App registrations</strong>, assign the Microsoft Graph Application permission
    <code>Mail.Send</code>, click <strong>Grant admin consent</strong>, and paste the credentials below.
  </p>
  <form method="post" action="/admin/email-setup/m365" style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0.8rem;">
    <div><label>Directory (Tenant) ID</label><input type="text" name="tenant_id" required></div>
    <div><label>Application (Client) ID</label><input type="text" name="client_id" required></div>
    <div><label>Client Secret Value (Encrypted at Rest)</label><input type="password" name="client_secret" required></div>
    <div><label>From Mailbox Address</label><input type="email" name="from_mailbox" placeholder="sla-alerts@yourorg.org" required></div>
    <div><button type="submit" class="btn btn-primary">Save M365 Graph Relay</button></div>
  </form>
</div>

<div class="card">
  <h2 style="font-size:1.1rem;font-weight:700;margin-bottom:0.5rem;">Option B: Google Workspace SMTP Relay (<code>smtp-relay.gmail.com</code>)</h2>
  <p style="color:#334155;font-size:0.88rem;margin-bottom:0.65rem;">
    In <strong>Google Admin Console &rarr; Apps &rarr; Google Workspace &rarr; Gmail &rarr; Routing &rarr; SMTP relay service</strong>,
    allowlist your static public IP, require TLS on port <code>587</code> (STARTTLS) or <code>465</code> (Implicit TLS),
    update your DNS <code>SPF</code> TXT record, and note changes can take up to <strong>24 hours</strong> to propagate.
  </p>
  <form method="post" action="/admin/email-setup/google" style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0.8rem;">
    <div><label>Relay Host</label><input type="text" name="host" value="smtp-relay.gmail.com" required></div>
    <div><label>Port (587 STARTTLS / 465 SSL / 25 IP-Only)</label><input type="number" name="port" value="587" required></div>
    <div><label>From Address</label><input type="email" name="from_address" placeholder="sla-punk@yourorg.org" required></div>
    <div><label>Optional SMTP Auth Password (Encrypted)</label><input type="password" name="password" placeholder="Leave blank for IP allowlist"></div>
    <div><button type="submit" class="btn btn-primary">Save Google Workspace Relay</button></div>
  </form>
</div>
"""

_SSO_SETUP_TMPL = """
<div class="card">
  <h2 style="font-size:1.15rem;font-weight:700;margin-bottom:0.5rem;">OIDC Single Sign-On &amp; Automatic Identity SLA Provisioning</h2>
  <p style="color:#334155;font-size:0.9rem;margin-bottom:0.85rem;">
    Configure <strong>Microsoft Entra ID</strong> (99.99% SLA), <strong>Google Workspace / Cloud Identity</strong> (99.9% SLA, service-day credits),
    or <strong>Okta</strong> (99.99% SLA, 5-business-day claim window). When <em>Auto-Monitor SSO Provider SLA</em> is checked,
    SLA PUNK immediately adds an OIDC/JWKS/Status monitor for your identity provider while preserving offline Break-Glass Local Admin access.
  </p>
  <form method="post" action="/admin/sso-setup" style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0.85rem;">
    <div>
      <label style="font-size:0.85rem;font-weight:600;">Identity Provider</label>
      <select name="provider">
        <option value="microsoft_entra_id">Microsoft Entra ID (99.99% SLA)</option>
        <option value="google_workspace">Google Workspace / Cloud Identity (99.9% SLA)</option>
        <option value="okta">Okta Workforce Identity (99.99% SLA — 5-Business-Day Window)</option>
      </select>
    </div>
    <div>
      <label style="font-size:0.85rem;font-weight:600;">Tenant GUID / Workspace Domain / Okta Org</label>
      <input type="text" name="tenant_or_domain" required>
    </div>
    <div>
      <label style="font-size:0.85rem;font-weight:600;">OIDC Client ID</label>
      <input type="text" name="client_id" required>
    </div>
    <div>
      <label style="font-size:0.85rem;font-weight:600;">OIDC Client Secret (Encrypted at Rest)</label>
      <input type="password" name="client_secret" required>
    </div>
    <div>
      <label style="font-size:0.85rem;font-weight:600;">Monthly Identity Spend ($ USD, for SLA Credit Math)</label>
      <input type="text" name="monthly_identity_spend_usd" placeholder="e.g. 1200.00">
    </div>
    <div style="display:flex;align-items:center;gap:0.5rem;padding-top:1.4rem;">
      <input type="checkbox" name="auto_enable_sso_sla" checked style="width:auto;">
      <label style="font-size:0.9rem;font-weight:600;">Auto-Monitor SSO Provider SLA</label>
    </div>
    <div>
      <button type="submit" class="btn btn-primary">Save SSO Connector &amp; Provision SLA</button>
    </div>
  </form>
</div>
"""


_LOGIN_TMPL = """
<div style="max-width:540px;margin:2rem auto;">
  {% if auth_error %}
    <div style="background:#fef2f2;border:1px solid #ef4444;color:#991b1b;padding:0.85rem 1rem;border-radius:0.5rem;margin-bottom:1rem;font-weight:600;">
      {{ auth_error }}
    </div>
  {% endif %}
  <div class="card">
    <h2 style="font-size:1.2rem;font-weight:700;margin-bottom:0.5rem;">Sign In with Organization SSO (OIDC)</h2>
    <p style="color:#475569;font-size:0.9rem;margin-bottom:1rem;">Use Google Workspace, Microsoft Entra ID, or Okta single sign-on.</p>
    <div style="display:flex;gap:0.75rem;flex-wrap:wrap;">
      <a href="/auth/oidc/microsoft_entra_id/start" class="btn btn-primary" style="text-decoration:none;">Sign in with Microsoft</a>
      <a href="/auth/oidc/google_workspace/start" class="btn btn-primary" style="text-decoration:none;">Sign in with Google</a>
      <a href="/auth/oidc/okta/start" class="btn btn-secondary" style="text-decoration:none;">Sign in with Okta</a>
    </div>
  </div>

  <div class="card">
    <h3 style="font-size:1.05rem;font-weight:700;margin-bottom:0.4rem;">Offline Break-Glass Local Admin Login</h3>
    <p style="color:#64748b;font-size:0.85rem;margin-bottom:0.75rem;">
      Guaranteed offline login when primary WAN circuits or external OIDC identity providers are unreachable.
    </p>
    <form method="post" action="/auth/break-glass" style="display:grid;gap:0.75rem;">
      <div>
        <label style="font-size:0.85rem;font-weight:600;">Local Admin Username</label>
        <input type="text" name="username" required>
      </div>
      <div>
        <label style="font-size:0.85rem;font-weight:600;">Break-Glass Password</label>
        <input type="password" name="password" required>
      </div>
      <div>
        <button type="submit" class="btn btn-secondary">Break-Glass Sign In</button>
      </div>
    </form>
  </div>
</div>
"""


def _render_page(jinja_env: Environment, title: str, inner_tmpl: str, **ctx: Any) -> HTMLResponse:
    content = jinja_env.from_string(inner_tmpl).render(**ctx)
    full = jinja_env.from_string(_BASE_LAYOUT).render(
        title=title,
        content=content,
        flash=ctx.get("flash"),
        current_user=ctx.get("current_user"),
        monitor_active=bool(ctx.get("monitor_active", False)),
        needs_breakglass_rotation=bool(ctx.get("needs_breakglass_rotation", False)),
        legal_notice=LEGAL_EVIDENTIARY_NOTICE,
    )
    return HTMLResponse(full)


def _is_https_request(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    fwd_proto = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
    return fwd_proto == "https"


_OIDC_FLOW_TTL_SEC = 600.0
_OIDC_FLOW_MAX_PENDING = 256


def create_app(
    db_path: Path | None = None,
    templates_root: Path | None = None,
    contracts_out_dir: Path | None = None,
    master_key: str | None = None,
    enforce_auth: bool = False,
    break_glass_username: str | None = None,
    break_glass_password_hash: str | None = None,
    enable_background_monitor: bool | None = None,
    background_poll_tick_sec: float = 5.0,
    system_config_path: Path | None = None,
    database_url: str | None = None,
) -> FastAPI:
    load_dotenv_file()
    sys_cfg = resolve_system_config(default_path=system_config_path)
    resolved_db = db_path or Path(os.environ.get("SLA_PUNK_DB_PATH", "data/slapunk.sqlite3"))
    env_templates = os.environ.get("SLA_PUNK_TEMPLATES_ROOT", "").strip()
    resolved_templates = (
        templates_root
        or (Path(env_templates) if env_templates else None)
        or resolve_bundled_path("templates")
    )
    resolved_out_dir = contracts_out_dir or Path("data/contracts")
    resolved_enforce_auth = enforce_auth or os.environ.get("SLA_PUNK_ENFORCE_AUTH", "0") == "1"
    resolved_db_url = (
        database_url
        if database_url is not None
        else (None if db_path is not None else os.environ.get("DATABASE_URL"))
    )
    uses_postgres = bool(
        resolved_db_url and resolved_db_url.strip().startswith(("postgres://", "postgresql://", "postgresql+psycopg://"))
    )
    if master_key is not None:
        resolved_key = validate_master_key(master_key)
    else:
        resolved_key = resolve_or_persist_master_key(
            db_path=resolved_db,
            env_var=sys_cfg.security.master_key_env,
            require_explicit=resolved_enforce_auth or uses_postgres,
        )
    resolved_bg_user = break_glass_username or os.environ.get(
        sys_cfg.security.break_glass_admin.username_env, "admin"
    )
    raw_bg_hash = (
        break_glass_password_hash
        if break_glass_password_hash is not None
        else os.environ.get(sys_cfg.security.break_glass_admin.password_hash_env, "")
    )
    resolved_bg_hash = validate_break_glass_hash(raw_bg_hash)
    resolved_enable_mon = (
        enable_background_monitor
        if enable_background_monitor is not None
        else os.environ.get("SLA_PUNK_ENABLE_AUTO_MONITOR", "0") == "1"
    )

    db = create_storage_engine(
        db_path=resolved_db,
        database_url=resolved_db_url,
    )
    db.init_schema()
    jinja_env = Environment(loader=BaseLoader(), autoescape=True)
    session_mgr = SessionTokenManager(resolved_key)
    pending_oidc_flows: dict[str, dict[str, Any]] = {}
    auto_monitor = AutomaticSlaMonitor(
        storage=db,
        master_key=resolved_key,
        recovery_consecutive_healthy=sys_cfg.incident_engine.recovery_consecutive_healthy_probes,
        merge_flapping_window_sec=sys_cfg.incident_engine.merge_flapping_window_sec,
        max_warn_ntp_offset_ms=float(sys_cfg.evidence_and_retention.max_warn_ntp_offset_ms),
        min_same_interface_gap_sec=sys_cfg.scheduler.min_same_interface_gap_sec,
        raw_retention_days=sys_cfg.evidence_and_retention.raw_healthy_metrics_retention_days,
        auto_detect_gateway_canary=(
            sys_cfg.scheduler.local_canary.enabled
            and sys_cfg.scheduler.local_canary.auto_detect_default_gateway
        ),
        heartbeat_interval_sec=sys_cfg.scheduler.heartbeat_interval_sec,
        auto_stagger_offsets=sys_cfg.scheduler.auto_stagger_offsets,
        default_intervals_by_sla_pct=sys_cfg.scheduler.default_intervals_by_sla_pct,
        workdays=sys_cfg.incident_engine.business_calendar.workdays,
        country_holidays=sys_cfg.incident_engine.business_calendar.country_holidays,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if resolved_enable_mon:
            auto_monitor.start(poll_tick_sec=background_poll_tick_sec)
        try:
            yield
        finally:
            await auto_monitor.stop()

    app = FastAPI(
        title="SLA PUNK Operations & Credit Recovery Portal",
        version="0.3.0",
        lifespan=_lifespan,
    )

    def _effective_bg_hash() -> str:
        rotated = db.get_rotated_break_glass_hash()
        return rotated if rotated is not None else resolved_bg_hash

    def _needs_bg_rotation(user: SessionClaims | None) -> bool:
        return (
            user is not None
            and user.auth_method == "break_glass"
            and sys_cfg.security.break_glass_admin.require_password_rotation_on_first_boot
            and bool(resolved_bg_hash)
            and db.get_rotated_break_glass_hash() is None
        )

    def _get_session(request: Request) -> SessionClaims | None:
        tok = request.cookies.get("slapunk_session")
        claims = session_mgr.verify_token(tok)
        if claims is not None:
            return claims
        if not resolved_enforce_auth:
            return SessionClaims(email="local-dev@localhost", role=UserRole.NETENG, exp=9999999999, auth_method="dev")
        return None

    def _require_roles(request: Request, allowed: set[UserRole]) -> SessionClaims:
        claims = _get_session(request)
        if claims is None:
            raise HTTPException(status_code=401, detail="Authentication required.")
        if claims.role not in allowed:
            raise HTTPException(status_code=403, detail=f"Role `{claims.role.value}` is not permitted for this action.")
        return claims

    def _prune_pending_oidc_flows(now_ts: float) -> None:
        expired_keys = [
            st
            for st, item in pending_oidc_flows.items()
            if now_ts - float(item.get("created_at", 0.0)) > _OIDC_FLOW_TTL_SEC
        ]
        for st in expired_keys:
            pending_oidc_flows.pop(st, None)
        while len(pending_oidc_flows) >= _OIDC_FLOW_MAX_PENDING:
            oldest_state = next(iter(pending_oidc_flows))
            pending_oidc_flows.pop(oldest_state, None)

    @app.get("/auth/login", response_class=HTMLResponse)
    def login_page() -> HTMLResponse:
        return _render_page(jinja_env, "Sign In", _LOGIN_TMPL)

    @app.post("/auth/break-glass", response_model=None)
    def break_glass_login(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
    ) -> Response:
        if not sys_cfg.security.break_glass_admin.enabled:
            resp_disabled = _render_page(
                jinja_env,
                "Sign In",
                _LOGIN_TMPL,
                auth_error="Break-glass local admin login is disabled by system policy.",
            )
            resp_disabled.status_code = 403
            return resp_disabled
        active_hash = _effective_bg_hash()
        user_ok = hmac.compare_digest(username.strip(), resolved_bg_user)
        pw_ok = bool(active_hash) and verify_break_glass_password(password, active_hash)
        if not (user_ok and pw_ok):
            resp_err = _render_page(
                jinja_env,
                "Sign In",
                _LOGIN_TMPL,
                auth_error="Invalid break-glass username or password.",
            )
            resp_err.status_code = 401
            return resp_err

        tok = session_mgr.issue_token(
            email=resolved_bg_user,
            role=UserRole.NETENG,
            auth_method="break_glass",
        )
        resp = RedirectResponse(url="/", status_code=303)
        resp.set_cookie(
            "slapunk_session",
            tok,
            httponly=True,
            samesite="lax",
            secure=_is_https_request(request),
        )
        return resp

    @app.get("/auth/logout")
    def logout() -> RedirectResponse:
        resp = RedirectResponse(url="/auth/login", status_code=303)
        resp.delete_cookie("slapunk_session")
        return resp

    @app.get("/auth/oidc/{provider}/start")
    def oidc_start(provider: str, request: Request) -> RedirectResponse:
        prov = SsoProviderType(provider)
        if sys_cfg.sso.active_providers and prov.value not in sys_cfg.sso.active_providers:
            raise HTTPException(
                status_code=403,
                detail=f"SSO provider `{prov.value}` is not enabled in `sso.active_providers`.",
            )
        sso_cfg = db.get_sso_connector(prov.value)
        if sso_cfg is None:
            raise HTTPException(status_code=400, detail=f"SSO provider `{prov.value}` is not configured yet.")

        now_ts = time.time()
        _prune_pending_oidc_flows(now_ts)
        verifier, challenge = generate_pkce_pair()
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        redirect_uri = str(request.url_for("oidc_callback", provider=prov.value))
        if _is_https_request(request) and redirect_uri.startswith("http://"):
            redirect_uri = "https://" + redirect_uri.removeprefix("http://")
        pending_oidc_flows[state] = {
            "provider": prov.value,
            "verifier": verifier,
            "nonce": nonce,
            "redirect_uri": redirect_uri,
            "created_at": now_ts,
        }
        auth_url = build_oidc_authorization_url(
            provider=prov,
            tenant_or_domain=sso_cfg["tenant_or_domain"],
            client_id=sso_cfg["client_id"],
            redirect_uri=redirect_uri,
            state=state,
            nonce=nonce,
            code_challenge=challenge,
        )
        return RedirectResponse(url=auth_url, status_code=302)

    @app.get("/auth/oidc/{provider}/callback")
    async def oidc_callback(provider: str, code: str, state: str, request: Request) -> RedirectResponse:
        _prune_pending_oidc_flows(time.time())
        flow = pending_oidc_flows.pop(state, None)
        if flow is None or flow["provider"] != provider:
            raise HTTPException(status_code=400, detail="Invalid or expired OIDC state.")
        prov = SsoProviderType(provider)
        sso_cfg = db.get_sso_connector(prov.value)
        if sso_cfg is None:
            raise HTTPException(status_code=400, detail="SSO connector missing.")
        secret = decrypt_secret(sso_cfg["encrypted_client_secret"], resolved_key)
        try:
            default_oidc_role = UserRole(sys_cfg.sso.role_mapping.default_role)
        except ValueError:
            default_oidc_role = UserRole.HELPDESK

        try:
            claims = await exchange_oidc_code_and_map_role(
                provider=prov,
                tenant_or_domain=sso_cfg["tenant_or_domain"],
                client_id=sso_cfg["client_id"],
                client_secret=secret,
                redirect_uri=flow["redirect_uri"],
                code=code,
                code_verifier=flow["verifier"],
                expected_state=state,
                received_state=state,
                expected_nonce=flow["nonce"],
                group_role_map=sys_cfg.sso.role_mapping.group_claims,
                default_role=default_oidc_role,
            )
        except OidcValidationError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

        tok = session_mgr.issue_token(email=claims.email, role=claims.role, auth_method=prov.value)
        resp = RedirectResponse(url="/", status_code=303)
        resp.set_cookie(
            "slapunk_session",
            tok,
            httponly=True,
            samesite="lax",
            secure=_is_https_request(request),
        )
        return resp

    def _incident_context(inc_row: dict[str, Any], contract: MonitoredServiceContract | None) -> dict[str, Any]:
        started = datetime.fromisoformat(inc_row["started_at_utc"])
        end_str = inc_row.get("resolved_at_utc") or inc_row["last_failure_utc"]
        end_dt = datetime.fromisoformat(end_str)
        downtime_min = max(0.0, (end_dt - started).total_seconds() / 60.0)
        monthly_uptime = max(0.0, 100.0 - (downtime_min / 43200.0) * 100.0)

        est_usd = 0.0
        est_days = 0.0
        credit_display = "N/A"
        urgent = False
        curr = contract.billing.currency.upper() if contract is not None else "USD"

        if contract is not None:
            est = estimate_service_credit(
                downtime_min,
                monthly_uptime,
                contract,
                single_incident_minutes=downtime_min,
            )
            if est.eligible:
                if est.credit_unit == "service_days":
                    est_days = est.credit_amount
                    credit_display = f"{est.credit_amount:g} service days"
                elif curr == "USD":
                    est_usd = est.credit_amount
                    credit_display = f"${est.credit_amount:,.2f}"
                else:
                    credit_display = f"{est.credit_amount:,.2f} {curr}"
            else:
                credit_display = "Best-Effort / $0.00" if curr == "USD" else f"Best-Effort / 0.00 {curr}"

            urgent = (
                contract.credit_rules.clock_starts_on == ClockStartsOn.TICKET_OPEN
                and inc_row["status"] == ClaimStatus.DETECTED.value
                and not inc_row.get("carrier_ticket_number")
            )

        raw_app = inc_row.get("approved_credit_amount")
        is_service_days_contract = (
            contract is not None and contract.credit_rules.credit_unit == CreditUnit.SERVICE_DAYS
        )
        approved_days = 0
        if raw_app is None:
            approved_display = "—"
            approved_usd = 0.0
        elif is_service_days_contract:
            approved_days = round(float(raw_app))
            approved_usd = 0.0
            approved_display = f"{approved_days:g} service days"
        elif curr == "USD":
            approved_usd = float(raw_app)
            approved_display = f"${approved_usd:,.2f}"
        else:
            approved_usd = 0.0
            approved_display = f"{float(raw_app):,.2f} {curr}"

        return {
            **inc_row,
            "service_name": contract.name if contract else inc_row["service_identifier"],
            "downtime_minutes": downtime_min,
            "est_usd": est_usd,
            "est_days": est_days,
            "approved_usd": approved_usd,
            "approved_days": approved_days,
            "credit_display": credit_display,
            "approved_display": approved_display,
            "urgent_ticket_open": urgent,
        }

    @app.get("/", response_model=None)
    def dashboard(request: Request) -> Response:
        user = _get_session(request)
        if user is None:
            return RedirectResponse(url="/auth/login", status_code=303)

        contracts = db.list_contracts()
        contract_map = {c.service_identifier: c for c in contracts}
        slots = {
            s.service_id: s
            for s in compute_staggered_offsets(
                contracts,
                min_gap_sec=sys_cfg.scheduler.min_same_interface_gap_sec,
                auto_stagger=sys_cfg.scheduler.auto_stagger_offsets,
                default_intervals_by_sla_pct=sys_cfg.scheduler.default_intervals_by_sla_pct,
            )
            if not s.is_heavy_probe
        }
        service_rows = []
        for c in contracts:
            if not c.probe_config.is_probe_ready:
                health_state = "DRAFT"
                telemetry_summary = ""
            else:
                recent_probes = db.get_recent_probe_results(c.service_identifier, limit=20)
                if not recent_probes:
                    health_state = "AWAITING"
                    telemetry_summary = ""
                else:
                    latest = recent_probes[0]
                    passed_sla, _ = evaluate_probe_against_sla_targets(latest, c)
                    rate_ok, _, _ = evaluate_rolling_http_error_rate(recent_probes, c)
                    if not latest.succeeded:
                        health_state = "DOWN"
                    elif not passed_sla or not rate_ok:
                        health_state = "DEGRADED"
                    else:
                        health_state = "UP"
                    lat_txt = f"{latest.latency_ms:.1f} ms" if latest.latency_ms is not None else "n/a"
                    loss_txt = f"{latest.packet_loss_pct:g}% loss" if latest.packet_loss_pct is not None else ""
                    bw_txt = f"{latest.throughput_mbps:.1f} Mbps" if latest.throughput_mbps is not None else ""
                    telemetry_summary = f"{latest.probe_type}: {lat_txt} {loss_txt} {bw_txt}".strip()

            service_rows.append(
                {
                    "contract": c,
                    "interval_sec": slots[c.service_identifier].interval_sec if c.service_identifier in slots else 300,
                    "offset_sec": slots[c.service_identifier].offset_sec if c.service_identifier in slots else 0,
                    "health_state": health_state,
                    "telemetry_summary": telemetry_summary,
                }
            )

        raw_incidents = db.list_incidents()
        chronic_breaches = []
        for c in contracts:
            chron = evaluate_chronic_outage_exit_eligibility(c, raw_incidents)
            if chron.eligible_for_etf_free_termination:
                chronic_breaches.append(
                    {
                        "service_name": c.name,
                        "service_id": c.service_identifier,
                        "reasons_text": "; ".join(chron.trigger_reasons),
                    }
                )
        incident_rows = []
        for row in raw_incidents:
            inc_contract = contract_map.get(row["service_identifier"])
            if inc_contract is None:
                inc_contract, _ = db.get_incident_contract(row["incident_id"])
            incident_rows.append(_incident_context(row, inc_contract))
        urgent_banners = [r for r in incident_rows if r["urgent_ticket_open"]]
        total_est_usd = sum(r["est_usd"] for r in incident_rows)
        total_days = sum(r["est_days"] for r in incident_rows)
        total_approved = sum(float(r["approved_usd"]) for r in incident_rows)
        total_approved_days = sum(int(r["approved_days"]) for r in incident_rows)

        return _render_page(
            jinja_env,
            "Dashboard",
            _DASHBOARD_TMPL,
            current_user=user,
            monitor_active=auto_monitor.is_running,
            needs_breakglass_rotation=_needs_bg_rotation(user),
            contracts=contracts,
            service_rows=service_rows,
            incidents=raw_incidents,
            incident_rows=incident_rows,
            urgent_banners=urgent_banners,
            chronic_breaches=chronic_breaches,
            total_estimated_usd=total_est_usd,
            total_service_days=int(total_days),
            total_approved_usd=total_approved,
            total_approved_service_days=total_approved_days,
        )

    def _render_import_page(
        user: SessionClaims,
        yaml_prefill: str = "",
        import_errors: list[str] | None = None,
        status_code: int = 200,
    ) -> HTMLResponse:
        presets_dir = resolved_templates / "providers"
        presets = sorted(str(p.relative_to(presets_dir)) for p in presets_dir.rglob("*.yaml"))
        prompt_path = resolved_templates / "BYO_LLM_PROMPT.md"
        raw_prompt_doc = prompt_path.read_text(encoding="utf-8") if prompt_path.exists() else ""
        if "```text" in raw_prompt_doc:
            byo_prompt = raw_prompt_doc.split("```text", 1)[1].rsplit("```", 1)[0].strip()
        else:
            byo_prompt = raw_prompt_doc.strip()

        tp_path = resolved_templates / "BYO_LLM_TEST_PLAN_PROMPT.md"
        raw_tp_doc = tp_path.read_text(encoding="utf-8") if tp_path.exists() else ""
        if "```text" in raw_tp_doc:
            test_plan_prompt = raw_tp_doc.split("```text", 1)[1].rsplit("```", 1)[0].strip()
        else:
            test_plan_prompt = raw_tp_doc.strip()

        resp = _render_page(
            jinja_env,
            "Import Contract",
            _NEW_CONTRACT_TMPL,
            current_user=user,
            presets=presets,
            byo_prompt=byo_prompt,
            test_plan_prompt=test_plan_prompt,
            yaml_prefill=yaml_prefill,
            import_errors=import_errors or [],
        )
        resp.status_code = status_code
        return resp

    @app.get("/contracts/new", response_class=HTMLResponse)
    def new_contract_page(request: Request) -> HTMLResponse:
        user = _require_roles(request, {UserRole.NETENG})
        return _render_import_page(user)

    @app.get("/contracts/{service_id}/edit", response_class=HTMLResponse)
    def edit_contract_page(service_id: str, request: Request) -> HTMLResponse:
        user = _require_roles(request, {UserRole.NETENG})
        contract = db.get_contract(service_id)
        if contract is None:
            raise HTTPException(status_code=404, detail="Service not found.")
        prefill = yaml.safe_dump({"monitored_service": contract.model_dump(mode="json")}, sort_keys=False)
        return _render_import_page(user, yaml_prefill=prefill)

    @app.post("/contracts/{service_id}/delete")
    def delete_contract_route(service_id: str, request: Request) -> RedirectResponse:
        _require_roles(request, {UserRole.NETENG})
        if not db.delete_contract(service_id):
            raise HTTPException(status_code=404, detail="Service not found.")
        return RedirectResponse(url="/", status_code=303)

    @app.post("/contracts/import", response_model=None)
    def import_contract_yaml(request: Request, yaml_content: str = Form(...)) -> Response:
        user = _require_roles(request, {UserRole.NETENG})
        try:
            contracts = validate_contracts_yaml_str(yaml_content)
        except ContractImportError as exc:
            return _render_import_page(
                user=user,
                yaml_prefill=yaml_content,
                import_errors=exc.issues,
                status_code=422,
            )

        for contract in contracts:
            db.upsert_contract(contract)
        return RedirectResponse(url="/", status_code=303)

    @app.post("/contracts/from-preset")
    def import_from_preset(
        request: Request,
        preset_relpath: str = Form(...),
        service_identifier: str = Form(...),
    ) -> RedirectResponse:
        _require_roles(request, {UserRole.NETENG})
        preset_file = (resolved_templates / "providers" / preset_relpath).resolve()
        providers_root = (resolved_templates / "providers").resolve()
        if not str(preset_file).startswith(str(providers_root)) or not preset_file.exists():
            raise HTTPException(status_code=404, detail="Preset not found.")

        contract = validate_contract_yaml(preset_file)
        cleaned_id = service_identifier.strip()
        contract.service_identifier = cleaned_id
        if cleaned_id and not cleaned_id.startswith("REPLACE-") and contract.probe_config.target:
            okta_host = cleaned_id if ".okta." in cleaned_id else f"{cleaned_id}.okta.com"
            contract.probe_config.target = (
                contract.probe_config.target.replace("${ENTRA_TENANT_ID}", cleaned_id)
                .replace("${GOOGLE_WORKSPACE_DOMAIN}", cleaned_id)
                .replace("REPLACE-WITH-OKTA-ORG-DOMAIN", cleaned_id)
                .replace("REPLACE-ORG.okta.com", okta_host)
            )
        db.upsert_contract(contract)
        return RedirectResponse(url="/", status_code=303)

    @app.post("/services/{service_id}/probe")
    async def trigger_live_probe(service_id: str, request: Request) -> RedirectResponse:
        _require_roles(request, {UserRole.NETENG})
        contract = db.get_contract(service_id)
        if contract is None:
            raise HTTPException(status_code=404, detail="Service not found.")
        if not contract.probe_config.is_probe_ready or not contract.probe_config.target:
            raise HTTPException(status_code=400, detail="Draft/Umbrella contract has no target configured yet.")
        await auto_monitor.run_service_cycle(contract)
        return RedirectResponse(url="/", status_code=303)

    @app.post("/services/{service_id}/record-outage")
    def record_service_outage(
        service_id: str,
        request: Request,
        downtime_minutes: float = Form(30.0),
        raw_probe_log: str = Form(...),
    ) -> RedirectResponse:
        user = _require_roles(request, {UserRole.NETENG})
        contract = db.get_contract(service_id)
        if contract is None:
            raise HTTPException(status_code=404, detail="Service not found.")

        now = datetime.now(UTC)
        started = now - timedelta(minutes=max(1.0, downtime_minutes))
        inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
        inc = IncidentRecord(
            incident_id=inc_id,
            service_id=service_id,
            started_at_utc=started,
            last_failure_utc=now,
            resolved_at_utc=now,
        )
        db.upsert_incident(
            inc,
            now_utc=now,
            contract=contract,
            actor_email=user.email,
            actor_role=user.role.value,
            auth_method=user.auth_method,
            event_note="Manual/diagnostic outage recorded via Web UI",
        )

        ntp = read_local_ntp_status(
            max_warn_offset_ms=float(sys_cfg.evidence_and_retention.max_warn_ntp_offset_ms)
        )
        prev_hash = db.get_latest_evidence_hash(inc_id)
        signing_pem = (
            os.environ.get("SLA_PUNK_EVIDENCE_PRIVATE_KEY", "").strip()
            or derive_ed25519_private_key_pem_from_master_key(resolved_key)
        )
        bundle = freeze_evidence_bundle(
            bundle_id=f"EV-{uuid.uuid4().hex[:8].upper()}",
            incident_id=inc_id,
            raw_logs=[raw_probe_log],
            prev_hash=prev_hash,
            created_at_utc=now,
            ntp_clock_offset_ms=ntp.offset_ms if ntp.offset_ms is not None else 0.0,
            ntp_sync_status=ntp.source if ntp.synchronized else f"unsynced:{ntp.source}",
            provenance="manual_operator_entry",
            vantage_host=current_vantage_hostname(),
            contract_sha256=compute_contract_sha256(contract),
            signing_private_key_pem=signing_pem,
        )
        db.append_evidence_bundle(bundle)
        return RedirectResponse(url=f"/incidents/{inc_id}", status_code=303)

    @app.get("/incidents/{incident_id}", response_class=HTMLResponse)
    def incident_detail(incident_id: str, request: Request) -> HTMLResponse:
        user = _require_roles(request, {UserRole.NETENG, UserRole.HELPDESK, UserRole.CBO})
        inc_row = db.get_incident(incident_id)
        if inc_row is None:
            raise HTTPException(status_code=404, detail="Incident not found.")
        contract, contract_sha = db.get_incident_contract(incident_id)
        if contract is None:
            raise HTTPException(status_code=404, detail="Associated contract not found.")

        bundles = db.list_evidence_bundles(incident_id)
        audit_events = db.list_incident_audit_events(incident_id)
        chain_ok = verify_evidence_chain(bundles)
        ctx = _incident_context(inc_row, contract)

        started = datetime.fromisoformat(inc_row["started_at_utc"])
        end_dt = datetime.fromisoformat(inc_row.get("resolved_at_utc") or inc_row["last_failure_utc"])
        inc_obj = IncidentRecord(
            incident_id=incident_id,
            service_id=contract.service_identifier,
            started_at_utc=started,
            last_failure_utc=end_dt,
            resolved_at_utc=end_dt,
            status=ClaimStatus(inc_row["status"]),
            carrier_ticket_number=inc_row.get("carrier_ticket_number"),
        )
        monthly_uptime = max(0.0, 100.0 - (inc_obj.downtime_minutes / 43200.0) * 100.0)
        est = estimate_service_credit(
            inc_obj.downtime_minutes,
            monthly_uptime,
            contract,
            single_incident_minutes=inc_obj.downtime_minutes,
        )
        deadlines = compute_claim_deadlines(
            end_dt,
            contract.credit_rules,
            workdays=sys_cfg.incident_engine.business_calendar.workdays,
            country_holidays=sys_cfg.incident_engine.business_calendar.country_holidays,
        )
        pkgs = build_breach_notification_packages(contract, inc_obj, bundles, est, deadlines)
        hd_html = pkgs[0].body_html if pkgs else ""

        return _render_page(
            jinja_env,
            f"Incident {incident_id}",
            _INCIDENT_DETAIL_TMPL,
            current_user=user,
            inc=inc_row,
            contract=contract,
            contract_sha256=contract_sha or compute_contract_sha256(contract),
            audit_events=audit_events,
            chain_valid=chain_ok,
            credit_display=ctx["credit_display"],
            show_ticket_urgency=ctx["urgent_ticket_open"],
            statuses=[s.value for s in ClaimStatus],
            helpdesk_preview_html=hd_html,
        )

    @app.post("/incidents/{incident_id}/claim")
    def update_claim_lifecycle(
        incident_id: str,
        request: Request,
        status: str = Form(...),
        carrier_ticket_number: str = Form(""),
        rfo_summary: str = Form(""),
        approved_credit_amount: str = Form(""),
    ) -> RedirectResponse:
        user = _require_roles(request, {UserRole.NETENG, UserRole.HELPDESK, UserRole.CBO})
        target_status = ClaimStatus(status)
        parsed_credit = float(approved_credit_amount) if approved_credit_amount.strip() else None

        # Help Desk can only manage operational ticket/RFO states, never financial credit approvals
        helpdesk_allowed = {ClaimStatus.DETECTED, ClaimStatus.TICKET_OPENED, ClaimStatus.RFO_RECEIVED}
        if user.role == UserRole.HELPDESK and (target_status not in helpdesk_allowed or parsed_credit is not None):
            raise HTTPException(
                status_code=403,
                detail="Help Desk role cannot approve or modify financial credit claims.",
            )

        if db.get_incident(incident_id) is None:
            raise HTTPException(status_code=404, detail="Incident not found.")
        db.update_incident_claim(
            incident_id=incident_id,
            status=target_status,
            carrier_ticket_number=carrier_ticket_number.strip() or None,
            rfo_summary=rfo_summary.strip() or None,
            approved_credit_amount=parsed_credit,
            actor_email=user.email,
            actor_role=user.role.value,
            auth_method=user.auth_method,
        )
        return RedirectResponse(url=f"/incidents/{incident_id}", status_code=303)

    @app.get("/incidents/{incident_id}/arbitration.zip")
    def download_arbitration_zip(incident_id: str, request: Request) -> Response:
        _require_roles(request, {UserRole.NETENG, UserRole.HELPDESK, UserRole.CBO})
        inc_row = db.get_incident(incident_id)
        if inc_row is None:
            raise HTTPException(status_code=404, detail="Incident not found.")
        contract, contract_sha = db.get_incident_contract(incident_id)
        if contract is None:
            raise HTTPException(status_code=404, detail="Contract not found.")
        bundles = db.list_evidence_bundles(incident_id)
        audit_events = db.list_incident_audit_events(incident_id)

        with tempfile.TemporaryDirectory() as tmpdir:
            zip_path = export_arbitration_zip(
                incident_id=incident_id,
                contract=contract,
                bundles=bundles,
                output_dir=Path(tmpdir),
                audit_events=audit_events,
                contract_sha256_override=contract_sha,
            )
            zip_bytes = zip_path.read_bytes()

        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="arbitration_{incident_id}.zip"'},
        )

    @app.get("/admin/email-setup", response_class=HTMLResponse)
    def email_setup_page(request: Request) -> HTMLResponse:
        user = _require_roles(request, {UserRole.NETENG})
        saved = db.get_mail_relay_config()
        transport = saved["transport"] if saved else "none"
        return _render_page(
            jinja_env,
            "Email Relays Setup",
            _EMAIL_SETUP_TMPL,
            current_user=user,
            active_transport=transport,
        )

    @app.post("/admin/email-setup/m365")
    def save_m365_relay(
        request: Request,
        tenant_id: str = Form(...),
        client_id: str = Form(...),
        client_secret: str = Form(...),
        from_mailbox: str = Form(...),
    ) -> RedirectResponse:
        _require_roles(request, {UserRole.NETENG})
        db.save_mail_relay_config(
            transport="m365_graph",
            config_dict={
                "tenant_id": tenant_id.strip(),
                "client_id": client_id.strip(),
                "from_mailbox": from_mailbox.strip(),
            },
            encrypted_secret=encrypt_secret(client_secret, resolved_key),
        )
        return RedirectResponse(url="/admin/email-setup", status_code=303)

    @app.post("/admin/email-setup/google")
    def save_google_relay(
        request: Request,
        host: str = Form("smtp-relay.gmail.com"),
        port: int = Form(587),
        from_address: str = Form(...),
        password: str = Form(""),
    ) -> RedirectResponse:
        _require_roles(request, {UserRole.NETENG})
        enc_pw = encrypt_secret(password, resolved_key) if password.strip() else None
        db.save_mail_relay_config(
            transport="google_workspace_relay",
            config_dict={
                "host": host.strip(),
                "port": port,
                "from_address": from_address.strip(),
                "use_starttls": port == 587,
                "use_implicit_tls": port == 465,
            },
            encrypted_secret=enc_pw,
        )
        return RedirectResponse(url="/admin/email-setup", status_code=303)

    @app.post("/admin/email-setup/test")
    async def test_active_email_relay(request: Request, recipient: str = Form(...)) -> dict[str, Any]:
        _require_roles(request, {UserRole.NETENG})
        saved = db.get_mail_relay_config()
        if saved is None:
            return {"succeeded": False, "detail": "No email relay configured."}
        cfg = saved["config"]
        secret = decrypt_secret(saved["encrypted_secret"], resolved_key) if saved["encrypted_secret"] else ""

        if saved["transport"] == "m365_graph":
            diag = await send_via_m365_graph(
                M365GraphMailConfig(
                    tenant_id=cfg["tenant_id"],
                    client_id=cfg["client_id"],
                    client_secret=secret,
                    from_mailbox=cfg["from_mailbox"],
                ),
                recipients=[recipient],
                subject="[SLA PUNK] Microsoft Graph OAuth2 Relay Diagnostic",
                body_html="<p>Microsoft Graph Mail.Send OAuth2 relay is operational.</p>",
                attachments=[],
            )
            return {"succeeded": diag.succeeded, "detail": diag.detail}

        diag = await send_via_google_workspace_relay(
            GoogleSmtpRelayConfig(
                host=cfg["host"],
                port=int(cfg["port"]),
                from_address=cfg["from_address"],
                use_starttls=bool(cfg.get("use_starttls", True)),
                use_implicit_tls=bool(cfg.get("use_implicit_tls", False)),
                username=cfg["from_address"] if secret else None,
                password=secret or None,
            ),
            recipients=[recipient],
            subject="[SLA PUNK] Google Workspace SMTP Relay Diagnostic",
            body_html="<p>Google Workspace SMTP Relay is operational.</p>",
            attachments=[],
        )
        return {"succeeded": diag.succeeded, "detail": diag.detail}

    @app.get("/admin/sso-setup", response_class=HTMLResponse)
    def sso_setup_page(request: Request) -> HTMLResponse:
        user = _require_roles(request, {UserRole.NETENG})
        return _render_page(jinja_env, "SSO & Identity SLA Setup", _SSO_SETUP_TMPL, current_user=user)

    @app.post("/admin/sso-setup")
    def save_sso_setup(
        request: Request,
        provider: str = Form(...),
        tenant_or_domain: str = Form(...),
        client_id: str = Form(...),
        client_secret: str = Form(...),
        monthly_identity_spend_usd: str = Form(""),
        auto_enable_sso_sla: str = Form(""),
    ) -> RedirectResponse:
        _require_roles(request, {UserRole.NETENG})
        mrc = float(monthly_identity_spend_usd) if monthly_identity_spend_usd.strip() else None
        configure_sso_and_provision_sla(
            setup_input=SsoConnectorSetupInput(
                provider=SsoProviderType(provider),
                tenant_or_domain=tenant_or_domain.strip(),
                client_id=client_id.strip(),
                client_secret=client_secret,
                auto_enable_sso_sla_monitor=bool(auto_enable_sso_sla),
                monthly_identity_spend_usd=mrc,
            ),
            templates_root=resolved_templates,
            output_contracts_dir=resolved_out_dir,
            storage=db,
            master_key=resolved_key,
        )
        return RedirectResponse(url="/", status_code=303)

    _MONTHLY_REPORT_TMPL = """
    <style>
      @media print {
        header, .no-print { display: none !important; }
        body { background: #ffffff !important; }
        .card { border: none !important; padding: 0 !important; }
      }
    </style>
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.75rem;">
        <div>
          <h2 style="font-size:1.25rem;font-weight:700;">Monthly SLA Compliance &amp; Credit Exposure Report ({{ report.year }}-{{ "%02d"|format(report.month) }})</h2>
          <p style="color:#64748b;font-size:0.88rem;">Excludes scheduled maintenance windows and local power/CPE faults (<code>closed_excluded</code>).</p>
        </div>
        <div class="no-print" style="display:flex;gap:0.6rem;">
          <a href="/reports/monthly.csv?year={{ report.year }}&amp;month={{ report.month }}" class="btn btn-primary" style="text-decoration:none;">Download CSV</a>
          <a href="/reports/monthly.pdf?year={{ report.year }}&amp;month={{ report.month }}" class="btn btn-primary" style="text-decoration:none;background:#0f766e;">Download Executive PDF</a>
          <button onclick="window.print()" class="btn btn-secondary">Print</button>
        </div>
      </div>

      <p style="margin-bottom:1rem;font-size:0.95rem;">
        <strong>Total Estimated Credit (USD):</strong> ${{ "%.2f"|format(report.total_estimated_usd) }} |
        <strong>Estimated Service Days:</strong> {{ report.total_estimated_service_days }} |
        <strong>Total Approved (USD):</strong> ${{ "%.2f"|format(report.total_approved_usd) }}
        {% if report.total_approved_service_days > 0 %}
          | <strong>Approved Service Days:</strong> {{ report.total_approved_service_days }} days
        {% endif %}
        {% for curr_code, bucket in report.totals_by_currency.items() if curr_code != "USD" %}
          | <strong>{{ curr_code }} Subtotals:</strong> Est. {{ "{:,.2f}".format(bucket.estimated) }} {{ curr_code }} / Approved {{ "{:,.2f}".format(bucket.approved) }} {{ curr_code }}
        {% endfor %}
      </p>

      <table>
        <thead>
          <tr>
            <th>Service</th>
            <th>Provider</th>
            <th>Target %</th>
            <th>Measured Uptime %</th>
            <th>Claimable (min)</th>
            <th>Excluded (min)</th>
            <th>Est. Credit</th>
            <th>Approved</th>
          </tr>
        </thead>
        <tbody>
          {% for r in report.rows %}
            <tr>
              <td><strong>{{ r.service_name }}</strong> (<code>{{ r.service_identifier }}</code>)</td>
              <td>{{ r.provider }}</td>
              <td>{{ r.target_availability_pct if r.target_availability_pct is not none else "Best-Effort" }}</td>
              <td>{{ "%.4f"|format(r.monthly_uptime_pct) }}%</td>
              <td>{{ "%.1f"|format(r.claimable_downtime_minutes) }}</td>
              <td>{{ "%.1f"|format(r.excluded_downtime_minutes) }}</td>
              <td>
                {% if r.is_service_days_unit %}
                  {{ r.estimated_service_days }} days
                {% elif r.currency == "USD" %}
                  ${{ "%.2f"|format(r.estimated_credit_usd) }}
                {% else %}
                  {{ "{:,.2f}".format(r.estimated_credit_currency) }} {{ r.currency }}
                {% endif %}
              </td>
              <td>
                {% if r.is_service_days_unit %}
                  {{ r.approved_service_days }} days
                {% elif r.currency == "USD" %}
                  ${{ "%.2f"|format(r.approved_credit_usd) }}
                {% else %}
                  {{ "{:,.2f}".format(r.approved_credit_currency) }} {{ r.currency }}
                {% endif %}
              </td>
            </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
    """

    @app.get("/reports/monthly", response_class=HTMLResponse)
    def monthly_report_page(
        request: Request,
        year: int | None = None,
        month: int | None = None,
    ) -> HTMLResponse:
        user = _require_roles(request, {UserRole.NETENG, UserRole.HELPDESK, UserRole.CBO})
        now = datetime.now(UTC)
        rep = generate_monthly_cbo_report(db, year=year or now.year, month=month or now.month)
        return _render_page(
            jinja_env,
            "Monthly SLA Report",
            _MONTHLY_REPORT_TMPL,
            current_user=user,
            report=rep,
        )

    @app.get("/reports/monthly.csv")
    def monthly_report_csv(
        request: Request,
        year: int | None = None,
        month: int | None = None,
    ) -> Response:
        _require_roles(request, {UserRole.NETENG, UserRole.HELPDESK, UserRole.CBO})
        now = datetime.now(UTC)
        y = year or now.year
        m = month or now.month
        rep = generate_monthly_cbo_report(db, year=y, month=m)
        csv_body = render_monthly_report_csv(rep)
        return Response(
            content=csv_body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="sla_punk_report_{y}_{m:02d}.csv"'},
        )

    @app.get("/reports/monthly.pdf")
    def monthly_report_pdf(
        request: Request,
        year: int | None = None,
        month: int | None = None,
    ) -> Response:
        _require_roles(request, {UserRole.NETENG, UserRole.HELPDESK, UserRole.CBO})
        now = datetime.now(UTC)
        y = year or now.year
        m = month or now.month
        rep = generate_monthly_cbo_report(db, year=y, month=m)
        pdf_bytes = render_monthly_report_pdf(rep)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="sla_punk_report_{y}_{m:02d}.pdf"'},
        )

    _SERVICE_DETAIL_TMPL = """
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.75rem;">
        <div>
          <h2 style="font-size:1.25rem;font-weight:700;">{{ contract.name }} (<code>{{ contract.service_identifier }}</code>)</h2>
          <p style="color:#475569;font-size:0.9rem;margin-top:0.25rem;">
            Provider: <strong>{{ contract.provider }}</strong> |
            Category: <code>{{ contract.service_category.value }}</code> |
            Mode: <code>{{ contract.sla_tier_mode.value }}</code> |
            Target: <code>{{ contract.probe_config.target or 'Draft' }}</code> |
            Display Timezone: <code>{{ display_tz }}</code>
          </p>
        </div>
        <div style="display:flex;gap:0.5rem;">
          <a href="/contracts/{{ contract.service_identifier }}/edit" class="btn btn-secondary" style="text-decoration:none;">Edit Contract YAML</a>
          <a href="/" class="btn btn-secondary" style="text-decoration:none;">Back to Dashboard</a>
        </div>
      </div>
    </div>

    <div class="card">
      <h3 style="font-size:1.05rem;font-weight:700;margin-bottom:0.75rem;">Zero-CDN Historical Telemetry Sparklines</h3>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:0.85rem;">
        <div>{{ svg_latency | safe }}</div>
        <div>{{ svg_loss | safe }}</div>
        <div>{{ svg_jitter | safe }}</div>
        <div>{{ svg_throughput | safe }}</div>
      </div>
    </div>

    <div class="card">
      <h3 style="font-size:1.05rem;font-weight:700;margin-bottom:0.65rem;">Recent Probe Telemetry (UTC + {{ display_tz }})</h3>
      {% if recent_rows %}
        <table>
          <thead>
            <tr>
              <th>Timestamp (UTC &amp; Local)</th>
              <th>Probe</th>
              <th>Status</th>
              <th>Latency / Jitter / Loss / BW</th>
              <th>Executed Command</th>
            </tr>
          </thead>
          <tbody>
            {% for pr in recent_rows %}
              <tr>
                <td><code>{{ pr.dual_timestamp }}</code></td>
                <td><code>{{ pr.probe_type }}</code></td>
                <td>
                  {% if pr.succeeded %}
                    <span class="badge" style="background:#dcfce7;color:#166534;">OK</span>
                  {% else %}
                    <span class="badge" style="background:#fee2e2;color:#991b1b;">FAIL</span>
                  {% endif %}
                </td>
                <td>{{ pr.metrics_summary }}</td>
                <td><code>{{ pr.executed_command }}</code></td>
              </tr>
            {% endfor %}
          </tbody>
        </table>
      {% else %}
        <p style="color:#64748b;">No probe telemetry recorded yet.</p>
      {% endif %}
    </div>
    """

    @app.get("/services/{service_id}", response_class=HTMLResponse)
    def service_detail_page(service_id: str, request: Request) -> HTMLResponse:
        user = _require_roles(request, {UserRole.NETENG, UserRole.HELPDESK, UserRole.CBO})
        contract = db.get_contract(service_id)
        if contract is None:
            raise HTTPException(status_code=404, detail="Service not found.")

        recent = list(reversed(db.get_recent_probe_results(service_id, limit=30)))
        rollups = list(reversed(db.list_hourly_rollups(service_id)[:48]))
        lat_vals = [float(r["avg_latency_ms"]) for r in rollups if r.get("avg_latency_ms") is not None] + [
            r.latency_ms for r in recent if r.latency_ms is not None
        ]
        loss_vals = [
            float(r["max_packet_loss_pct"]) for r in rollups if r.get("max_packet_loss_pct") is not None
        ] + [r.packet_loss_pct for r in recent if r.packet_loss_pct is not None]
        jit_vals = [r.jitter_ms for r in recent if r.jitter_ms is not None]
        bw_vals = [r.throughput_mbps for r in recent if r.throughput_mbps is not None]

        display_tz = sys_cfg.app.display_timezone
        recent_rows = []
        for pr in reversed(recent):
            parts = []
            if pr.latency_ms is not None:
                parts.append(f"{pr.latency_ms:.2f} ms")
            if pr.jitter_ms is not None:
                parts.append(f"jit {pr.jitter_ms:.2f} ms")
            if pr.packet_loss_pct is not None:
                parts.append(f"loss {pr.packet_loss_pct:g}%")
            if pr.throughput_mbps is not None:
                parts.append(f"{pr.throughput_mbps:.1f} Mbps")
            recent_rows.append(
                {
                    "dual_timestamp": format_utc_with_display_tz(pr.timestamp_utc.isoformat(), display_tz),
                    "probe_type": pr.probe_type,
                    "succeeded": pr.succeeded,
                    "metrics_summary": " | ".join(parts) or "—",
                    "executed_command": pr.executed_command,
                }
            )

        return _render_page(
            jinja_env,
            f"Service {contract.name}",
            _SERVICE_DETAIL_TMPL,
            current_user=user,
            monitor_active=auto_monitor.is_running,
            needs_breakglass_rotation=_needs_bg_rotation(user),
            contract=contract,
            display_tz=display_tz,
            svg_latency=render_inline_svg_sparkline(lat_vals, "Latency", "ms", stroke="#1d4ed8"),
            svg_loss=render_inline_svg_sparkline(loss_vals, "Packet Loss", "%", stroke="#b91c1c"),
            svg_jitter=render_inline_svg_sparkline(jit_vals, "Jitter", "ms", stroke="#b45309"),
            svg_throughput=render_inline_svg_sparkline(bw_vals, "Throughput", "Mbps", stroke="#047857"),
            recent_rows=recent_rows,
        )

    @app.get("/metrics")
    def prometheus_metrics() -> Response:
        body = render_prometheus_metrics(db)
        return Response(content=body, media_type="text/plain; version=0.0.4; charset=utf-8")

    @app.post("/admin/security/rotate-break-glass", response_model=None)
    def rotate_break_glass_password_route(
        request: Request,
        current_password: str = Form(...),
        new_password: str = Form(...),
    ) -> Response:
        user = _require_roles(request, {UserRole.NETENG})
        active_hash = _effective_bg_hash()
        if not active_hash or not verify_break_glass_password(current_password, active_hash):
            raise HTTPException(status_code=403, detail="Current break-glass password verification failed.")
        if len(new_password.strip()) < 8:
            raise HTTPException(status_code=400, detail="New break-glass password must be at least 8 characters.")
        db.set_rotated_break_glass_hash(
            hash_break_glass_password(new_password),
            rotated_by=user.email,
        )
        return RedirectResponse(url="/", status_code=303)

    _MAINTENANCE_TMPL = """
    <div class="card">
      <h2 style="font-size:1.15rem;font-weight:700;margin-bottom:0.4rem;">Schedule Carrier / Cloud Maintenance Window (UTC)</h2>
      <p style="color:#475569;font-size:0.88rem;margin-bottom:0.85rem;">
        Probes running inside an active maintenance window are automatically excluded from SLA breach detection and claimable downtime.
      </p>
      <form method="post" action="/admin/maintenance/add" style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0.8rem;">
        <div>
          <label style="font-size:0.85rem;font-weight:600;">Service Identifier (or <code>*</code> for All Services)</label>
          <input type="text" name="service_identifier" value="*" required>
        </div>
        <div>
          <label style="font-size:0.85rem;font-weight:600;">Carrier Change / Reason Summary</label>
          <input type="text" name="reason" placeholder="e.g. CHG-44110 Planned Metro Fiber Splice" required>
        </div>
        <div>
          <label style="font-size:0.85rem;font-weight:600;">Start Timestamp (ISO-8601 UTC)</label>
          <input type="text" name="start_utc" placeholder="2026-12-30T06:00:00Z" required>
        </div>
        <div>
          <label style="font-size:0.85rem;font-weight:600;">End Timestamp (ISO-8601 UTC)</label>
          <input type="text" name="end_utc" placeholder="2026-12-30T08:00:00Z" required>
        </div>
        <div>
          <button type="submit" class="btn btn-primary">Add Maintenance Window</button>
        </div>
      </form>
    </div>

    <div class="card">
      <h2 style="font-size:1.1rem;font-weight:700;margin-bottom:0.4rem;">Import Carrier Maintenance Calendar (<code>.ics</code> / RFC 5545)</h2>
      <p style="color:#475569;font-size:0.88rem;margin-bottom:0.75rem;">
        Paste the raw <code>BEGIN:VCALENDAR ... END:VCALENDAR</code> text from a carrier NOC maintenance email attachment.
      </p>
      <form method="post" action="/admin/maintenance/import-ics">
        <div style="margin-bottom:0.65rem;max-width:360px;">
          <label style="font-size:0.85rem;font-weight:600;">Target Service Identifier (or <code>*</code>)</label>
          <input type="text" name="service_identifier" value="*">
        </div>
        <textarea name="ics_content" rows="6" placeholder="BEGIN:VCALENDAR&#10;BEGIN:VEVENT&#10;DTSTART:20261231T020000Z&#10;DTEND:20261231T040000Z&#10;SUMMARY:Carrier Core Upgrade&#10;END:VEVENT&#10;END:VCALENDAR" required style="font-family:monospace;"></textarea>
        <div style="margin-top:0.65rem;">
          <button type="submit" class="btn btn-secondary">Import .ics Calendar Windows</button>
        </div>
      </form>
    </div>

    <div class="card">
      <h2 style="font-size:1.1rem;font-weight:700;margin-bottom:0.65rem;">Scheduled Maintenance Windows ({{ windows|length }})</h2>
      {% if windows %}
        <table>
          <thead>
            <tr>
              <th>Window ID</th>
              <th>Service</th>
              <th>Start (UTC)</th>
              <th>End (UTC)</th>
              <th>Reason</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {% for w in windows %}
              <tr>
                <td><code>{{ w.window_id }}</code></td>
                <td><code>{{ w.service_identifier }}</code></td>
                <td><code>{{ w.start_utc }}</code></td>
                <td><code>{{ w.end_utc }}</code></td>
                <td>{{ w.reason }}</td>
                <td>
                  <form method="post" action="/admin/maintenance/{{ w.window_id }}/delete" style="display:inline;">
                    <button type="submit" class="btn btn-secondary">Delete</button>
                  </form>
                </td>
              </tr>
            {% endfor %}
          </tbody>
        </table>
      {% else %}
        <p style="color:#64748b;">No maintenance windows scheduled.</p>
      {% endif %}
    </div>
    """

    @app.get("/admin/maintenance", response_class=HTMLResponse)
    def maintenance_page(request: Request) -> HTMLResponse:
        user = _require_roles(request, {UserRole.NETENG})
        return _render_page(
            jinja_env,
            "Scheduled Maintenance Windows",
            _MAINTENANCE_TMPL,
            current_user=user,
            monitor_active=auto_monitor.is_running,
            needs_breakglass_rotation=_needs_bg_rotation(user),
            windows=db.list_maintenance_windows(),
        )

    @app.post("/admin/maintenance/add")
    def add_maintenance_route(
        request: Request,
        service_identifier: str = Form("*"),
        start_utc: str = Form(...),
        end_utc: str = Form(...),
        reason: str = Form(""),
    ) -> RedirectResponse:
        user = _require_roles(request, {UserRole.NETENG})
        try:
            s_dt = datetime.fromisoformat(start_utc.strip()).astimezone(UTC)
            e_dt = datetime.fromisoformat(end_utc.strip()).astimezone(UTC)
            db.add_maintenance_window(
                service_identifier=service_identifier.strip() or "*",
                start_utc=s_dt,
                end_utc=e_dt,
                reason=reason.strip(),
                created_by=user.email,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return RedirectResponse(url="/admin/maintenance", status_code=303)

    @app.post("/admin/maintenance/import-ics")
    def import_ics_maintenance_route(
        request: Request,
        service_identifier: str = Form("*"),
        ics_content: str = Form(...),
    ) -> RedirectResponse:
        user = _require_roles(request, {UserRole.NETENG})
        parsed = parse_ics_maintenance_windows(ics_content, default_service_id=service_identifier.strip() or "*")
        if not parsed:
            raise HTTPException(status_code=400, detail="No valid VEVENT blocks found in pasted .ics content.")
        for win in parsed:
            db.add_maintenance_window(
                service_identifier=win.service_id,
                start_utc=win.start_utc,
                end_utc=win.end_utc,
                reason=win.reason,
                created_by=user.email,
            )
        return RedirectResponse(url="/admin/maintenance", status_code=303)

    @app.post("/admin/maintenance/{window_id}/delete")
    def delete_maintenance_route(window_id: str, request: Request) -> RedirectResponse:
        _require_roles(request, {UserRole.NETENG})
        db.delete_maintenance_window(window_id)
        return RedirectResponse(url="/admin/maintenance", status_code=303)

    _WEBHOOKS_TMPL = """
    <div class="card">
      <h2 style="font-size:1.15rem;font-weight:700;margin-bottom:0.4rem;">Outbound NOC, Status-Page &amp; Two-Way ITSM Webhooks</h2>
      <p style="color:#475569;font-size:0.88rem;margin-bottom:0.85rem;">
        Automatically push SLA breaches and recoveries to <strong>Slack</strong>, <strong>Microsoft Teams</strong>,
        <strong>PagerDuty Events v2</strong>, <strong>LibreNMS</strong>, <strong>Uptime Kuma Push Monitors</strong>,
        and ITSM helpdesks (<strong>ServiceNow</strong>, <strong>Jira Service Management</strong>,
        <strong>Zendesk</strong>, <strong>HaloPSA</strong>, <strong>Freshservice</strong>; inbound ticket/RFO sync via
        HMAC-signed <code>POST /api/v1/itsm/ticket-sync</code>).
        All webhook URLs and bearer tokens are Fernet-encrypted at rest (<code>SLA_PUNK_MASTER_KEY</code>).
      </p>
      <form method="post" action="/admin/webhooks/add" style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0.8rem;">
        <div>
          <label style="font-size:0.85rem;font-weight:600;">Target Label</label>
          <input type="text" name="name" placeholder="e.g. NOC Slack #wan-alerts or Uptime Kuma WAN Push" required>
        </div>
        <div>
          <label style="font-size:0.85rem;font-weight:600;">Integration Type</label>
          <select name="target_type">
            {% for wt in webhook_types %}
              <option value="{{ wt }}">{{ wt }}</option>
            {% endfor %}
          </select>
        </div>
        <div>
          <label style="font-size:0.85rem;font-weight:600;">Webhook / Push Endpoint URL (Encrypted at Rest)</label>
          <input type="password" name="url" placeholder="https://hooks.slack.com/... or https://kuma.local/api/push/..." required>
        </div>
        <div>
          <label style="font-size:0.85rem;font-weight:600;">Optional PagerDuty v2 Routing Key (Encrypted)</label>
          <input type="password" name="routing_key" placeholder="Leave blank unless PagerDuty">
        </div>
        <div>
          <button type="submit" class="btn btn-primary">Save Encrypted Webhook Target</button>
        </div>
      </form>
    </div>

    <div class="card">
      <h2 style="font-size:1.1rem;font-weight:700;margin-bottom:0.65rem;">Configured Webhook Targets ({{ targets|length }})</h2>
      {% if targets %}
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Name</th>
              <th>Type</th>
              <th>Security Status</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {% for t in targets %}
              <tr>
                <td><code>{{ t.target_id }}</code></td>
                <td><strong>{{ t.name }}</strong></td>
                <td><span class="badge" style="background:#e2e8f0;">{{ t.target_type }}</span></td>
                <td><span class="badge" style="background:#dcfce7;color:#166534;">Encrypted &amp; Active</span></td>
                <td>
                  <form method="post" action="/admin/webhooks/{{ t.target_id }}/delete" style="display:inline;">
                    <button type="submit" class="btn btn-secondary">Delete</button>
                  </form>
                </td>
              </tr>
            {% endfor %}
          </tbody>
        </table>
      {% else %}
        <p style="color:#64748b;">No outbound webhooks configured yet.</p>
      {% endif %}
    </div>
    """

    @app.get("/admin/webhooks", response_class=HTMLResponse)
    def webhooks_page(request: Request) -> HTMLResponse:
        user = _require_roles(request, {UserRole.NETENG})
        return _render_page(
            jinja_env,
            "Outbound Webhooks",
            _WEBHOOKS_TMPL,
            current_user=user,
            monitor_active=auto_monitor.is_running,
            needs_breakglass_rotation=_needs_bg_rotation(user),
            webhook_types=[w.value for w in WebhookTargetType],
            targets=db.list_webhook_targets(),
        )

    @app.post("/admin/webhooks/add")
    def add_webhook_route(
        request: Request,
        name: str = Form(...),
        target_type: str = Form(...),
        url: str = Form(...),
        routing_key: str = Form(""),
    ) -> RedirectResponse:
        _require_roles(request, {UserRole.NETENG})
        wt = WebhookTargetType(target_type)
        enc_url = encrypt_secret(url.strip(), resolved_key)
        enc_rk = encrypt_secret(routing_key.strip(), resolved_key) if routing_key.strip() else None
        db.save_webhook_target(
            name=name.strip(),
            target_type=wt.value,
            encrypted_url=enc_url,
            encrypted_routing_key=enc_rk,
        )
        return RedirectResponse(url="/admin/webhooks", status_code=303)

    @app.post("/admin/webhooks/{target_id}/delete")
    def delete_webhook_route(target_id: str, request: Request) -> RedirectResponse:
        _require_roles(request, {UserRole.NETENG})
        db.delete_webhook_target(target_id)
        return RedirectResponse(url="/admin/webhooks", status_code=303)

    @app.post("/api/v1/vantage/report")
    async def ingest_vantage_spoke_report(request: Request) -> JSONResponse:
        raw_body = await request.body()
        if len(raw_body) > 131_072:
            raise HTTPException(status_code=413, detail="Vantage report payload exceeds 128 KiB limit.")
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Malformed JSON body.") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="Vantage report body must be a JSON object.")
        sig = request.headers.get("X-SLA-Punk-Signature", "")
        shared_spoke_key = os.environ.get("SLA_PUNK_AGENT_SHARED_KEY", "").strip() or resolved_key
        if not verify_vantage_report_hmac(payload, sig, shared_spoke_key):
            raise HTTPException(status_code=401, detail="Invalid or missing X-SLA-Punk-Signature HMAC.")
        if not payload.get("service_identifier") or not payload.get("vantage_id"):
            raise HTTPException(status_code=422, detail="Missing `service_identifier` or `vantage_id`.")
        rep_id = db.record_vantage_report(payload)
        return JSONResponse({"status": "recorded", "report_id": rep_id}, status_code=201)

    @app.post("/api/v1/itsm/ticket-sync")
    async def sync_inbound_itsm_ticket_webhook(request: Request) -> JSONResponse:
        raw_body = await request.body()
        if len(raw_body) > 131_072:
            raise HTTPException(status_code=413, detail="ITSM webhook payload exceeds 128 KiB limit.")
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Malformed JSON body.") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=422, detail="ITSM webhook body must be a JSON object.")

        sig = request.headers.get("X-SLA-Punk-Signature", "")
        itsm_key = os.environ.get("SLA_PUNK_ITSM_WEBHOOK_KEY", "").strip() or resolved_key
        if not verify_vantage_report_hmac(payload, sig, itsm_key):
            raise HTTPException(status_code=401, detail="Invalid or missing X-SLA-Punk-Signature HMAC.")

        extracted = extract_itsm_inbound_sync_fields(payload)
        inc_id = extracted["incident_id"]
        if not inc_id:
            raise HTTPException(status_code=422, detail="Could not locate `incident_id` in ITSM payload.")
        if db.get_incident(inc_id) is None:
            raise HTTPException(status_code=404, detail=f"Incident `{inc_id}` not found.")

        new_st = ClaimStatus.RFO_RECEIVED if extracted["rfo_summary"] else ClaimStatus.TICKET_OPENED
        db.update_incident_claim(
            incident_id=inc_id,
            status=new_st,
            carrier_ticket_number=extracted["carrier_ticket_number"],
            rfo_summary=extracted["rfo_summary"],
            actor_email="itsm-connector@sla-punk.local",
            actor_role="helpdesk",
            auth_method="itsm_webhook",
            event_note="Two-way ITSM webhook ticket/RFO synchronization",
        )
        return JSONResponse(
            {
                "status": "synced",
                "incident_id": inc_id,
                "new_status": new_st.value,
                "carrier_ticket_number": extracted["carrier_ticket_number"],
            },
            status_code=200,
        )

    return app
