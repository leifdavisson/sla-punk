# SLA PUNK — What Comes Next: Post-`v0.1.0` Feature & Engineering Roadmap

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) (`SPDX-License-Identifier: AGPL-3.0-or-later`)

> **Status Update:** Milestone **`v0.2.0`** is now **shipped** (`PostgresStorageEngine`, `/admin/maintenance` + RFC 5545 `.ics` ingestion, automated daily 90-day metric rollup task, `/admin/webhooks` + encrypted [Uptime Kuma](https://github.com/louislam/uptime-kuma) / Slack / Teams / PagerDuty / LibreNMS auto-dispatch, Healthy Bookend SHA-256 boundary proofs, and first-boot Break-Glass password rotation). All remaining `v0.3.0` and `v1.0.0` items are tracked in [BACKLOG.md](../BACKLOG.md).

---

## Roadmap Overview

```mermaid
flowchart LR
  V010["v0.1.0 (Shipped)\n29 Templates, Two-Stage Auto-Monitor,\nSHA-256 Chain, Office UI, OIDC/Break-Glass,\nPlaywright E2E & Man Page"]
  V020["v0.2.0 (Operations & Persistence)\nPostgreSQL 19 Backend, Maintenance UI/ICS,\nDaily 90d Rollup Worker & Live Webhooks UI"]
  V030["v0.3.0 (CBO Finance & ITSM Sync)\nRolling 30d PAYG & Custom Cycle Anchors,\nMulti-Currency, MTTR Escalations & Jira/ServiceNow"]
  V100["v1.0.0 (Multi-Vantage Arbitration)\nmTLS Remote Probe Agents, RFC 3161 TSA Signing,\nL7 Multi-NIC Binding & Executive PDF Packets"]

  V010 --> V020 --> V030 --> V100
```

---

## 1. Milestone `v0.2.0` — Enterprise Persistence, Maintenance & ChatOps

1. **[PostgreSQL 19](https://www.postgresql.org/) Storage Adapter (`PostgresStorageEngine`):**
   - *Why next:* `docker-compose.yml` provisions `postgres:19-alpine`, while runtime persistence currently uses `SqliteStorageEngine`. Implementing a pooled [`psycopg`](https://www.psycopg.org/psycopg3/) backend (`DATABASE_URL`) with identical `BEFORE UPDATE` / `BEFORE DELETE` append-only triggers on `arbitration_evidence` and `incident_audit_log` unlocks concurrent multi-worker deployments.
2. **Maintenance Window CRUD UI, CLI & iCal (`.ics`) Ingestion:**
   - *Why next:* `MaintenanceWindow` suppression works in `scheduler.py` and `monitor.py`, but operators currently cannot add or view scheduled carrier maintenance windows from the Web UI or CLI. Adding `/admin/maintenance` + `.ics` calendar import ensures 5-day-notice carrier maintenance windows are automatically excluded from breach claims.
3. **Scheduled Daily 90-Day Retention & Rollup Task:**
   - *Why next:* `prune_and_rollup_raw_metrics()` (`reporting.py`) rolls raw `probe_metrics` older than 90 days into 2-year `probe_hourly_rollups` while preserving 7-year arbitration bundles; wiring it into a daily background tick inside `AutomaticSlaMonitor` + `sla-punk maintenance prune` completes hands-off disk management.
4. **Webhooks Admin Page & Automatic Breach/Recovery Dispatch:**
   - *Why next:* `exporters.py` already builds and retries payloads for [LibreNMS](https://www.librenms.org/), Slack, Microsoft Teams, and [PagerDuty Events v2](https://developer.pagerduty.com/docs/events-api-v2-overview/). Adding `/admin/webhooks` and wiring `AutomaticSlaMonitor` to fire configured webhooks alongside email relays brings real-time NOC chat alerts online.
5. **First-Boot Break-Glass Password Rotation Prompt:**
   - *Why next:* Activates `security.break_glass_admin.require_password_rotation_on_first_boot` in `config/sla-punk.default.yaml` when deploying pre-seeded appliance containers.

---

## 2. Milestone `v0.3.0` — CBO Financial Precision & Help Desk / ITSM Integrations

1. **Custom Fiscal Cycles & Rolling 30-Day PAYG Calculators (`reporting.py`):**
   - *Why next:* Activates the reserved `billing.billing_cycle_anchor_day` (`1..28`) and `billing.period_type: rolling_30d_prior_to_incident` declarations (required by metered Azure and 21Vianet Online Services contracts) and separates multi-currency credit totals (`USD`, `EUR`, `GBP`, `CNY`) on the Dashboard and Monthly CBO CSV/PDF report.
2. **Mean Time To Repair (`sla_targets.mttr_hours`) Credit Calculator:**
   - *Why next:* Activates `sla_targets.mttr_hours` for physical fiber-cut contracts (AT&T ADI, Spectrum DFI, Verizon IDS, Lumen, Zayo) where exceeding a 4-hour repair guarantee triggers an additional standalone credit schedule.
3. **Two-Way ITSM Ticketing Connectors (ServiceNow, Jira Service Management, Zendesk, HaloPSA):**
   - *Why next:* Automatically opens an internal Help Desk ticket on SLA breach and syncs `carrier_ticket_number` + `ticket_opened_at_utc` back into SLA PUNK to stop `clock_starts_on: ticket_open` urgency alarms without manual re-entry.
4. **Synthetic Multi-Endpoint OIDC Health Probes (`jwks_uri` & `token_health`):**
   - *Why next:* Expands `sso.auto_monitor_sso_sla.probe_endpoints` beyond `/.well-known/openid-configuration` and `vendor_status_feed` to catch signing-key rotation or token-issuer outages even when discovery metadata stays cached at the CDN edge.

---

## 3. Milestone `v1.0.0` — Distributed Multi-Vantage & Cryptographic Timestamping

1. **Remote mTLS Probe Agents (`sla-punk agent start`):**
   - *Why next:* Correlates failures across branch offices, colocation cages, and cloud VPCs so arbitration ZIPs prove whether an outage was isolated to one circuit tail or impacted multiple independent ASNs/regions simultaneously.
2. **RFC 3161 Trusted Timestamping Authority (TSA) & Ed25519 Signatures:**
   - *Why next:* Countersigns each `ArbitrationEvidenceBundle.chain_sha256` with an external RFC 3161 timestamp token (or offline Ed25519 hardware key) so evidence timestamps are independently provable even if host `chronyc` sync is challenged in formal legal arbitration.
3. **Linux Multi-WAN Auto-Canary & L7 `SO_BINDTODEVICE` Socket Binding:**
   - *Why next:* Auto-detects per-interface default gateways from `/proc/net/route` (`local_canary.auto_detect_default_gateway`) and binds [HTTPX](https://www.python-httpx.org/), DNS, and TLS sockets directly to physical WAN interfaces (`eth1`, `eth2`) without manual Linux policy-routing rules.
4. **Service Detail Sparklines & Signed Executive CBO PDF Packets:**
   - *Why next:* Adds `/services/{id}` historical latency/loss/jitter/throughput trend graphs backed by `probe_hourly_rollups` and server-rendered signed PDF executive summaries for monthly vendor QBRs and invoice disputes.
