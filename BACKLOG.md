# SLA PUNK — Engineering & Feature Backlog (`BACKLOG.md`)

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) (`SPDX-License-Identifier: AGPL-3.0-or-later`)  
> **Current Shipped Milestone:** `v0.2.0` (29 Provider Templates, Two-Stage Auto-Monitor, Healthy Bookend SHA-256 Arbitration Chain, PostgreSQL 19 + SQLite Engines, Maintenance `.ics` Manager, Encrypted Slack/Teams/PagerDuty/LibreNMS/Uptime Kuma Webhooks, First-Boot Break-Glass Rotation, and Playwright Chromium E2E)

This backlog tracks all planned features beyond `v0.2.0`, grouped by target milestone, user persona (**Network Engineering**, **Help Desk**, **Business Office / CBO**), affected modules, and acceptance criteria.

---

## Target `v0.3.0` — CBO Financial Precision & Help Desk / ITSM Automation

### BKL-01: Custom Fiscal Billing Cycles & Rolling 30-Day PAYG Calculators — ✅ SHIPPED (Staged for Next Release)
- **Personas:** Business Office (CBO)
- **Modules:** `src/sla_punk/reporting.py`, `src/sla_punk/webapp.py`, `src/sla_punk/schema.py`
- **Status:** Implemented `_compute_contract_billing_window()` (`billing_cycle_anchor_day` + `rolling_30d_prior_to_incident`) and `MonthlyCboReport.totals_by_currency` (`USD`, `CNY`, `EUR`, `GBP`).

### BKL-02: Mean Time To Repair (`sla_targets.mttr_hours`) Fiber-Cut Credit Engine — ✅ SHIPPED (Core Detection & Report Tally Staged for Next Release)
- **Personas:** Network Engineering, Business Office (CBO)
- **Modules:** `src/sla_punk/incidents.py`, `src/sla_punk/reporting.py`
- **Status:** Implemented `evaluate_mttr_breach()` and `MonthlyServiceReportRow.mttr_breach_count` CSV/Report tracking (optional standalone `mttr_credit_tiers` schedule remains available as future extension).

### BKL-03: Two-Way ITSM / Help Desk Ticket Connectors
- **Personas:** Tier-1 Help Desk, Network Engineering
- **Modules:** `src/sla_punk/exporters.py`, `src/sla_punk/webapp.py`
- **Context:** Automatically bridge SLA PUNK incidents with enterprise ticketing desks ([Jira Service Management](https://www.atlassian.com/software/jira/service-management), [ServiceNow](https://www.servicenow.com/), [Zendesk](https://www.zendesk.com/), [HaloPSA](https://halopsa.com/), and [Freshservice](https://www.freshworks.com/freshservice/)).
- **Acceptance Criteria:**
  - [ ] Outbound connector opens an internal Help Desk ticket with the pre-filled carrier NOC draft and `arbitration_evidence.log` attached.
  - [ ] Inbound webhook listener updates `carrier_ticket_number`, `ticket_opened_at_utc`, and `rfo_summary` automatically—silencing `clock_starts_on: ticket_open` urgency alarms as soon as the agent logs the vendor ticket in their PSA.

### BKL-04: Multi-Endpoint Synthetic OIDC Probes (`jwks_uri` & `token_health`)
- **Personas:** Network Engineering, Identity Admins
- **Modules:** `src/sla_punk/setup_wizard.py`, `src/sla_punk/probes.py`
- **Context:** Activate the remaining `jwks_uri` and `token_health` items in `sso.auto_monitor_sso_sla.probe_endpoints` (`config/sla-punk.default.yaml`) so signing-key rotation failures or OAuth2 token endpoint 5xx errors are caught even when `/.well-known/openid-configuration` remains CDN-cached.
- **Acceptance Criteria:**
  - [ ] Parse `jwks_uri` and `token_endpoint` dynamically from OIDC discovery JSON and validate JWKS key-set JSON + synthetic unauthenticated token endpoint reachability.

### BKL-05: Inbound Carrier NOC / RFO & Maintenance Email Ingestion (Optional)
- **Personas:** Help Desk, Business Office (CBO)
- **Modules:** `src/sla_punk/notifications.py`, `src/sla_punk/scheduler.py`
- **Context:** Optional read-only Microsoft Graph / IMAP mailbox poller for `sla-alerts@yourorg.org`.
- **Acceptance Criteria:**
  - [ ] Auto-ingest inbound carrier `.ics` maintenance attachments into `maintenance_windows` (tagged `pending_review` or `active`).
  - [ ] Match inbound carrier replies containing `ETS-*` / `CM-*` ticket numbers and freeze vendor RFO text/PDF hashes into the incident's SHA-256 chain.

---

## Target `v1.0.0` — Multi-Vantage Distributed Probes & Cryptographic Timestamping

### BKL-06: Remote Lightweight Signed Spoke Probe Agents & Multi-ASN Quorum (`sla-punk agent probe`) — ✅ SHIPPED (Staged for Next Release)
- **Personas:** Network Engineering
- **Modules:** `src/sla_punk/cli.py`, `src/sla_punk/monitor.py`, `src/sla_punk/security.py`, `src/sla_punk/webapp.py`, `src/sla_punk/storage.py`
- **Status:** Implemented `sla-punk agent probe`, `POST /api/v1/vantage/report` (`X-SLA-Punk-Signature` HMAC-SHA256), `vantage_reports` persistence (SQLite + PostgreSQL 19), and `evaluate_multi_vantage_quorum()` (`multi_vantage_corroborated_breach` vs. `local_tail_isolated_spoke_healthy`) automatically embedded into Stage 2 SHA-256 arbitration bundles.

### BKL-07: RFC 3161 Trusted Timestamping Authority (TSA) & Ed25519 Bundle Signatures — ✅ SHIPPED (Staged for Next Release)
- **Personas:** Business Office (CBO), Legal / Compliance
- **Modules:** `src/sla_punk/evidence.py`, `src/sla_punk/monitor.py`, `src/sla_punk/cli.py`
- **Status:** Implemented both RFC 8032 Ed25519 bundle signing (`sla-punk init-signing-key`, `verify-evidence --public-key`, `evidence_public_key.pem`) AND pure-Python ASN.1 DER [RFC 3161](https://datatracker.ietf.org/doc/html/rfc3161) Time-Stamp Protocol (`.tsq` / `.tsr`) countersigning (`SLA_PUNK_TSA_URL`, `timestamps/<BUNDLE_ID>.tsr`, verified via [OpenSSL `ts -verify`](https://docs.openssl.org/3.5/man1/openssl-ts/)).

### BKL-08: Linux Multi-WAN Default-Gateway Auto-Discovery & Socket `SO_BINDTODEVICE` — ✅ SHIPPED (Core Gateway Auto-Canary & UDP `SO_BINDTODEVICE` Staged for Next Release)
- **Personas:** Network Engineering
- **Modules:** `src/sla_punk/probes.py`, `src/sla_punk/scheduler.py`, `src/sla_punk/monitor.py`
- **Status:** Implemented zero-subprocess `/proc/net/route` default-gateway auto-discovery (`detect_linux_default_gateway()`, wired to `scheduler.local_canary.auto_detect_default_gateway`) and `try_bind_socket_to_device()` (`SO_BINDTODEVICE` / source-IP binding).

### BKL-09: Service Detail Historical Sparklines, Display Timezones & Signed CBO PDFs
- **Personas:** Network Engineering, Help Desk, Business Office (CBO)
- **Modules:** `src/sla_punk/webapp.py`, `src/sla_punk/reporting.py`
- **Acceptance Criteria:**
  - [ ] `/services/{service_id}` detail page rendering zero-CDN inline SVG latency, packet-loss, jitter, and `iperf3` throughput trend charts from `probe_hourly_rollups`.
  - [ ] Activate `app.display_timezone` (`config/sla-punk.default.yaml`) to show local operator time alongside canonical RFC 3339 UTC timestamps in the Web UI.
  - [ ] One-click server-rendered PDF export for Monthly CBO Executive SLA & Credit Recovery board packets.

### BKL-10: Live Containerized PostgreSQL 19 CI Matrix Job
- **Personas:** Maintainers / Contributors
- **Modules:** `.github/workflows/ci.yml`, `tests/integration/`
- **Acceptance Criteria:**
  - [ ] Add a `services: postgres: postgres:19-alpine` job in `.github/workflows/ci.yml` running the full storage, append-only PL/pgSQL trigger, and Playwright E2E suite against a live PostgreSQL 19 service container alongside SQLite.

---

## Courtroom Cross-Examination & Forensic Hardening Backlog (`62% -> 90%+`)

Derived from our verified case-law and adversarial cross-examination audit in [docs/legal-evidence-and-litigation-log.md](./docs/legal-evidence-and-litigation-log.md):

### BKL-11: Chronic Outage / Penalty-Free Early Termination Fee (ETF) Exit Tracker — ✅ SHIPPED (Staged for Next Release)
- **Status:** Implemented `credit_rules.chronic_outage_rule`, `evaluate_chronic_outage_exit_eligibility()`, and Dashboard `CHRONIC BREACH — ETF-FREE EXIT ELIGIBLE` banners.

### BKL-12: Automated FRE Rule 902(13) & 902(14) (`28 U.S.C. § 1746`) Custodian Certificate in ZIP Exports — ✅ SHIPPED (Staged for Next Release)
- **Status:** Every `arbitration_<INC>.zip` now generates `FRE_902_13_14_CERTIFICATION.txt` (and `evidence_public_key.pem`) covered by `sha256sums.txt`.

### BKL-13: ECMP-Aware `trippy` / Paris Traceroute, UDP/TWAMP-Lite DSCP & Microsoft `ethr` Plugins — ✅ SHIPPED (Staged for Next Release)
- **Status:** Added `udp_dataplane` ([RFC 5357 TWAMP](https://datatracker.ietf.org/doc/html/rfc5357)-style UDP echo RTT/jitter/loss with DSCP `IP_TOS`, `SO_BINDTODEVICE`, and strict FCC CAF timeout accounting), `ecmp_trace` ([Trippy](https://trippy.rs/) `--multipath-strategy paris` / constant-5-tuple `mtr --udp`), and `ethr` ([Microsoft `ethr`](https://github.com/microsoft/ethr)) to `sla_punk.probes`.

### BKL-14: Passive Production Reverse-Proxy `5xx` Error-Rate Log Importer — ✅ SHIPPED (Staged for Next Release)
- **Status:** Added `ingest_http_access_log_jsonl()` and `sla-punk ingest-logs --contract ... --file ... --interval-minutes 5`, evaluating production JSONL request windows against `max_http_error_rate_pct` and freezing Ed25519-signed `passive_production_access_log` evidence bundles with verbatim `cf-ray`, `x-request-id`, and `x-served-by` trace IDs.

### BKL-15: Container-Native Linux Kernel `adjtimex()` (`ntp_adjtime`) Clock Reader — ✅ SHIPPED (Staged for Next Release)
- **Status:** Implemented `read_linux_kernel_ntp_adjtime()` via stdlib `ctypes` inside `src/sla_punk/evidence.py`.

### BKL-16: Production `--enforce-auth` Default in Container Entrypoint (*In re Vee Vinhnee* Compliance) — ✅ SHIPPED (Staged for Next Release)
- **Status:** Defaulted `Dockerfile` and `docker-compose.yml` to `SLA_PUNK_ENFORCE_AUTH=1` / `--enforce-auth`.

### BKL-17: Off-Host WORM / Webhook Witness Streaming — ✅ SHIPPED (Webhook Witness Receipt Streaming Staged; Native S3 PutObject Optional)
- **Status:** Added `WebhookTargetType.EVIDENCE_WITNESS` real-time signed `evidence_bundle_frozen` receipt streaming on every frozen bundle.
