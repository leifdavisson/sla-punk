# SLA PUNK — Engineering & Feature Backlog (`BACKLOG.md`)

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) (`SPDX-License-Identifier: AGPL-3.0-or-later`)  
> **Current Shipped Milestone:** `v0.2.0` (29 Provider Templates, Two-Stage Auto-Monitor, Healthy Bookend SHA-256 Arbitration Chain, PostgreSQL 19 + SQLite Engines, Maintenance `.ics` Manager, Encrypted Slack/Teams/PagerDuty/LibreNMS/Uptime Kuma Webhooks, First-Boot Break-Glass Rotation, and Playwright Chromium E2E)

This backlog tracks all planned features beyond `v0.2.0`, grouped by target milestone, user persona (**Network Engineering**, **Help Desk**, **Business Office / CBO**), affected modules, and acceptance criteria.

---

## Target `v0.3.0` — CBO Financial Precision & Help Desk / ITSM Automation

### BKL-01: Custom Fiscal Billing Cycles & Rolling 30-Day PAYG Calculators
- **Personas:** Business Office (CBO)
- **Modules:** `src/sla_punk/reporting.py`, `src/sla_punk/webapp.py`, `src/sla_punk/schema.py`
- **Context:** `billing.billing_cycle_anchor_day` (`1..28`) and `billing.period_type: rolling_30d_prior_to_incident` (used by metered [Microsoft Azure](https://azure.microsoft.com/en-us/support/legal/sla/) and 21Vianet Pay-As-You-Go contracts) are validated and frozen in `contract_snapshot.yaml`, while `generate_monthly_cbo_report()` currently aggregates strictly on UTC calendar months (`1st` through `end-of-month`).
- **Acceptance Criteria:**
  - [ ] Support non-1st invoice cycle windows (e.g., `15th` of Month N to `14th` of Month N+1) per contract in `generate_monthly_cbo_report()`.
  - [ ] Compute rolling 30-day pre-incident uptime % and fee-base exposure when `period_type == "rolling_30d_prior_to_incident"`.
  - [ ] Separate Dashboard and Monthly CSV/Printable totals by ISO 4217 currency code (`USD`, `EUR`, `GBP`, `CNY`, `CAD`) rather than assuming a single reporting currency.

### BKL-02: Mean Time To Repair (`sla_targets.mttr_hours`) Fiber-Cut Credit Engine
- **Personas:** Network Engineering, Business Office (CBO)
- **Modules:** `src/sla_punk/incidents.py`, `src/sla_punk/notifications.py`, `src/sla_punk/schema.py`
- **Context:** Physical DIA and private fiber contracts (AT&T ADI, Spectrum DFI, Verizon IDS, Lumen, Zayo) often include a separate 4-hour Mean Time To Repair (`mttr_hours: 4.0`) guarantee with escalating hourly credits once physical restoration exceeds 4 hours.
- **Acceptance Criteria:**
  - [ ] Support optional `mttr_credit_tiers` alongside availability/downtime `credit_tiers` (including `sole_remedy_pick_highest: true` rules where the customer claims whichever single metric pays the larger credit).
  - [ ] Trigger an explicit Help Desk & CBO escalation alert as an active outage approaches `mttr_hours` (e.g., 30 minutes prior to the 4-hour mark).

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

### BKL-06: Remote Lightweight mTLS Probe Agents (`sla-punk agent start`)
- **Personas:** Network Engineering
- **Modules:** `src/sla_punk/cli.py`, `src/sla_punk/monitor.py`, `src/sla_punk/evidence.py`
- **Context:** Distinguish localized branch-office circuit tail failures from regional carrier or cloud POP outages by running lightweight spoke agents in branch sites, colocation cages, and cloud VPCs.
- **Acceptance Criteria:**
  - [ ] Spoke agent (`sla-punk agent start --hub https://... --mtls-cert ...`) pulls assigned probe schedules and streams signed `ProbeResult` bundles over mutual TLS.
  - [ ] Quorum evaluator tags incidents `single_vantage_tail_fault` vs. `multi_vantage_regional_breach` and bundles multi-vantage logs into `arbitration_<INC>.zip`.

### BKL-07: RFC 3161 Trusted Timestamping Authority (TSA) & Ed25519 Bundle Signatures
- **Personas:** Business Office (CBO), Legal / Compliance
- **Modules:** `src/sla_punk/evidence.py`, `src/sla_punk/cli.py`
- **Context:** Strengthen legal non-repudiation beyond local [Chrony](https://chrony-project.org/) NTP verification and SHA-256 hash chaining.
- **Acceptance Criteria:**
  - [ ] Sign each `ArbitrationEvidenceBundle.chain_sha256` with an operator-held Ed25519 private key (exporting `public_key.pem` into `VERIFY.md`).
  - [ ] Optional [RFC 3161](https://datatracker.ietf.org/doc/html/rfc3161) Time-Stamp Protocol (`.tsr`) countersignature from a public or enterprise TSA, verifiable offline via `openssl ts -verify`.

### BKL-08: Linux Multi-WAN Default-Gateway Auto-Discovery & L7 `SO_BINDTODEVICE`
- **Personas:** Network Engineering
- **Modules:** `src/sla_punk/probes.py`, `src/sla_punk/scheduler.py`
- **Context:** Activate `scheduler.local_canary.auto_detect_default_gateway` and extend `probe_config.source_binding` from `ping -I` / `mtr -I` to L7 probes.
- **Acceptance Criteria:**
  - [ ] Auto-detect per-NIC next-hop gateway IP from Linux `/proc/net/route` (`ip -j route`) when `local_gateway_canary` is unset.
  - [ ] Custom [HTTPX](https://www.python-httpx.org/) / `asyncio` socket transport supporting `SO_BINDTODEVICE` (`CAP_NET_RAW`) so `http_endpoint`, `dns_check`, and `tls_check` can test over secondary WAN uplinks (`eth1`, `eth2`) without host policy-routing rules.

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

### BKL-11: Chronic Outage / Penalty-Free Early Termination Fee (ETF) Exit Tracker
- **Personas:** Business Office (CBO), Legal Counsel
- **Modules:** `src/sla_punk/schema.py`, `src/sla_punk/incidents.py`, `src/sla_punk/reporting.py`, `src/sla_punk/webapp.py`
- **Context:** While `"sole and exclusive remedy"` clauses cap individual outage payouts to monthly credits, many enterprise fiber MSAs grant a **Chronic Outage Right of Termination** (e.g., `3+` qualifying outages within a rolling 30-day window or a single `>12h` outage) allowing penalty-free exit from multi-year contracts ($25k–$100k+ ETF savings).
- **Acceptance Criteria:**
  - [ ] Add `credit_rules.chronic_outage_rule` (`rolling_window_days`, `max_qualifying_incidents`, `single_outage_hours_trigger`) to `MonitoredServiceContract`.
  - [ ] Alert CBO/Legal and badge the service `CHRONIC BREACH — ETF-FREE EXIT ELIGIBLE` with a consolidated multi-incident SHA-256 arbitration dossier ZIP when crossed.

### BKL-12: Automated FRE Rule 902(13) & 902(14) (`28 U.S.C. § 1746`) Custodian Certificate in ZIP Exports
- **Personas:** Legal Counsel, Director of IT / NetEng
- **Modules:** `src/sla_punk/evidence.py`, `src/sla_punk/cli.py`
- **Context:** Pre-populate a ready-to-sign [FRE 902(13)/(14)](https://www.law.cornell.edu/rules/fre/rule_902) & [28 U.S.C. § 1746](https://www.law.cornell.edu/uscode/text/28/1746) declaration (`FRE_902_13_14_CERTIFICATION.txt`) inside every `arbitration_<INC>.zip` with pre-computed archive/chain/contract SHA-256 digests, `sla-punk` version, vantage hostname, and NTP sync metadata.
- **Acceptance Criteria:**
  - [ ] Include `FRE_902_13_14_CERTIFICATION.txt` in `export_arbitration_zip()` and cover it in `sha256sums.txt`.

### BKL-13: ECMP-Aware `trippy` / Paris Traceroute, TWAMP/STAMP (`twping`) & Microsoft `ethr` Plugins
- **Personas:** Network Engineering
- **Modules:** `src/sla_punk/probes.py`
- **Context:** Defeat carrier Tier-3 NOC cross-examination attacks claiming ICMP `ping` spikes were router Control-Plane Policing (CoPP) artifacts or classic `mtr` hop loss was ECMP path-spraying.
- **Acceptance Criteria:**
  - [ ] Add optional probe plugins for [Trippy](https://trippy.rs/) / [Dublin Traceroute](https://dublin-traceroute.net/) (5-tuple flow-locked ECMP path tracing), [RFC 5357 TWAMP](https://datatracker.ietf.org/doc/html/rfc5357) / [perfSONAR `twping`](https://www.perfsonar.net/) (UDP data-plane one-way delay/jitter/loss with DSCP markings), and [Microsoft `ethr`](https://github.com/microsoft/ethr) (for Azure ExpressRoute/VM validation).

### BKL-14: Passive OpenTelemetry & Reverse-Proxy `5xx` Error-Rate Log Importer
- **Personas:** SRE, Network Engineering, Business Office (CBO)
- **Modules:** `src/sla_punk/probes.py`, `src/sla_punk/monitor.py`, `src/sla_punk/webapp.py`
- **Context:** Cloud/CDN/API contracts define SLA compliance via `(5xx Server Errors / Total Valid Customer Requests)` per 1-minute or 5-minute interval. Synthetic probes (`N=1` per 5 min) can miss partial brownouts or face sample-size challenges on cross-examination.
- **Acceptance Criteria:**
  - [ ] Ingest [OpenTelemetry](https://opentelemetry.io/) HTTP span metrics or Envoy/NGINX JSON access-log buckets (preserving vendor `cf-ray` / `x-request-id` sample IDs) to prove exact contractual 1-minute/5-minute production error rates.

### BKL-15: Container-Native Linux Kernel `adjtimex()` (`ntp_adjtime`) Clock Reader
- **Personas:** Network Engineering, Legal / Forensics
- **Modules:** `src/sla_punk/evidence.py`, `Dockerfile`
- **Context:** Inside slim Docker containers where host `chronyc`/`timedatectl` binaries are absent, `read_local_ntp_status()` currently falls back to `unsynced:unverified_system_clock` even when the shared Linux host kernel clock is NTP-disciplined.
- **Acceptance Criteria:**
  - [ ] Query Linux `libc.ntp_adjtime` (`adjtimex`) via stdlib `ctypes` as a zero-binary container fallback to read kernel PLL `TIME_OK` status, `offset`, and `maxerror`/`esterror` directly from inside Docker.

### BKL-16: Production `--enforce-auth` Default in Container Entrypoint (*In re Vee Vinhnee* Compliance)
- **Personas:** Security / Compliance
- **Modules:** `Dockerfile`, `docker-compose.yml`, `src/sla_punk/cli.py`
- **Context:** Satisfy *In re Vee Vinhnee*, 336 B.R. 437 (B.A.P. 9th Cir. 2005) system access-control foundation by ensuring production container launches enforce named OIDC or Break-Glass user attribution by default rather than `local-dev@localhost`.
- **Acceptance Criteria:**
  - [ ] Default `Dockerfile` `CMD` and `docker-compose.yml` to `SLA_PUNK_ENFORCE_AUTH=1` (`--enforce-auth`), requiring explicit `--allow-unauthenticated-dev` only for local sandbox testing.

### BKL-17: Off-Host WORM / S3 Object Lock Streaming & Contemporaneous Hash Witnessing
- **Personas:** Legal / Compliance, Business Office (CBO)
- **Modules:** `src/sla_punk/evidence.py`, `src/sla_punk/exporters.py`
- **Context:** Close the "Root Admin Genesis Replay" cross-examination attack (alongside `BKL-07` RFC 3161 TSA) even when email relays are disabled.
- **Acceptance Criteria:**
  - [ ] Stream each newly frozen `ArbitrationEvidenceBundle` (`chain_sha256` + payload) in real time to an off-host WORM S3 Object Lock bucket (Compliance mode) or remote append-only syslog/webhook witness so local root access cannot retroactively rewrite historical chains.
