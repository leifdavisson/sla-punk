# SLA PUNK — Engineering & Feature Backlog (`BACKLOG.md`)

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) (`SPDX-License-Identifier: AGPL-3.0-or-later`)  
> **Current Shipped Milestone:** `v0.3.0` (31 Provider Templates, Courtroom-Hardened Ed25519 + RFC 3161 TSA Arbitration Vault, Multi-Vantage Signed Spokes, Two-Way ITSM Sync, Deep OIDC Probes, Inbound Carrier `.eml` / `.ics` / RFO Ingestion, Passive `5xx` Access-Log Importer, Zero-CDN SVG Sparklines, Executive CBO `%PDF-1.4` Board Packets, and Live PostgreSQL 19 + Playwright Chromium CI)

This backlog tracks shipped features through `v0.3.0` (`17` items completed) plus upcoming `v0.4.0+` security and operational roadmap items, grouped by target milestone, user persona (**Network Engineering**, **Help Desk**, **Business Office / CBO**), affected modules, and acceptance criteria.

---

## Target `v0.3.0` — CBO Financial Precision & Help Desk / ITSM Automation

### BKL-01: Custom Fiscal Billing Cycles & Rolling 30-Day PAYG Calculators — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Personas:** Business Office (CBO)
- **Modules:** `src/sla_punk/reporting.py`, `src/sla_punk/webapp.py`, `src/sla_punk/schema.py`
- **Status:** Implemented `_compute_contract_billing_window()` (`billing_cycle_anchor_day` + `rolling_30d_prior_to_incident`) and `MonthlyCboReport.totals_by_currency` (`USD`, `CNY`, `EUR`, `GBP`).

### BKL-02: Mean Time To Repair (`sla_targets.mttr_hours`) Fiber-Cut Credit Engine — ✅ SHIPPED (Core Detection & Report Tally Staged for Next Release)
- **Personas:** Network Engineering, Business Office (CBO)
- **Modules:** `src/sla_punk/incidents.py`, `src/sla_punk/reporting.py`
- **Status:** Implemented `evaluate_mttr_breach()` and `MonthlyServiceReportRow.mttr_breach_count` CSV/Report tracking (optional standalone `mttr_credit_tiers` schedule remains available as future extension).

### BKL-03: Two-Way ITSM / Help Desk Ticket Connectors — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Personas:** Tier-1 Help Desk, Network Engineering
- **Modules:** `src/sla_punk/exporters.py`, `src/sla_punk/webapp.py`
- **Status:** Added outbound webhook formatters for [Jira Service Management](https://www.atlassian.com/software/jira/service-management), [ServiceNow](https://www.servicenow.com/), [Zendesk](https://www.zendesk.com/), [HaloPSA](https://halopsa.com/), and [Freshservice](https://www.freshworks.com/freshservice/), plus HMAC-authenticated inbound `POST /api/v1/itsm/ticket-sync` (`extract_itsm_inbound_sync_fields()`) updating `carrier_ticket_number`, `ticket_opened_at_utc`, and `rfo_summary` to silence `ticket_open` alarms automatically.

### BKL-04: Multi-Endpoint Synthetic OIDC Probes (`jwks_uri` & `token_health`) — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Personas:** Network Engineering, Identity Admins
- **Modules:** `src/sla_punk/setup_wizard.py`, `src/sla_punk/probes.py`
- **Status:** Implemented `OidcDeepHealthProbe` (`oidc_deep_health`, dynamically validating [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) `/.well-known/openid-configuration` -> `jwks_uri` signing keys + synthetic `token_endpoint` POST) and wired automatic provisioning into `configure_sso_and_provision_sla()`.

### BKL-05: Inbound Carrier NOC / RFO & Maintenance Email Ingestion — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Personas:** Help Desk, Business Office (CBO)
- **Modules:** `src/sla_punk/notifications.py`, `src/sla_punk/cli.py`
- **Status:** Implemented `process_inbound_carrier_mime_message()` and `sla-punk ingest-email --eml ...` to auto-import [RFC 5545](https://datatracker.ietf.org/doc/html/rfc5545) `.ics` maintenance attachments from [RFC 5322](https://datatracker.ietf.org/doc/html/rfc5322) `.eml` messages and freeze matched carrier RFO replies + PDF SHA-256 digests (`provenance="inbound_carrier_email_rfo"`) into the incident's Ed25519-signed SHA-256 chain.

---

## Target `v1.0.0` — Multi-Vantage Distributed Probes & Cryptographic Timestamping

### BKL-06: Remote Lightweight Signed Spoke Probe Agents & Multi-ASN Quorum (`sla-punk agent probe`) — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Personas:** Network Engineering
- **Modules:** `src/sla_punk/cli.py`, `src/sla_punk/monitor.py`, `src/sla_punk/security.py`, `src/sla_punk/webapp.py`, `src/sla_punk/storage.py`
- **Status:** Implemented `sla-punk agent probe`, `POST /api/v1/vantage/report` (`X-SLA-Punk-Signature` HMAC-SHA256), `vantage_reports` persistence (SQLite + PostgreSQL 19), and `evaluate_multi_vantage_quorum()` (`multi_vantage_corroborated_breach` vs. `local_tail_isolated_spoke_healthy`) automatically embedded into Stage 2 SHA-256 arbitration bundles.

### BKL-07: RFC 3161 Trusted Timestamping Authority (TSA) & Ed25519 Bundle Signatures — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Personas:** Business Office (CBO), Legal / Compliance
- **Modules:** `src/sla_punk/evidence.py`, `src/sla_punk/monitor.py`, `src/sla_punk/cli.py`
- **Status:** Implemented both RFC 8032 Ed25519 bundle signing (`sla-punk init-signing-key`, `verify-evidence --public-key`, `evidence_public_key.pem`) AND pure-Python ASN.1 DER [RFC 3161](https://datatracker.ietf.org/doc/html/rfc3161) Time-Stamp Protocol (`.tsq` / `.tsr`) countersigning (`SLA_PUNK_TSA_URL`, `timestamps/<BUNDLE_ID>.tsr`, verified via [OpenSSL `ts -verify`](https://docs.openssl.org/3.5/man1/openssl-ts/)).

### BKL-08: Linux Multi-WAN Default-Gateway Auto-Discovery & Socket `SO_BINDTODEVICE` — ✅ SHIPPED (Core Gateway Auto-Canary & UDP `SO_BINDTODEVICE` Staged for Next Release)
- **Personas:** Network Engineering
- **Modules:** `src/sla_punk/probes.py`, `src/sla_punk/scheduler.py`, `src/sla_punk/monitor.py`
- **Status:** Implemented zero-subprocess `/proc/net/route` default-gateway auto-discovery (`detect_linux_default_gateway()`, wired to `scheduler.local_canary.auto_detect_default_gateway`) and `try_bind_socket_to_device()` (`SO_BINDTODEVICE` / source-IP binding).

### BKL-09: Service Detail Historical Sparklines, Display Timezones & Executive CBO PDFs — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Personas:** Network Engineering, Help Desk, Business Office (CBO)
- **Modules:** `src/sla_punk/webapp.py`, `src/sla_punk/reporting.py`
- **Status:** Added `/services/{service_id}` with zero-CDN inline `<svg>` latency, packet-loss, jitter, and throughput sparklines (`render_inline_svg_sparkline()`), dual UTC + `app.display_timezone` timestamps (`format_utc_with_display_tz()`), and zero-dependency `%PDF-1.4` Executive CBO Board Packet export (`GET /reports/monthly.pdf`).

### BKL-10: Live Containerized [PostgreSQL 19](https://www.postgresql.org/) CI Matrix Job — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Personas:** Maintainers / Contributors
- **Modules:** `.github/workflows/ci.yml`, `docker-compose.yml`, `tests/integration/test_live_postgres_engine.py`
- **Status:** Added `postgres19-integration` job (`services: postgres: postgres:19-alpine`) in `.github/workflows/ci.yml` verifying live CRUD, hourly rollups, and PL/pgSQL `slapunk_enforce_append_only()` triggers, plus explicit `PGDATA` volume compatibility in `docker-compose.yml`.

---

## Courtroom Cross-Examination & Forensic Hardening Backlog (`62% -> 90%+`)

Derived from our verified case-law and adversarial cross-examination audit in [docs/legal-evidence-and-litigation-log.md](./docs/legal-evidence-and-litigation-log.md):

### BKL-11: Chronic Outage / Penalty-Free Early Termination Fee (ETF) Exit Tracker — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Status:** Implemented `credit_rules.chronic_outage_rule`, `evaluate_chronic_outage_exit_eligibility()`, and Dashboard `CHRONIC BREACH — ETF-FREE EXIT ELIGIBLE` banners.

### BKL-12: Automated FRE Rule 902(13) & 902(14) (`28 U.S.C. § 1746`) Custodian Certificate in ZIP Exports — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Status:** Every `arbitration_<INC>.zip` now generates `FRE_902_13_14_CERTIFICATION.txt` (and `evidence_public_key.pem`) covered by `sha256sums.txt`.

### BKL-13: ECMP-Aware `trippy` / Paris Traceroute, UDP/TWAMP-Lite DSCP & Microsoft `ethr` Plugins — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Status:** Added `udp_dataplane` ([RFC 5357 TWAMP](https://datatracker.ietf.org/doc/html/rfc5357)-style UDP echo RTT/jitter/loss with DSCP `IP_TOS`, `SO_BINDTODEVICE`, and strict FCC CAF timeout accounting), `ecmp_trace` ([Trippy](https://trippy.rs/) `--multipath-strategy paris` / constant-5-tuple `mtr --udp`), and `ethr` ([Microsoft `ethr`](https://github.com/microsoft/ethr)) to `sla_punk.probes`.

### BKL-14: Passive Production Reverse-Proxy `5xx` Error-Rate Log Importer — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Status:** Added `ingest_http_access_log_jsonl()` and `sla-punk ingest-logs --contract ... --file ... --interval-minutes 5`, evaluating production JSONL request windows against `max_http_error_rate_pct` and freezing Ed25519-signed `passive_production_access_log` evidence bundles with verbatim `cf-ray`, `x-request-id`, and `x-served-by` trace IDs.

### BKL-15: Container-Native Linux Kernel `adjtimex()` (`ntp_adjtime`) Clock Reader — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Status:** Implemented `read_linux_kernel_ntp_adjtime()` via stdlib `ctypes` inside `src/sla_punk/evidence.py`.

### BKL-16: Production `--enforce-auth` Default in Container Entrypoint (*In re Vee Vinhnee* Compliance) — ✅ SHIPPED (Shipped in `v0.3.0`)
- **Status:** Defaulted `Dockerfile` and `docker-compose.yml` to `SLA_PUNK_ENFORCE_AUTH=1` / `--enforce-auth`.

### BKL-17: Off-Host WORM / Webhook Witness Streaming — ✅ SHIPPED (Shipped in `v0.3.0`; Native S3 PutObject Optional)
- **Status:** Added `WebhookTargetType.EVIDENCE_WITNESS` real-time signed `evidence_bundle_frozen` receipt streaming on every frozen bundle.

---

## Target `v0.4.0` — Zero-Plaintext Secret Custody & Unattended Power-Outage Recovery

### BKL-18: `*_FILE` `tmpfs` Secrets, Linux `systemd-creds` TPM 2.0 Sealing & Vault Injectors — 📋 PLANNED
- **Personas:** Network Engineering, Security / Compliance, Business Office (CBO)
- **Modules:** `src/sla_punk/auth_and_mail.py`, `src/sla_punk/webapp.py`, `src/sla_punk/cli.py`, `docker-compose.yml`, `.env.example`, `man/sla-punk.1`
- **Problem Statement:** Storing `SLA_PUNK_MASTER_KEY`, `SLA_PUNK_EVIDENCE_PRIVATE_KEY`, `SLA_PUNK_BREAKGLASS_PASSWORD_HASH`, `SLA_PUNK_AGENT_SHARED_KEY`, `SLA_PUNK_ITSM_WEBHOOK_KEY`, and `POSTGRES_PASSWORD` in a plaintext `.env` file exposes credentials via `docker inspect`, `/proc/<pid>/environ`, and off-site disk backups (placing the database ciphertext and decryption/signing keys inside the same snapshot and weakening *In re Vee Vinhnee* forensic custody separation).
- **Acceptance Criteria:**
  1. **Unified `resolve_secret()` Loader (`*_FILE` -> `$CREDENTIALS_DIRECTORY` -> Env Fallback):** Resolve any `SLA_PUNK_*` or `DATABASE_URL` secret first from `<VAR>_FILE` (RAM-backed `tmpfs` mounts such as `/run/secrets/<name>` in [Docker Compose Secrets](https://docs.docker.com/compose/how-tos/use-secrets/), [Podman Secrets](https://docs.podman.io/en/latest/markdown/podman-secret.1.html), and [Kubernetes Secrets](https://kubernetes.io/docs/concepts/configuration/secret/)), second from `$CREDENTIALS_DIRECTORY/<credential_id>`, and third from environment variables for local development.
  2. **Hardware TPM 2.0 Unattended Power-Outage Boot ([`systemd-creds`](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html)):** Ship a reference `deploy/systemd/sla-punk.service` unit with `LoadCredentialEncrypted=` (`systemd-creds encrypt --with-key=host+tpm2`) so bare-metal and vTPM hosts unseal `SLA_PUNK_MASTER_KEY` and `SLA_PUNK_EVIDENCE_PRIVATE_KEY` into RAM automatically after AC power restoration while keeping stolen disks/backups undecryptable off-host.
  3. **Container & Vault Hygiene:** Update `docker-compose.yml` to support `POSTGRES_PASSWORD_FILE` and `secrets:` `tmpfs` mounts alongside documented runtime injection recipes for [SOPS](https://github.com/getsops/sops) + [age](https://github.com/FiloSottile/age), [Bitwarden CLI](https://bitwarden.com/help/cli/) (`bw-env`), and [OpenBao](https://openbao.org/).
  4. **Fail-Closed Startup Guard:** Emit a clear startup warning (or strict `--require-pinned-key` refusal in `--enforce-auth` production mode) if neither `SLA_PUNK_MASTER_KEY_FILE`, `$CREDENTIALS_DIRECTORY/sla_punk_master_key`, nor `SLA_PUNK_MASTER_KEY` is configured, preventing accidental ephemeral RAM-key generation before an operator saves encrypted SMTP/SSO/webhook secrets.
