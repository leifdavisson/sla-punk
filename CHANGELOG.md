# Changelog

All notable changes to **SLA PUNK** (`sla-punk`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
and all releases are distributed under the [GNU Affero General Public License v3.0 (GNU AGPLv3)](https://www.gnu.org/licenses/agpl-3.0.en.html).

---

## [Unreleased]

---

## [0.3.0] - 2026-12-29

### Added
- **Service Detail Inline SVG Sparklines, Display Timezones & Executive CBO PDF Packets (`BKL-09`):**
  - Added `/services/{service_id}` zero-CDN inline `<svg>` latency, packet-loss, jitter, and throughput sparklines (`render_inline_svg_sparkline()`), dual canonical UTC + local `app.display_timezone` rendering (`format_utc_with_display_tz()`), and zero-dependency `%PDF-1.4` Executive CBO Board Packet export (`GET /reports/monthly.pdf`).
- **Two-Way ITSM / Help Desk Ticket Connectors (`BKL-03`):**
  - Added native outbound ticket formatters for [Jira Service Management](https://www.atlassian.com/software/jira/service-management), [ServiceNow](https://www.servicenow.com/), [Zendesk](https://www.zendesk.com/), [HaloPSA](https://halopsa.com/), and [Freshservice](https://www.freshworks.com/freshservice/), plus HMAC-authenticated `POST /api/v1/itsm/ticket-sync` (`SLA_PUNK_ITSM_WEBHOOK_KEY`) updating `carrier_ticket_number`, `ticket_opened_at_utc`, and `rfo_summary` to silence `ticket_open` alarms automatically.
- **Multi-Endpoint Synthetic OIDC Deep Health Probe & Inbound Carrier `.eml` / `.ics` / RFO Ingestion (`BKL-04` & `BKL-05`):**
  - Added `OidcDeepHealthProbe` (`oidc_deep_health`, dynamically validating [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) `/.well-known/openid-configuration` -> `jwks_uri` key sets + synthetic `token_endpoint` reachability, auto-provisioned during SSO setup) and `sla-punk ingest-email` (`process_inbound_carrier_mime_message()`) to auto-import [RFC 5545](https://datatracker.ietf.org/doc/html/rfc5545) `.ics` maintenance windows from [RFC 5322](https://datatracker.ietf.org/doc/html/rfc5322) MIME messages and freeze inbound carrier RFO replies/PDF hashes into the SHA-256 chain.
- **Live [PostgreSQL 19](https://www.postgresql.org/) CI Service Container Job (`BKL-10`):**
  - Added `postgres19-integration` (`postgres:19-alpine`) in `.github/workflows/ci.yml` (`tests/integration/test_live_postgres_engine.py`) and explicit `PGDATA` volume support in `docker-compose.yml`.
- **Expanded Spectrum Contract Portfolio (`31` Built-In Provider Templates):**
  - Added [spectrum_enterprise_ethernet_man.yaml](./templates/providers/isp/spectrum_enterprise_ethernet_man.yaml) (**Spectrum Enterprise Ethernet Services — E-Line / EP-LAN MAN**, `99.99%` availability, `<10 ms` Metro latency, `<2 ms` jitter, `<0.01%` frame loss, `4h` MTTR, `udp_dataplane` + `ecmp_trace` + `iperf3`) and [spectrum_business_coax_internet.yaml](./templates/providers/isp/spectrum_business_coax_internet.yaml) (**Spectrum Business / Residential Coax Best-Effort**), alongside full 6-tier sliding-scale & `ticket_open` hardening on [spectrum_enterprise_dfi.yaml](./templates/providers/isp/spectrum_enterprise_dfi.yaml).
- **[RFC 3161](https://datatracker.ietf.org/doc/html/rfc3161) Trusted Timestamping Authority (TSA) Countersignatures (`BKL-07` Part 2):**
  - Added pure-Python ASN.1 DER `TimeStampReq` encoder (`build_rfc3161_timestamp_query`), async TSA client (`request_rfc3161_timestamp_token`), `SLA_PUNK_TSA_URL` daemon integration (with WAN-blackout graceful fallback), and `timestamps/<BUNDLE_ID>.tsq` + `timestamps/<BUNDLE_ID>.tsr` ZIP bundling verifiable offline via [OpenSSL `ts -verify`](https://docs.openssl.org/3.5/man1/openssl-ts/).
- **Multi-Vantage Signed Spoke Telemetry & Multi-ASN Quorum Corroboration (`BKL-06`):**
  - Added `sla-punk agent probe`, `POST /api/v1/vantage/report` (`X-SLA-Punk-Signature` HMAC-SHA256 via `SLA_PUNK_AGENT_SHARED_KEY`), `vantage_reports` persistence across SQLite & PostgreSQL 19, and `evaluate_multi_vantage_quorum()` (`multi_vantage_corroborated_breach` vs. `local_tail_isolated_spoke_healthy`) embedded into Stage 2 SHA-256 arbitration bundles.
- **Data-Plane UDP/TWAMP-Lite (`udp_dataplane`), ECMP-Locked Flow Traceroute (`ecmp_trace`) & [Microsoft `ethr`](https://github.com/microsoft/ethr) Probe Plugins (`BKL-13` / `BKL-08`):**
  - Added `UdpDataPlaneProbe` ([RFC 5357 TWAMP](https://datatracker.ietf.org/doc/html/rfc5357)-style UDP echo RTT, inter-packet jitter & packet-loss probe with DSCP `IP_TOS`, Linux `SO_BINDTODEVICE`, and strict FCC CAF `DA 18-710` timeout accounting), `EcmpFlowTraceProbe` ([Trippy](https://trippy.rs/) `--multipath-strategy paris` / constant-5-tuple `mtr --udp`), and `EthrNetworkProbe` (`ethr -c`).
- **Passive Production `5xx` Access-Log Interval Importer & Linux `/proc/net/route` Auto-Canary (`BKL-14` / `BKL-08`):**
  - Added `ingest_http_access_log_jsonl()` and `sla-punk ingest-logs` to evaluate production reverse-proxy / API-gateway JSONL request windows against `sla_targets.max_http_error_rate_pct` (freezing Ed25519-signed `passive_production_access_log` bundles with verbatim `cf-ray`, `x-request-id`, and `x-served-by` trace IDs), plus `detect_linux_default_gateway()` per-NIC default-gateway auto-discovery.
- **RFC 8032 Ed25519 Asymmetric Evidence Signing & Off-Host Witness Streaming (`BKL-07` Part 1 / `BKL-17`):**
  - Added `sla-punk init-signing-key`, `sla-punk verify-evidence --public-key`, `SLA_PUNK_EVIDENCE_PRIVATE_KEY` support (with HKDF/SHA-256 deterministic fallback from `SLA_PUNK_MASTER_KEY`), `evidence_public_key.pem` ZIP inclusion, and `WebhookTargetType.EVIDENCE_WITNESS` real-time signed hash-receipt streaming to defeat root-admin `GENESIS_HASH` replay attacks.
- **Container-Native Linux Kernel `ntp_adjtime()` Clock Reader (`BKL-15`):**
  - Added zero-binary `read_linux_kernel_ntp_adjtime()` via stdlib `ctypes` so slim Docker containers read kernel NTP PLL synchronization and millisecond offset directly without needing `chronyc` or `timedatectl` inside the container image.
- **Automated FRE Rule 902(13) & 902(14) (`28 U.S.C. § 1746`) Custodian Certificate (`BKL-12`):**
  - Every `arbitration_<INC>.zip` now includes a pre-populated, `sha256sums.txt`-verified `FRE_902_13_14_CERTIFICATION.txt` custodian declaration alongside `VERIFY.md`.
- **Chronic Outage Penalty-Free ETF Termination Detector & `mttr_hours` Breach Engine (`BKL-11` / `BKL-02`):**
  - Added `credit_rules.chronic_outage_rule`, `evaluate_chronic_outage_exit_eligibility()`, Dashboard `CHRONIC BREACH — ETF-FREE EXIT ELIGIBLE` legal alerts, and `evaluate_mttr_breach()` / `mttr_breach_count` tracking.
- **Custom Fiscal Cycle Anchors, Rolling 30-Day PAYG & Per-Currency CBO Subtotals (`BKL-01`):**
  - Wired `billing.billing_cycle_anchor_day`, `billing.period_type: rolling_30d_prior_to_incident`, and `MonthlyCboReport.totals_by_currency` (`USD`, `CNY`, `EUR`, `GBP`, etc.) in `sla_punk.reporting`.
- **Verified Legal Precedent Dossier & Litigation Hold Register:**
  - Added `docs/legal-evidence-and-litigation-log.md` and enforced `--enforce-auth` (`SLA_PUNK_ENFORCE_AUTH=1`) by default in `Dockerfile` and `docker-compose.yml` (`BKL-16`, *In re Vee Vinhnee* compliance).

### Fixed
- Bundled `templates/` and `config/` inside built Python wheels (`pyproject.toml` Hatchling `force-include`) and added `resolve_bundled_path()` so `sla-punk daemon start` and `setup-sso` resolve all 31 provider presets and BYO-LLM prompts when launched from any working directory.
- Added explicit `port` option support to `build_iperf3_command()` and `Iperf3BandwidthProbe.execute()` alongside `"host:port"` target parsing for multi-circuit private [iPerf3](https://iperf.fr/) receivers.
- Updated Dashboard, Incident Detail, and Monthly CBO Report HTML views to display non-USD (`CNY`, `EUR`, `GBP`) credits and subtotals distinctly without polluting USD exposure totals.
- Updated `Dockerfile` to install `".[postgres]"` (`psycopg`) matching `docker-compose.yml`, updated `.github/workflows/release.yml` to install the headless [Playwright](https://playwright.dev/python/) Chromium binary before E2E verification, enabled SQLite `WAL` mode + `15s` busy timeout, and added friendly CLI error handling + malformed JSON/date `400` guards.
- Aligned global Microsoft and Google SLA contract templates and `service_days` credit accounting against live endpoints and published SLAs: updated `microsoft_365.yaml` (`claim_deadline_anchor: end_of_following_month` + `[200, 301, 302]` Exchange Front-End status codes) and `m365_21vianet_exchange_teams.yaml` (`[200, 301, 302]`), expanded `microsoft_entra_id.yaml` to the full 4-tier `10% / 25% / 50% / 100%` CSLA schedule, added Google Cloud Compute Engine's 1-minute consecutive `"Downtime Period"` floor (`min_continuous_outage_minutes: 1.0`), and isolated Google Workspace `service_days` approvals (`approved_service_days` / `total_approved_service_days`) from USD monetary totals across Dashboard, Monthly CBO Reports, CSV exports, and Prometheus `/metrics`.
- Completed a full 31-contract catalog & live-endpoint audit: eliminated `240`..`241` minute floating-point credit-tier dead zones across all carrier presets and `estimate_service_credit()`, enabled `follow_redirects=True` in `StatusPageFeedProbe`, updated live status feeds & headers for Okta (`OktaTrustRSS`), Anthropic (`status.claude.com/history.atom`), and Stripe (`stripestatus.com/history.atom`), enforced `clock_starts_on: ticket_open` + 30-day claims on AT&T ADI and Spectrum Enterprise DFI/MAN, wired `end_of_following_month` deadlines on Twilio (`SLA Claim` subject) & Cloudflare Enterprise, and wired Fastly's `7.2`-hour `chronic_outage_rule` termination right.

### Verified
- All 17 items in [BACKLOG.md](./BACKLOG.md) (`BKL-01`..`BKL-17`) shipped and verified across `193` automated unit, integration, contract-traceability, live [PostgreSQL 19](https://www.postgresql.org/), [OpenSSL `ts -verify`](https://docs.openssl.org/3.5/man1/openssl-ts/), and headless [Playwright](https://playwright.dev/python/) Chromium E2E tests.

---

## [0.2.0] - 2026-12-28

### Added
- **[PostgreSQL 19](https://www.postgresql.org/) Persistence Engine (`sla_punk.storage.PostgresStorageEngine`):**
  - Full `DATABASE_URL` (`postgresql://` / `postgresql+psycopg://`) adapter via [`psycopg`](https://www.psycopg.org/psycopg3/) with `slapunk_enforce_append_only()` PL/pgSQL `BEFORE UPDATE OR DELETE` triggers on `arbitration_evidence` and `incident_audit_log`, routed automatically via `create_storage_engine()` alongside zero-dependency [SQLite](https://www.sqlite.org/).
- **Maintenance Window Manager & RFC 5545 `.ics` Calendar Ingestion (`/admin/maintenance`, `sla-punk maintenance`):**
  - Persistent `maintenance_windows` table dynamically polled by `AutomaticSlaMonitor`, zero-dependency RFC 5545 `VEVENT` iCalendar parser (`parse_ics_maintenance_windows`), `/admin/maintenance` Web UI, and `sla-punk maintenance {list,add,delete,import-ics,prune}` CLI commands.
- **Automated Daily 90-Day Metric Rollup Worker:**
  - Scheduled `prune_and_rollup_raw_metrics()` every 24 hours inside `AutomaticSlaMonitor._loop` (compacting raw `probe_metrics` >90d into 2-year `probe_hourly_rollups` while preserving 7-year arbitration bundles) plus manual `sla-punk maintenance prune`.
- **Encrypted Outbound Webhooks UI, Auto-Dispatch & [Uptime Kuma](https://github.com/louislam/uptime-kuma) Push Support (`/admin/webhooks`, `sla_punk.exporters`):**
  - Fernet-encrypted `webhook_targets` persistence and `/admin/webhooks` management page supporting **Slack**, **Microsoft Teams**, **[PagerDuty Events v2](https://developer.pagerduty.com/docs/events-api-v2-overview/)**, **[LibreNMS](https://www.librenms.org/)**, and **Uptime Kuma Push Monitors** (`status=down` on breach, `status=up` on recovery), automatically dispatched by `AutomaticSlaMonitor`.
- **Healthy Bookend Arbitration Proofs & First-Boot Break-Glass Password Rotation:**
  - Freezes `[Pre-Outage Healthy Bookend]` immediately before Failure #1 and appends a `[Post-Outage Recovery Bookend]` SHA-256 bundle on restoration for airtight outage-window boundary proof.
  - Wired `security.break_glass_admin.require_password_rotation_on_first_boot` (`POST /admin/security/rotate-break-glass`) and added `sla-punk hash-password` CLI subcommand.
- **Headless [Playwright](https://playwright.dev/python/) Chromium Browser E2E Suite:**
  - Automated real-browser verification (`tests/e2e/test_playwright_browser_and_cli_tooling.py`) wired into `.github/workflows/ci.yml`.

### Fixed
- Removed render-blocking external internet CDN `<script>` tags from the Operations Portal layout so the Web UI loads instantaneously on local LANs during complete WAN blackouts (`0` external network requests).
- Updated `sla-punk schedule preview` and `sla-punk probe run` to support multi-SKU `monitored_services:` YAML bundles and fenced LLM pastes.
- Fixed Copy button visual feedback fallback on `/contracts/new` when browser `navigator.clipboard.writeText` permission is restricted, styled `401` Break-Glass login errors inline, and synced `29 Provider Presets` counts across the empty Dashboard state and `docs/index.html`.

---

## [0.1.0] - 2026-12-28

### Added
- **Contract Schema, Smart BYO-LLM Filter & Plain-English Importer (`sla_punk.schema`):**
  - [Pydantic v2](https://docs.pydantic.dev/) & [PyYAML](https://pyyaml.org/) models supporting single-SKU (`monitored_service:`), multi-SKU (`monitored_services:`), `contractual`, `best_effort`, and `umbrella_template` draft contracts.
  - Automatic LLM fenced-YAML extractor (`extract_yaml_from_llm_paste`), formatted number/null pre-filter (`normalize_imported_service_dict`), plain-English error translator (`ContractImportError`), and `resolve_system_config()` (`config/sla-punk.default.yaml` + `config/sla-punk.local.yaml`).
  - Privacy-preserving copy-and-paste prompts in `templates/BYO_LLM_PROMPT.md` ("Steve from Accounting" 4-step workflow) and `templates/BYO_LLM_TEST_PLAN_PROMPT.md` (API/SLA Contract-Testing Analyst prompt).
- **29 Built-In Provider Contract Templates (`templates/providers/`):**
  - **ISP & Private Circuits (10):** Spectrum Enterprise DFI, AT&T Dedicated Internet (ADI), Verizon Internet Dedicated, Comcast Enterprise EDI, Starlink Business Priority, Lumen DIA Gold, Zayo DIA, Cogent On-Net DIA, Residential/SMB Best-Effort Broadband, and 21Vianet Azure ExpressRoute (China).
  - **SSO & Identity (4):** Microsoft Entra ID, Google Cloud Identity / Workspace SSO, Okta Workforce Identity, and 21Vianet Entra ID (China).
  - **Cloud & SaaS (7):** AWS EC2/S3, Microsoft Azure IaaS, Microsoft 365, Google Cloud Compute Engine, Google Workspace, 21Vianet Azure VMs (China), and 21Vianet Microsoft 365 (China).
  - **Websites, CDNs & APIs (8):** [Cloudflare Enterprise](https://www.cloudflare.com/enterprise-sla/), [Fastly Edge Cloud/CDN](https://www.fastly.com/security-and-compliance/service-level-agreement/), Twilio REST API, GitHub Enterprise Cloud API, OpenAI Enterprise API, Anthropic Claude API, Stripe Payments API, and Generic Website / REST API.
- **8 Built-In Probe Plugins & Drop-In Plugin SDK (`sla_punk.probes`):**
  - `icmp` ([iputils `ping`](https://github.com/iputils/iputils)), `tcp`, `mtr` ([MTR `--json`](https://www.bitwizard.nl/mtr/)), `iperf3` ([iPerf3 `-J`](https://iperf.fr/) + `scripts/deploy-iperf3-receiver.sh`), `http_endpoint` ([HTTPX](https://www.python-httpx.org/) with status-code, substring, response-time ceiling, and arbitration header capture), `dns_check`, `tls_check` (X.509 expiry validation), `status_page_feed` (Atom/RSS/Statuspage JSON with DTD/XXE rejection), and dynamic `load_custom_plugins_from_dir()`.
  - Every `ProbeResult` records the exact `executed_command` / request specification for audit traceability.
- **Two-Stage Automatic Monitor & Non-Colliding Staggered Scheduler (`sla_punk.monitor`, `sla_punk.scheduler`):**
  - Per-NIC staggered start offsets (`compute_staggered_offsets`) and async mutex (`NicProbeLockRegistry`) preventing concurrent `iperf3` and latency probes on the same interface.
  - Stage 1 lightweight routine checks + rolling HTTP error-rate evaluation (`max_http_error_rate_pct`) -> Stage 2 Gate A local LAN gateway canary (`local_fault_suspected`) & daemon heartbeat check (`probe_offline_gap`) -> Stage 2 Gate B immediate `mtr` / `status_page_feed` proof capture -> Stage 2 Gate C flapping-deduplicated incident creation (`IncidentTracker`).
- **Legally Defensible Chain-of-Custody & Tamper-Evident Arbitration Engine (`sla_punk.evidence`, `sla_punk.storage`):**
  - SHA-256 hash-chained `ArbitrationEvidenceBundle` (`GENESIS_HASH` -> `payload_sha256` -> `chain_sha256`) protected by database-level `BEFORE UPDATE` and `BEFORE DELETE` append-only SQL triggers.
  - Real host NTP clock synchronization and drift reader (`read_local_ntp_status()` via [Chrony `chronyc`](https://chrony-project.org/) and [systemd `timedatectl`](https://www.freedesktop.org/software/systemd/man/latest/timedatectl.html)) with `>250 ms` drift warnings instead of synthetic zero offsets.
  - Immutable breach-time contract snapshot (`contract_snapshot_json` + `contract_sha256`), vantage hostname, and explicit telemetry provenance (`automated_probe` vs. `manual_operator_entry`) preserved even if a contract is subsequently edited or deleted.
  - Append-only `incident_audit_log` table recording every incident creation and claim transition (UTC timestamp, authenticated actor email, RBAC role, auth method, ticket #, RFO notes, credit amount, and SHA-256 event digest).
  - Standalone `export_arbitration_zip()` (`VERIFY.md`, `contract_snapshot.yaml`, `evidence_chain.json`, `claim_audit_log.json`, `logs/*.log`, and `sha256sums.txt` passing `sha256sum -c sha256sums.txt`) and explicit operational/non-legal-advice evidentiary notices across Web UI, CLI, reports, and ZIP packages.
- **FastAPI "Office" Portal, OIDC/Break-Glass RBAC & Dual Branding (`sla_punk.webapp`, `sla_punk.security`):**
  - Clean corporate [FastAPI](https://fastapi.tiangolo.com/) + [HTMX](https://htmx.org/) + [Tailwind CSS](https://tailwindcss.com/) portal with live `Auto-Monitor: ACTIVE` & `UP` / `DEGRADED` / `DOWN` / `DRAFT` badges, urgent red `clock_starts_on: ticket_open` banners, 1-click Copy/Paste BYO-LLM contract importer, incident claim tracker, printable/CSV CBO monthly compliance reports (`sla_punk.reporting`), and 80s/90s Punk Zine GitHub Pages site (`docs/index.html`).
  - OIDC Authorization Code + PKCE (`S256`) SSO for [Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc), [Google Workspace](https://developers.google.com/identity/openid-connect/openid-connect), and [Okta](https://developer.okta.com/docs/concepts/oauth-openid/) with automatic SSO Provider SLA provisioning (`sla_punk.setup_wizard`), IdP group-to-role mapping (`neteng`, `helpdesk`, `cbo`), Fernet encryption at rest (`SLA_PUNK_MASTER_KEY`), and offline RFC 7914 `scrypt` Break-Glass Local Admin login.
- **Email Relays, Deadline Reminders & Exporters (`sla_punk.notifications`, `sla_punk.exporters`):**
  - Strict audience separation between Internal Help Desk, Internal CBO, and External Vendor NOC/CSP packages.
  - [Microsoft Graph `Mail.Send`](https://learn.microsoft.com/en-us/graph/api/user-sendmail) OAuth 2.0 Client Credentials sender, [Google Workspace `smtp-relay.gmail.com`](https://support.google.com/a/answer/2956491) sender, idempotent `30m` ticket-clock nag + `168h`/`72h`/`24h` claim-window reminders, [Prometheus](https://prometheus.io/) `/metrics` endpoint, and [LibreNMS](https://www.librenms.org/) / Slack / Microsoft Teams / PagerDuty Events v2 webhooks.
- **CLI, Unix Manual Page & CI/Release Automation (`sla_punk.cli`, `man/sla-punk.1`, `.github/workflows/`):**
  - `sla-punk` CLI (`validate`, `schedule preview`, `probe run`, `setup-sso`, `init-key`, `delete`, `verify-evidence`, `export-evidence`, `daemon start [--enforce-auth] [--reload] [--no-auto-monitor]`).
  - [Groff](https://www.gnu.org/software/groff/)-validated `man/sla-punk.1` manual page, complete `docs/yaml-wiring-and-reference.md`, `docs/release-checklist.md`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, and 150+ [pytest](https://docs.pytest.org/) & [Ruff](https://docs.astral.sh/ruff/) checks including a 58-case verbatim contract traceability suite (`tests/contract_plans/TRACEABILITY.md`).
