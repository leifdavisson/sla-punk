# SLA PUNK — `Test -> Contract -> Dashboard` Wiring & Complete YAML Reference

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html) (`SPDX-License-Identifier: AGPL-3.0-or-later`)

This document maps the end-to-end runtime wiring of **SLA PUNK** from probe execution (`Test`) through schema & credit evaluation (`Contract`) to the operations portal, alerts, and arbitration exports (`Dashboard`), and documents **every YAML declaration** across service contracts (`monitored_service:` / `monitored_services:`) and daemon configuration (`config/sla-punk.default.yaml`).

---

## 1. End-to-End `Test -> Contract -> Dashboard` Data-Flow Architecture

```mermaid
flowchart LR
  subgraph ProbeLayer["1. Test Execution (probes.py & scheduler.py)"]
    S1["Stage 1 Routine Probes (icmp, tcp, http_endpoint, dns_check, tls_check)"]
    HP["Staggered Heavy Probes (iperf3 per-NIC mutex)"]
    CAN["Stage 2 Gate A: Local Canary & Heartbeat Check"]
    S2["Stage 2 Gate B: Escalation Proof (mtr --json, status_page_feed)"]
    NTP["Host NTP Offset Reader (chronyc / timedatectl)"]
  end

  subgraph ContractLayer["2. Contract & Chain-of-Custody Engine (schema.py, monitor.py, incidents.py, evidence.py)"]
    EVAL["SLA Target Evaluator (latency, loss, jitter, throughput, HTTP time & error rate)"]
    FLAP["Flapping Deduplicator (IncidentTracker)"]
    SNAP["Immutable Breach-Time Contract Snapshot (contract_sha256)"]
    HASH["SHA-256 Hash-Chained Evidence Bundle (vantage_host + executed_command + provenance)"]
    CRED["Credit & Business-Day Deadline Calculator ($ MRC, service_days, min_continuous_outage)"]
    AUD["Append-Only Claim Audit Log (incident_audit_log SQL triggers)"]
  end

  subgraph OutputLayer["3. Dashboard, CLI & Relays (webapp.py, reporting.py, notifications.py, exporters.py)"]
    DASH["FastAPI Office Dashboard (UP / DEGRADED / DOWN / DRAFT badges & urgent ticket banners)"]
    INC["Incident Detail & Tamper-Evident Arbitration ZIP (VERIFY.md + sha256sums.txt)"]
    CBO["Monthly CBO Compliance Report (Printable PDF view & RFC 4180 CSV)"]
    MAIL["M365 Graph OAuth2 & Google Workspace SMTP Relays + Deadline Reminders"]
    PROM["OpenMetrics /metrics & Slack / Teams / PagerDuty / LibreNMS Webhooks"]
  end

  S1 --> EVAL
  HP --> EVAL
  EVAL -->|"Violation"| CAN
  CAN -->|"External Breach"| S2
  S2 --> FLAP
  NTP --> HASH
  FLAP --> SNAP
  SNAP --> HASH
  FLAP --> CRED
  CRED --> DASH
  HASH --> INC
  AUD --> INC
  CRED --> CBO
  CRED --> MAIL
  EVAL --> PROM
```

### External Companion Tools & Standards Referenced in Wiring
- **Validation & Web Framework:** [Pydantic v2](https://docs.pydantic.dev/), [PyYAML](https://pyyaml.org/), [FastAPI](https://fastapi.tiangolo.com/), [HTMX](https://htmx.org/), and [Tailwind CSS](https://tailwindcss.com/)
- **Network & Protocol Probes:** [iputils `ping`](https://github.com/iputils/iputils), [MTR](https://www.bitwizard.nl/mtr/), [Trippy (`trip`)](https://trippy.rs/), [RFC 5357 TWAMP](https://datatracker.ietf.org/doc/html/rfc5357) (`udp_dataplane`), [iPerf3](https://iperf.fr/), [Microsoft `ethr`](https://github.com/microsoft/ethr), and [HTTPX](https://www.python-httpx.org/)
- **Time Sync & Cryptographic Verification:** [Chrony (`chronyc`)](https://chrony-project.org/), Linux Kernel `ntp_adjtime()`, [systemd `timedatectl`](https://www.freedesktop.org/software/systemd/man/latest/timedatectl.html), [Python `cryptography` (Fernet & RFC 8032 Ed25519)](https://cryptography.io/), [RFC 3161 Time-Stamp Protocol](https://datatracker.ietf.org/doc/html/rfc3161) / [OpenSSL `ts`](https://docs.openssl.org/3.5/man1/openssl-ts/), and [GNU coreutils `sha256sum`](https://www.gnu.org/software/coreutils/)
- **Storage, Metrics, ITSM & Relays:** [SQLite](https://www.sqlite.org/), [PostgreSQL](https://www.postgresql.org/), [Prometheus OpenMetrics](https://prometheus.io/), [LibreNMS](https://www.librenms.org/), [Jira Service Management](https://www.atlassian.com/software/jira/service-management), [ServiceNow](https://www.servicenow.com/), [Zendesk](https://www.zendesk.com/), [HaloPSA](https://halopsa.com/), [Freshservice](https://www.freshworks.com/freshservice/), [Microsoft Graph `Mail.Send`](https://learn.microsoft.com/en-us/graph/api/user-sendmail), and [Google Workspace SMTP Relay](https://support.google.com/a/answer/2956491)

---

## 2. Service Contract YAML Reference (`monitored_service:` / `monitored_services:`)

Every declaration below is validated in `src/sla_punk/schema.py`. The **Wiring Status** column distinguishes:
- **Active (Wired End-to-End):** Directly drives probe scheduling, SLA violation detection, credit math, notifications, or Dashboard/Report views.
- **Active Metadata (Audit / Claim Pack):** Stored in the immutable breach-time contract snapshot (`contract_snapshot.yaml` / `contract_sha256`) and rendered in Help Desk / CBO claim packages, `VERIFY.md`, and Incident views.
- **Reserved / Roadmap Declaration:** Validated and preserved in contract snapshots today with a defined operational purpose for custom billing cycles or external ticketing integrations.

### 2.1 Top-Level `MonitoredServiceContract` Fields
| YAML Field | Type / Default | Wiring Status | Runtime Wiring & Purpose |
|---|---|---|---|
| `name` | `str` (required) | **Active (Wired End-to-End)** | Display name across Dashboard, CLI (`validate`, `schedule preview`, `probe run`), Help Desk/CBO emails, Monthly CBO Report, and `VERIFY.md`. |
| `service_category` | `ServiceCategory` (required) | **Active (Wired End-to-End)** | One of `isp_circuit`, `private_circuit`, `sso_identity`, `cloud_iaas`, `saas`, `web_app`, `api_provider`. Drives automatic Stage 1/Stage 2 probe selection when `lightweight_probes` is omitted and renders category badges on the Dashboard. |
| `provider` | `str` (required) | **Active (Wired End-to-End)** | Carrier or vendor legal/brand name; populates Dashboard, Prometheus `provider` label, NOC escalation drafts, CBO reports, and `VERIFY.md`. |
| `sla_tier_mode` | `SlaTierMode` (`contractual`) | **Active (Wired End-to-End)** | `contractual`, `best_effort`, or `umbrella_template`. Suppresses credit claims and CBO alerts on `best_effort` coax/residential lines; auto-switches incomplete multi-SKU master SLA pastes to `umbrella_template` drafts. |
| `service_identifier` | `str` (`""` -> `DRAFT-*`) | **Active (Wired End-to-End)** | Primary key joining `monitored_services`, `probe_metrics`, `incidents`, and `probe_hourly_rollups`. Represents the Circuit ID, Tenant GUID, or API Org ID. |
| `account_number` | `str \| null` (`null`) | **Active Metadata (Audit / Claim Pack)** | Included on Incident Detail headers, Help Desk & CBO breach emails, pre-filled NOC trouble-ticket drafts, and `VERIFY.md` inside Arbitration ZIP exports. |
| `billing` | `BillingConfig` | **Active (Section)** | Commercial MRC, currency, and billing-period parameters (Section 2.2). |
| `probe_config` | `ProbeConfig` | **Active (Section)** | Target endpoint, NIC binding, local canary, interval, and Stage 1/2/heavy tool lists (Section 2.3). |
| `sla_targets` | `SlaTargets` | **Active (Section)** | Contractual uptime, latency, loss, jitter, throughput, HTTP error-rate, and minimum outage thresholds (Section 2.5). |
| `credit_rules` | `CreditRules` | **Active (Section)** | Ticket-clock rules, credit units, business-day notice deadlines, mandatory evidence checklists, and credit tiers (Section 2.6). |
| `internal_contacts` | `InternalContacts` | **Active (Section)** | Internal Help Desk, Network Engineering, and Business Office (CBO) routing addresses (Section 2.8). |
| `external_contacts` | `ExternalContacts` | **Active (Section)** | Carrier NOC, CSP reseller, support portals, billing dispute, and account rep contacts (Section 2.9). |

### 2.2 `billing` (`BillingConfig`)
| YAML Field | Type / Default | Wiring Status | Runtime Wiring & Purpose |
|---|---|---|---|
| `period_type` | `BillingPeriodType` (`calendar_month`) | **Active (Wired End-to-End)** | Evaluates `calendar_month` vs. `rolling_30d_prior_to_incident` (`43,200`-minute rolling PAYG denominator used by metered Azure and 21Vianet contracts) in `generate_monthly_cbo_report()`. |
| `monthly_recurring_charge` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Multiplied against matched `pct_mrc` credit tiers (capped at `monthly_credit_cap_pct`) in `estimate_service_credit()`, Dashboard exposure cards, CBO emails, and Monthly CBO CSV/PDF reports. |
| `currency` | `str` (`"USD"`) | **Active (Wired End-to-End)** | Returned in `CreditEstimate.credit_unit`, rendered in breach notifications, and bucketed into separate per-currency subtotals (`MonthlyCboReport.totals_by_currency`) so non-USD contracts (`CNY`, `EUR`, `GBP`) are never summed blindly into USD totals. |
| `billing_cycle_anchor_day` | `int \| null` (`1`, `1..28`) | **Active (Wired End-to-End)** | Shifts the service's fiscal reporting window `[YYYY-MM-anchor, next_month-anchor)` in `generate_monthly_cbo_report()` for non-1st invoice cycles. |

### 2.3 `probe_config` (`ProbeConfig`)
| YAML Field | Type / Default | Wiring Status | Runtime Wiring & Purpose |
|---|---|---|---|
| `source_binding` | `str \| null` (`null`) | **Active (Wired End-to-End)** | Interface name (e.g., `eth1`) or local source IP. Keys `NicProbeLockRegistry` and `compute_staggered_offsets()` so probes sharing one NIC never collide; passed to `ping -I`, `mtr -a/-I`, TCP `local_addr` (when IP), and `iperf3 -B` (when IP). *(Note: OS-level policy routing or `network_mode: host` is recommended for binding L7 HTTP/DNS/TLS probes to specific physical WAN uplinks.)* |
| `local_gateway_canary` | `str \| null` (`null`) | **Active (Wired End-to-End)** | Next-hop LAN/CPE gateway IP probed via `icmp` during Stage 2 Gate A (`AutomaticSlaMonitor.run_service_cycle`). If unreachable, tags the event `local_fault_suspected` and suppresses false external carrier SLA breach claims. |
| `target` | `str \| null` (`null`) | **Active (Wired End-to-End)** | Destination IP, `host:port`, or HTTPS URL. Determines `is_probe_ready`; when `null`, the contract stays in `DRAFT` mode on the Dashboard until an endpoint is supplied. |
| `recommended_interval_sec` | `int` (`300`, `>=10`) | **Active (Wired End-to-End)** | Seconds between Stage 1 routine checks in `compute_staggered_offsets()` and `AutomaticSlaMonitor._loop` (e.g., `180`s for `99.999%`/`100%`, `300`s for `99.99%`, `600`s for `99.9%`, `900`s for `99.0%`/`best_effort`). |
| `breach_consecutive_failures` | `int` (`3`, `>=1`) | **Active (Wired End-to-End)** | Number of consecutive failed/degraded cycles required by `IncidentTracker` before opening a formal Incident and dispatching alerts. |
| `lightweight_probes` | `list[str]` (`["icmp","tcp","mtr"]`) | **Active (Wired End-to-End)** | Split automatically by `select_routine_and_escalation_probes()` into Stage 1 routine checks (`icmp`, `tcp`, `udp_dataplane`, `http_endpoint`, `dns_check`, `tls_check`) and Stage 2 on-anomaly arbitration proof (`mtr`, `ecmp_trace`, `status_page_feed`). All entries also run in `sla-punk probe run`. |
| `heavy_probes` | `list[str]` (`[]`) | **Active (Wired End-to-End)** | Bandwidth/jitter/latency probes (`iperf3`, `ethr`) scheduled at `max(interval * 4, 900)` seconds, serialized per NIC via `NicProbeLockRegistry`, executed automatically by `AutomaticSlaMonitor.run_heavy_probe_cycle()` and on demand via `sla-punk probe run --include-heavy`. |
| `http_config` | `HttpProbeConfig \| null` (`null`) | **Active (Section)** | L7 HTTP/API method, status code, response-time ceiling, body assertion, header capture, and vendor status feed settings (Section 2.4). |

### 2.4 `probe_config.http_config` (`HttpProbeConfig`)
| YAML Field | Type / Default | Wiring Status | Runtime Wiring & Purpose |
|---|---|---|---|
| `method` | `str` (`"GET"`) | **Active (Wired End-to-End)** | HTTP verb executed by `HttpApiEndpointProbe` (`GET`, `HEAD`, `POST`, etc.) and recorded in `ProbeResult.executed_command`. |
| `expected_status_codes` | `list[int]` (`[200]`) | **Active (Wired End-to-End)** | Allowed HTTP status codes (including `401`/`403` for unauthenticated reachability checks on gated API endpoints). Any other status marks the probe failed. |
| `max_response_time_ms` | `int \| null` (`null`) | **Active (Wired End-to-End)** | Contractual L7 HTTP response-time ceiling (milliseconds). Evaluated in `evaluate_probe_against_sla_targets()`, marking slow HTTP `200` responses `DEGRADED` on the Dashboard and triggering Stage 2 escalation after `breach_consecutive_failures`. Also extends the HTTP client timeout ceiling so slow responses are measured accurately rather than aborted prematurely. |
| `expected_body_substring` | `str \| null` (`null`) | **Active (Wired End-to-End)** | Substring asserted against the HTTP response body in `HttpApiEndpointProbe` to catch soft-200 error pages. |
| `capture_response_headers` | `list[str]` (`["x-request-id"]`) | **Active (Wired End-to-End)** | Case-insensitive vendor trace headers (e.g., `cf-ray`, `x-served-by`, `x-amz-cf-id`, `x-ms-request-id`, `twilio-request-id`) captured on every probe and frozen into `arbitration_evidence` logs. |
| `status_page_feed_url` | `str \| null` (`null`) | **Active (Wired End-to-End)** | Vendor RSS, Atom, or Statuspage JSON URL. Automatically registers `status_page_feed` as a Stage 2 escalation probe to correlate local failures with active `vendor_incident_id` declarations. |

### 2.5 `sla_targets` (`SlaTargets`)
| YAML Field | Type / Default | Wiring Status | Runtime Wiring & Purpose |
|---|---|---|---|
| `availability_pct` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Contractual availability target (e.g., `99.999`, `99.99`, `99.9`). Displayed in Monthly CBO Compliance Reports (`Target %` vs. `Measured Uptime %`) and used by `derive_interval_from_sla()`. |
| `max_latency_ms` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Round-trip latency ceiling (ms) evaluated on every probe in `evaluate_probe_against_sla_targets()`; violations render `DEGRADED` on the Dashboard and open SLA degradation incidents. |
| `max_packet_loss_pct` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Packet-loss ceiling (`0.0..100.0%`) evaluated in `evaluate_probe_against_sla_targets()`. |
| `max_jitter_ms` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Inter-packet jitter ceiling (ms) from `ping` `mdev`, `mtr` `StDev`, or UDP `iperf3`, evaluated in `evaluate_probe_against_sla_targets()`. |
| `min_throughput_mbps` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Minimum bandwidth floor (Mbps) measured by `iperf3` (`run_heavy_probe_cycle`), evaluated in `evaluate_probe_against_sla_targets()` and displayed in Dashboard telemetry summaries. |
| `max_http_error_rate_pct` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Maximum rolling HTTP error percentage evaluated across recent `http_endpoint` samples by `evaluate_rolling_http_error_rate()` in both `AutomaticSlaMonitor` and the Dashboard (`DEGRADED` badge). |
| `min_continuous_outage_minutes` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Minimum continuous outage floor before an event counts as claimable downtime (e.g., Twilio `5.0` min, Zayo `1.0` min, ExpressRoute `0.5` min). Enforced in `estimate_service_credit()` and `generate_monthly_cbo_report()` (shorter blips are bucketed into `excluded_downtime_minutes`). |
| `mttr_hours` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Contractual Mean Time To Repair guarantee (e.g., `4.0` hours for fiber cuts on AT&T ADI, Spectrum DFI, Verizon IDS, Lumen, and Zayo). Evaluated by `evaluate_mttr_breach()` and tallied in `MonthlyServiceReportRow.mttr_breach_count` / CSV exports. |

### 2.6 `credit_rules` (`CreditRules`)
| YAML Field | Type / Default | Wiring Status | Runtime Wiring & Purpose |
|---|---|---|---|
| `clock_starts_on` | `ClockStartsOn` (`outage_start`) | **Active (Wired End-to-End)** | `outage_start` vs. `ticket_open`. When set to `ticket_open` (e.g., Comcast EDI, AT&T ADI, Spectrum DFI, Cogent), triggers the red `ACTION REQUIRED IMMEDIATELY` banner on the Dashboard, Incident Detail, and Help Desk email plus 30-minute nag reminders until `carrier_ticket_number` is logged (recording `ticket_opened_at_utc`). |
| `credit_issuance` | `CreditIssuance` (`manual_claim`) | **Active (Wired End-to-End)** | `manual_claim` vs. `automatic_verify`. Switches CBO instructions between filing a formal credit claim vs. auditing the next invoice, and suppresses manual claim-filing deadline reminders when set to `automatic_verify`. |
| `credit_unit` | `CreditUnit` (`pct_mrc`) | **Active (Wired End-to-End)** | `pct_mrc`, `service_days` (e.g., Google Workspace), or `pct_mrc_or_service_days` (vendor-discretionary fee credit or subscription extension, e.g., 21Vianet Online Services). Drives `estimate_service_credit()` and notification/report labels. |
| `claim_deadline_anchor` | `ClaimDeadlineAnchor` (`incident_end`) | **Active (Wired End-to-End)** | `incident_end` (adds `claim_window_days`) vs. `end_of_following_month` (used by Microsoft 365, Dynamics 365, Power Platform, and Intune). Evaluated in `compute_claim_deadlines()`. |
| `ticket_open_deadline_hours` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Maximum hours permitted to open a vendor trouble ticket (`compute_claim_deadlines()` -> Help Desk checklist Item #1). |
| `initial_notice_business_days` | `int \| null` (`null`) | **Active (Wired End-to-End)** | Business-day notice window skipping weekends and US federal holidays (`compute_claim_deadlines()`, e.g., 5 business days for Cloudflare Enterprise & Okta). Displayed in Help Desk & CBO breach packages. |
| `claim_window_days` | `int \| null` (`30`) | **Active (Wired End-to-End)** | Calendar days from `incident_end` before formal credit forfeiture (`compute_claim_deadlines()` and `168h`/`72h`/`24h` countdown reminders in `evaluate_due_reminders()`). |
| `monthly_credit_cap_pct` | `float` (`100.0`, `0..100`) | **Active (Wired End-to-End)** | Caps maximum monthly percentage credit payout in `estimate_service_credit()` (e.g., `50%` on Comcast EDI and Fastly). |
| `required_claim_fields` | `list[str]` (`[]`) | **Active (Wired End-to-End)** | Mandatory vendor claim items (such as 21Vianet's 5-part rejection checklist) rendered directly inside Help Desk emails and the Incident Detail page. |
| `credit_tiers` | `list[CreditTier]` (`[]`) | **Active (Wired End-to-End)** | Sliding-scale credit schedule evaluated by `estimate_service_credit()` (Section 2.7). Required when `sla_tier_mode: contractual` and target/ID are populated. |
| `chronic_outage_rule` | `ChronicOutageRule \| null` (`null`) | **Active (Wired End-to-End)** | Evaluates Chronic Outage right-of-termination thresholds (`rolling_window_days`, `max_qualifying_incidents`, `cumulative_downtime_hours_trigger`, `single_outage_hours_trigger`) via `evaluate_chronic_outage_exit_eligibility()` and raises `CHRONIC BREACH — ETF-FREE EXIT ELIGIBLE` banners on the Dashboard. |

### 2.7 `credit_rules.credit_tiers[]` (`CreditTier`)
| YAML Field | Type / Default | Wiring Status | Runtime Wiring & Purpose |
|---|---|---|---|
| `downtime_min` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Minimum cumulative/incident downtime in minutes to qualify for this tier (`estimate_service_credit()`). |
| `downtime_max` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Optional upper bound in minutes for bounded duration brackets. |
| `uptime_below_pct` | `float \| null` (`null`) | **Active (Wired End-to-End)** | Monthly availability threshold (e.g., `99.9`, `99.0`, `95.0`) below which this tier triggers (`monthly_uptime_pct < uptime_below_pct`). |
| `credit_value` | `float` (required, `>0`) | **Active (Wired End-to-End)** | Percentage of MRC (when `pct_mrc` / `pct_mrc_or_service_days`) or number of service days (when `service_days`) awarded when matched. |

### 2.8 `internal_contacts` (`InternalContacts`)
| YAML Field | Type / Default | Wiring Status | Runtime Wiring & Purpose |
|---|---|---|---|
| `helpdesk_email` | `str` (`"helpdesk@example.org"`) | **Active (Wired End-to-End)** | Primary recipient of `internal_helpdesk` breach alerts, `ticket_open_clock_nag` reminders, and fallback claim reminders when `business_office_email` is unset. |
| `neteng_email` | `str \| null` (`null`) | **Active (Wired End-to-End)** | Copied on `internal_helpdesk` breach alerts with attached raw probe/MTR diagnostic evidence. |
| `business_office_email` | `str \| null` (`null`) | **Active (Wired End-to-End)** | Receives dedicated `internal_cbo` financial credit-exposure alerts and `168h`/`72h`/`24h` claim-window expiration reminders. |

### 2.9 `external_contacts` (`ExternalContacts`)
| YAML Field | Type / Default | Wiring Status | Runtime Wiring & Purpose |
|---|---|---|---|
| `noc_email` | `str \| null` (`null`) | **Active (Wired End-to-End)** | Carrier NOC email displayed in Help Desk escalation instructions and targeted when `direct_notify_external=True`. |
| `noc_phone` | `str \| null` (`null`) | **Active (Wired End-to-End)** | Carrier NOC 24x7 phone number rendered in Help Desk escalation checklists and Incident Detail previews. |
| `support_portal_url` | `str \| null` (`null`) | **Active Metadata (Audit / Claim Pack)** | Direct clickable link to the vendor's trouble-ticket / SLA claim portal rendered in Help Desk breach emails and Incident Detail views. |
| `additional_support_portals` | `dict[str, str]` (`{}`) | **Active Metadata (Audit / Claim Pack)** | Product-specific claim portals on multi-service contracts (e.g., separate Azure, M365, and Dynamics LCS portals), rendered as labeled links on Incident Detail and Help Desk packages. |
| `reseller_csp_email` | `str \| null` (`null`) | **Active (Wired End-to-End)** | Cloud Solution Provider (CSP) or value-added reseller support desk; takes precedence as `vendor_channel` when licenses are purchased indirectly. |
| `billing_dispute_email` | `str \| null` (`null`) | **Active Metadata (Audit / Claim Pack)** | Carrier/vendor billing-dispute desk address rendered in Help Desk & Incident Detail escalation metadata and preserved in `contract_snapshot.yaml`. |
| `account_rep_email` | `str \| null` (`null`) | **Active Metadata (Audit / Claim Pack)** | Vendor account manager address rendered in Incident Detail escalation metadata for executive dispute escalation. |

---

## 3. Daemon System Configuration Reference (`config/sla-punk.default.yaml` & `SystemConfig`)

Loaded via `resolve_system_config()` (`src/sla_punk/schema.py`), which merges `config/sla-punk.default.yaml` with optional local overrides in `config/sla-punk.local.yaml`.

### 3.1 `app` (`AppSettings`)
| YAML Key | Default | Wiring Status | Purpose |
|---|---|---|---|
| `app.name` | `"SLA PUNK"` | **Active Metadata** | Application title metadata (`SystemConfig.app.name`). |
| `app.webui_theme` | `"office"` | **Active Metadata** | Selects the clean corporate `"office"` operational portal styling (contrasting with the 80s/90s Punk Zine README & GitHub Pages). |
| `app.host` | `"0.0.0.0"` | **Active Metadata** | Default bind interface for `sla-punk daemon start` (overridable via `--host`). |
| `app.port` | `8080` | **Active Metadata** | Default HTTP listen port for `sla-punk daemon start` (overridable via `--port`). |
| `app.storage_timezone` | `"UTC"` | **Active (Enforced)** | All database timestamps, SHA-256 evidence chains, and exported logs are stored strictly in RFC 3339 UTC to avoid DST ambiguity during arbitration. |
| `app.display_timezone` | `"America/Los_Angeles"` | **Active (Wired End-to-End)** | Renders local operator timezone alongside canonical RFC 3339 UTC timestamps on `/services/{service_id}` via `format_utc_with_display_tz()`. |

### 3.2 `security` (`SecuritySettings` & `BreakGlassSettings`)
| YAML Key | Default | Wiring Status | Purpose |
|---|---|---|---|
| `security.encrypt_secrets_at_rest` | `true` | **Active (Enforced)** | Encrypts OIDC client secrets, Microsoft Graph secrets, and SMTP passwords at rest via Fernet (`AES-128-CBC` + `HMAC-SHA256`). |
| `security.master_key_env` | `"SLA_PUNK_MASTER_KEY"` | **Active (Wired End-to-End)** | Environment variable name read by `create_app()` to load the 32-byte URL-safe base64 Fernet master key (`sla-punk init-key`). |
| `security.break_glass_admin` | `BreakGlassSettings` | **Active (Section)** | Offline local admin configuration guaranteeing portal access during total WAN or IdP outages. |
| `break_glass_admin.enabled` | `true` | **Active (Enforced)** | Exposes `/auth/break-glass` local `scrypt` (`RFC 7914`) authentication whenever `password_hash_env` is configured. |
| `break_glass_admin.username_env` | `"SLA_PUNK_BREAKGLASS_USER"` | **Active (Wired End-to-End)** | Environment variable name read by `create_app()` for the break-glass admin username. |
| `break_glass_admin.password_hash_env` | `"SLA_PUNK_BREAKGLASS_PASSWORD_HASH"` | **Active (Wired End-to-End)** | Environment variable name read by `create_app()` for the `scrypt$16384$8$1$...` password hash. |
| `break_glass_admin.require_password_rotation_on_first_boot` | `true` | **Active (Wired End-to-End)** | Displays an inline Break-Glass password rotation bar on first Break-Glass sign-in and stores the rotated `scrypt` hash in `break_glass_overrides` (`POST /admin/security/rotate-break-glass`). |

### 3.3 `sso` (`SsoSettings`, `AutoMonitorSsoSlaSettings`, `RoleMappingSettings`)
| YAML Key | Default | Wiring Status | Purpose |
|---|---|---|---|
| `sso.enabled` | `false` | **Active Metadata** | Declarative SSO state indicator (runtime enforcement is controlled via `sla-punk daemon start --enforce-auth` or `SLA_PUNK_ENFORCE_AUTH=1`, with IdP connectors stored encrypted in `sso_connectors`). |
| `sso.active_providers` | `[]` | **Active Metadata** | Lists enabled OIDC providers (`microsoft_entra_id`, `google_workspace`, `okta`). |
| `sso.auto_monitor_sso_sla` | `AutoMonitorSsoSlaSettings` | **Active (Section)** | Controls automatic provisioning of an SLA contract for the organization's own SSO provider during setup. |
| `auto_monitor_sso_sla.enabled_on_setup` | `true` | **Active Metadata** | Default checked state for *Auto-Monitor SSO Provider SLA* in `/admin/sso-setup` and `sla-punk setup-sso`. |
| `auto_monitor_sso_sla.prompt_admin_for_mrc` | `true` | **Active Metadata** | Prompts administrator for monthly identity licensing spend (`--mrc`) so SLA credit tiers compute dollar recovery. |
| `auto_monitor_sso_sla.probe_endpoints` | `["oidc_discovery", "jwks_uri", "token_health", "vendor_status_feed"]` | **Active (Wired End-to-End)** | Auto-provisions `oidc_deep_health` (`/.well-known/openid-configuration` -> `jwks_uri` key-set validation + synthetic `token_endpoint` reachability) and `vendor_status_feed` during SSO setup. |
| `sso.role_mapping` | `RoleMappingSettings` | **Active (Wired End-to-End)** | Maps OIDC `groups` / `roles` JWT claims to RBAC roles (`neteng`, `helpdesk`, `cbo`). |
| `role_mapping.default_role` | `"helpdesk"` | **Active (Wired End-to-End)** | Fallback `UserRole` passed into `exchange_oidc_code_and_map_role()` in `webapp.py` when no group claim matches. |
| `role_mapping.group_claims` | `{neteng:[...], helpdesk:[...], cbo:[...]}` | **Active (Wired End-to-End)** | Group-to-role dictionary passed from `SystemConfig` into `exchange_oidc_code_and_map_role()` during OIDC login callbacks. |

### 3.4 `scheduler` (`SchedulerSettings` & `LocalCanarySettings`)
| YAML Key | Default | Wiring Status | Purpose |
|---|---|---|---|
| `scheduler.auto_stagger_offsets` | `true` | **Active (Enforced)** | Staggers probe start offsets across contracts sharing the same `source_binding` NIC (`compute_staggered_offsets()`). |
| `scheduler.min_same_interface_gap_sec` | `15` | **Active (Wired End-to-End)** | Quiet gap (seconds) inserted between consecutive probe slots on the same NIC in `AutomaticSlaMonitor`, Dashboard, and `sla-punk schedule preview`. |
| `scheduler.exclusive_heavy_probe_lock` | `true` | **Active (Enforced)** | Serializes `iperf3` and latency probes per NIC via `NicProbeLockRegistry` so bandwidth tests never induce artificial RTT spikes. |
| `scheduler.heartbeat_interval_sec` | `30` | **Active Metadata** | Target daemon liveness cadence for detecting host power/reboot gaps (`probe_offline_gap`). |
| `scheduler.local_canary` | `LocalCanarySettings` | **Active (Section)** | Local LAN/CPE gateway disambiguation settings. |
| `local_canary.enabled` | `true` | **Active (Enforced)** | Runs Stage 2 Gate A ICMP canary check whenever `probe_config.local_gateway_canary` is set on a contract. |
| `local_canary.auto_detect_default_gateway` | `true` | **Active (Wired End-to-End)** | Parses Linux `/proc/net/route` (`detect_linux_default_gateway()`) per-NIC when `probe_config.local_gateway_canary` is omitted, degrading safely when raw ICMP sockets are unprivileged. |
| `scheduler.default_intervals_by_sla_pct` | `{"100.0":180, ...}` | **Active Reference Table** | Documents the standard SLA-percentage-to-interval mapping implemented in `derive_interval_from_sla()`. |

### 3.5 `incident_engine` (`IncidentEngineSettings` & `BusinessCalendarSettings`)
| YAML Key | Default | Wiring Status | Purpose |
|---|---|---|---|
| `incident_engine.breach_consecutive_failures_default` | `3` | **Active Default** | Default consecutive failure threshold mirrored by `ProbeConfig.breach_consecutive_failures`. |
| `incident_engine.recovery_consecutive_healthy_probes` | `3` | **Active (Wired End-to-End)** | Passed from `SystemConfig` into `AutomaticSlaMonitor` -> `IncidentTracker` to require N clean ticks before closing an Incident. |
| `incident_engine.merge_flapping_window_sec` | `900` | **Active (Wired End-to-End)** | Passed from `SystemConfig` into `AutomaticSlaMonitor` -> `IncidentTracker` to merge flapping up/down events within 15 minutes into one Incident. |
| `incident_engine.business_calendar` | `BusinessCalendarSettings` | **Active Reference** | Workday calendar configuration for `initial_notice_business_days` calculations. |
| `business_calendar.workdays` | `["MON".."FRI"]` | **Active Reference** | Monday–Friday business-day schedule enforced in `_add_business_days()`. |
| `business_calendar.country_holidays` | `"US"` | **Active Reference** | US federal holiday calendar applied when computing business-day notice deadlines. |

### 3.6 `evidence_and_retention` (`EvidenceRetentionSettings`) & `notifications`
| YAML Key | Default | Wiring Status | Purpose |
|---|---|---|---|
| `evidence_and_retention.hash_chain_algorithm` | `"sha256"` | **Active (Enforced)** | Cryptographic digest algorithm linking `GENESIS_HASH` -> `payload_sha256` -> `chain_sha256` and `sha256sums.txt`. |
| `evidence_and_retention.record_ntp_clock_offset` | `true` | **Active (Enforced)** | Queries `chronyc -c tracking` / `timedatectl` via `read_local_ntp_status()` on every frozen evidence bundle. |
| `evidence_and_retention.max_warn_ntp_offset_ms` | `250` | **Active (Wired End-to-End)** | Passed from `SystemConfig` into `AutomaticSlaMonitor` and `webapp.py`; logs an explicit NTP drift warning if `abs(offset_ms)` exceeds this ceiling. |
| `evidence_and_retention.raw_healthy_metrics_retention_days` | `90` | **Active Parameter** | Default retention window passed to `prune_and_rollup_raw_metrics()` (`reporting.py`) when compacting old `probe_metrics` rows into `probe_hourly_rollups`. |
| `evidence_and_retention.hourly_rollup_retention_days` | `730` | **Reserved / Roadmap Declaration** | 2-year target retention policy for aggregated `probe_hourly_rollups` trend buckets. |
| `evidence_and_retention.arbitration_bundles_retention_years` | `7` | **Active Policy (Enforced Append-Only)** | `arbitration_evidence` and `incident_audit_log` are protected by SQL `BEFORE UPDATE` and `BEFORE DELETE` triggers so 7-year statute-of-limitations / audit evidence is never pruned by metric retention jobs or contract deletions. |
| `notifications` | `dict` (M365 / Google / reminders) | **Active Reference / UI Managed** | Bootstrap defaults for mail transports; live encrypted credentials and active transport selection (`m365_graph` or `google_workspace_relay`) are managed via `/admin/email-setup` and persisted in `mail_relay_settings`. |
