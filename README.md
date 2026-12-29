# ⚡ SLA PUNK ⚡

> **"ONLY POSERS LEAVE SLA CREDITS ON THE TABLE."**  
> *80s/90s Punk Zine on the outside. Clean Corporate Help Desk & CBO Revenue Engine on the inside.*  
> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html)

**SLA PUNK** (`sla-punk`) is a self-hosted, Dockerized SLA compliance monitor and credit-recovery platform. Traditional NOC tools stop at *"circuit down."* **SLA PUNK** reads your carrier, cloud, SSO, website, and API contracts, runs staggered non-colliding probes, locks tamper-evident SHA-256 arbitration bundles, and drives the exact ticket & billing workflow across **Network Engineering**, **Help Desk**, and your **Business Office (CBO)**.

---

## What It Punches Back Against
- **ISP & Private Circuit Fine Print:** Flags carriers whose outage clock doesn't start until you open a NOC ticket (`clock_starts_on: ticket_open`), separates `best_effort` coax/residential lines from `contractual` DIA/MAN fiber, and rules out local power/CPE failures via `local_gateway_canary`.
- **SSO & Identity Outages:** Automatically offers to monitor your **Microsoft Entra ID** (99.99% SLA) or **Google Cloud Identity / Workspace** (99.9% SLA) connector right during initial SSO setup—with an offline **Break-Glass Local Admin** login so you aren't locked out when WAN or SSO goes dark.
- **Websites, CDNs & API Providers:** Built-in templates and HTTP/DNS/TLS/API status probes for **[Cloudflare](https://www.cloudflare.com/enterprise-sla/), [Fastly](https://www.fastly.com/security-and-compliance/service-level-agreement/), AWS, Azure, Google Cloud, M365, OpenAI Enterprise, Anthropic, Stripe, Twilio, Okta, and GitHub Enterprise**.
- **Arbitration Pushback & Chain of Custody:** Append-only SHA-256 hash-chained evidence bundles, immutable breach-time contract snapshots (`contract_sha256`), append-only claim lifecycle audit trails (`incident_audit_log`), and real host NTP clock-offset verification ([Chrony `chronyc`](https://chrony-project.org/) / [systemd `timedatectl`](https://www.freedesktop.org/software/systemd/man/latest/timedatectl.html)) so carriers cannot dismiss your `mtr`, `ping`, `iperf3`, or HTTP request-ID logs.

---

## Core Tech Stack & Companion Tools
- **Runtime & Web:** [Python 3.14+](https://www.python.org/), [FastAPI](https://fastapi.tiangolo.com/), [Pydantic v2](https://docs.pydantic.dev/), [HTMX](https://htmx.org/), and [Tailwind CSS](https://tailwindcss.com/)
- **Storage:** Built-in zero-dependency [SQLite](https://www.sqlite.org/) (with append-only SQL triggers) and [PostgreSQL 19](https://www.postgresql.org/) inside [Docker](https://www.docker.com/)
- **Network & Service Probes:** [iputils `ping`](https://github.com/iputils/iputils), TCP sockets, [MTR](https://www.bitwizard.nl/mtr/), [iPerf3](https://iperf.fr/), and [HTTPX](https://www.python-httpx.org/)
- **Identity & Mail Relays:** [Google Workspace OIDC](https://developers.google.com/identity/openid-connect/openid-connect) & [SMTP Relay](https://support.google.com/a/answer/2956491), [Microsoft Entra ID OIDC](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc) & [Microsoft Graph `Mail.Send`](https://learn.microsoft.com/en-us/graph/api/user-sendmail), and [Okta OIDC](https://developer.okta.com/docs/concepts/oauth-openid/)
- **Observability & Webhooks:** [Prometheus](https://prometheus.io/) (`/metrics`), [LibreNMS](https://www.librenms.org/), Slack, Microsoft Teams, and PagerDuty Events v2

---

## Repository Layout & Documentation
- `src/sla_punk/` — Production engine (`schema`, `probes`, `scheduler`, `monitor`, `incidents`, `evidence`, `storage`, `notifications`, `reporting`, `exporters`, `security`, `setup_wizard`, `webapp`, `cli`).
- `templates/providers/` — 31 pre-built YAML contract presets across **ISPs & Private Circuits**, **Cloud & SaaS**, **SSO & Identity**, and **Websites, CDNs & APIs**, plus `templates/BYO_LLM_PROMPT.md` and `templates/BYO_LLM_TEST_PLAN_PROMPT.md`.
- `config/sla-punk.default.yaml` — Default daemon, break-glass auth, OIDC group-to-RBAC mapping, staggered scheduler, flapping engine, NTP drift warning, and retention configuration.
- `man/sla-punk.1` — Unix `man(1)` manual page (`man -l man/sla-punk.1`), validated with [Groff](https://www.gnu.org/software/groff/).
- `docs/yaml-wiring-and-reference.md` — End-to-end `Test -> Contract -> Dashboard` Mermaid architecture and complete field-by-field YAML reference.
- `docs/legal-evidence-and-litigation-log.md` — Verified U.S. federal/state case-law dossier (*In re Vee Vinhnee*, *Lorraine v. Markel*, *U.S. v. Washington*, *Lizarraga-Tirado*, *Sommer v. Federal Signal*, FRE 902(13)/(14)), adversarial cross-examination vulnerability audit (`62%` baseline -> `90%+` hardening path), active Litigation Hold Register, 11-step foundation checklist, and draft `28 U.S.C. § 1746` custodian certification.
- `docs/release-checklist.md`, `CHANGELOG.md` & `BACKLOG.md` — Pre-release legal/OPSEC/CI verification checklist, [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) history (`v0.2.0`), prioritized `v0.3.0`–`v1.0.0` + forensic hardening backlog (`BKL-01`..`BKL-17`), and [GitHub Actions](https://docs.github.com/en/actions) notes (`.github/workflows/ci.yml`, `pages.yml` & `release.yml`).
- `tests/` — 150+ [pytest](https://docs.pytest.org/) unit, integration, security, E2E, legal chain-of-custody, and verbatim contract traceability tests (`tests/contract_plans/TRACEABILITY.md`).

---

## Evidentiary & Legal Notice
> NOTICE: SLA PUNK records automated operational network/service telemetry and computes estimated contractual SLA credits from user-supplied parameters. Output constitutes technical diagnostic evidence and operational accounting estimates — not formal legal advice. Verify executed Master Service Agreements (MSAs) and consult qualified legal counsel prior to formal arbitration or fee disputes.
