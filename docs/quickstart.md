# ⚡ SLA PUNK Quickstart & Operations Guide ⚡

> **License:** [GNU AGPLv3](https://www.gnu.org/licenses/agpl-3.0.en.html)

---

## 1. Local & Docker Quickstart

### Option A: Docker Compose ([Docker](https://www.docker.com/) + [PostgreSQL 19](https://www.postgresql.org/))
```bash
cp .env.example .env
# Generate an at-rest Fernet master key for OIDC & SMTP secrets:
sla-punk init-key
docker compose up -d
```

### Option B: Lightweight Single-Node Mode ([Python](https://www.python.org/) + SQLite)
```bash
PYTHONPATH=src python3 -m sla_punk.cli validate templates/providers
PYTHONPATH=src python3 -m sla_punk.cli daemon start --host 127.0.0.1 --port 8080
```

---

## 2. Configuring SSO & Automatic Identity SLA Monitoring

During initial setup (`/admin/sso-setup` or `sla-punk setup-sso`), SLA PUNK configures OIDC PKCE (`S256`) login for:
- **[Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc)** (auto-provisions **99.99%** Auth/Token SLA contract)
- **[Google Workspace / Cloud Identity](https://developers.google.com/identity/openid-connect/openid-connect)** (auto-provisions **99.9%** SLA contract with `3/7/15 service_days` credit tiers)
- **[Okta](https://developer.okta.com/docs/concepts/oauth-openid/)** (auto-provisions **99.99%** SLA contract with strict **5-business-day** notice tracking)

If your WAN circuit or SSO provider goes down, sign in at `/auth/login` using your offline **Break-Glass Local Admin** account.

---

## 3. Custom Probe Plugins (`plugins/` SDK)

Drop any `.py` file into `plugins/` defining a class with `name: str` and `async def execute(self, target: str, source_binding: str | None = None, **options) -> ProbeResult`:

```python
from datetime import UTC, datetime
from sla_punk.probes import ProbeResult

class CustomSipOptionsProbe:
    name = "sip_options"

    async def execute(self, target: str, source_binding: str | None = None, **options) -> ProbeResult:
        return ProbeResult(
            probe_type=self.name,
            timestamp_utc=datetime.now(UTC),
            succeeded=True,
            latency_ms=4.2,
            packet_loss_pct=0.0,
            raw_output=f"SIP 200 OK from {target}",
        )
```

---

## 4. Observability & Companion Integrations
- **Prometheus Metrics:** Scrape `GET /metrics` from [Prometheus](https://prometheus.io/) for `sla_punk_probe_success`, `sla_punk_probe_latency_ms`, `sla_punk_open_incidents_total`, and `sla_punk_approved_credit_usd_total`.
- **Webhooks:** Built-in formatters & retry backoff in `sla_punk.exporters` for [LibreNMS](https://www.librenms.org/), Slack, Microsoft Teams, and PagerDuty Events API v2.
- **Remote Bandwidth Target:** Deploy a dedicated [iPerf3](https://iperf.fr/) receiver on a remote MAN node or cloud VPS using `./scripts/deploy-iperf3-receiver.sh --port 5201 --mode docker`.
