# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit & integration tests for Phase 4.1: DNS, TLS, Status-Feed Probes & Dynamic `plugins/` SDK."""

from __future__ import annotations

import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from sla_punk.probes import (
    DnsCheckProbe,
    StatusPageFeedProbe,
    TlsCheckProbe,
    evaluate_tls_cert_expiry,
    get_probe_plugin,
    load_custom_plugins_from_dir,
)

SAMPLE_ATOM_OUTAGE_FEED = """\
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>OpenAI Status</title>
  <entry>
    <id>tag:status.openai.com,2026:Incident/INC-OAI-9988</id>
    <title>Elevated 5xx error rates on /v1/chat/completions</title>
    <updated>2026-12-27T18:45:00Z</updated>
    <content type="html">Investigating elevated error rates across US regions.</content>
  </entry>
</feed>
"""

SAMPLE_ATOM_RESOLVED_FEED = """\
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Cloudflare Status</title>
  <entry>
    <id>tag:cloudflarestatus.com,2026:Incident/CF-1122</id>
    <title>Scheduled Maintenance Completed</title>
    <updated>2026-12-20T05:00:00Z</updated>
    <content type="html">Resolved - This scheduled maintenance has been completed.</content>
  </entry>
</feed>
"""


async def test_dns_check_probe_handles_resolution_and_nxdomain() -> None:
    async def ok_resolver(host: str) -> list[str]:
        return ["104.18.2.1", "104.18.3.1"]

    async def nxdomain_resolver(host: str) -> list[str]:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    ok_res = await DnsCheckProbe(resolver=ok_resolver).execute("https://api.openai.com/v1/models")
    assert ok_res.succeeded is True
    assert ok_res.latency_ms is not None
    assert "104.18.2.1" in ok_res.raw_output

    fail_res = await DnsCheckProbe(resolver=nxdomain_resolver).execute("nonexistent.invalid")
    assert fail_res.succeeded is False
    assert fail_res.packet_loss_pct == 100.0


def test_tls_cert_expiry_evaluator_flags_expired_or_imminent_certs() -> None:
    now = datetime(2026, 12, 27, 19, 0, tzinfo=UTC)
    valid_not_after = (now + timedelta(days=60)).strftime("%b %d %H:%M:%S %Y GMT")
    expired_not_after = (now - timedelta(days=2)).strftime("%b %d %H:%M:%S %Y GMT")

    ok, days_left = evaluate_tls_cert_expiry(valid_not_after, now_utc=now, min_days_remaining=7)
    assert ok is True
    assert days_left >= 59

    ok_exp, days_exp = evaluate_tls_cert_expiry(expired_not_after, now_utc=now, min_days_remaining=7)
    assert ok_exp is False
    assert days_exp < 0

    assert isinstance(get_probe_plugin("tls_check"), TlsCheckProbe)


async def test_status_page_feed_probe_extracts_active_vendor_incident_id() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if "openai" in str(req.url):
            return httpx.Response(200, text=SAMPLE_ATOM_OUTAGE_FEED)
        return httpx.Response(200, text=SAMPLE_ATOM_RESOLVED_FEED)

    probe = StatusPageFeedProbe(transport=httpx.MockTransport(handler))

    outage_res = await probe.execute("https://status.openai.com/history.atom")
    assert outage_res.succeeded is False
    assert outage_res.vendor_incident_id == "tag:status.openai.com,2026:Incident/INC-OAI-9988"

    healthy_res = await probe.execute("https://www.cloudflarestatus.com/history.atom")
    assert healthy_res.succeeded is True
    assert healthy_res.vendor_incident_id is None


async def test_third_party_plugin_dropped_into_plugins_dir_loads_without_core_edits(
    tmp_path: Path,
) -> None:
    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()
    (plugins_dir / "bgp_peer_check.py").write_text(
        """\
from datetime import UTC, datetime
from sla_punk.probes import ProbeResult

class CustomBgpPeerProbe:
    name = "custom_bgp_peer"

    async def execute(self, target: str, source_binding: str | None = None, **options) -> ProbeResult:
        return ProbeResult(
            probe_type=self.name,
            timestamp_utc=datetime.now(UTC),
            succeeded=True,
            latency_ms=1.25,
            packet_loss_pct=0.0,
            raw_output=f"BGP peer {target} ESTABLISHED",
        )
""",
        encoding="utf-8",
    )

    loaded = load_custom_plugins_from_dir(plugins_dir)
    assert "custom_bgp_peer" in loaded

    plugin = get_probe_plugin("custom_bgp_peer", plugins_dir=plugins_dir)
    res = await plugin.execute("169.254.10.1")
    assert res.succeeded is True
    assert "ESTABLISHED" in res.raw_output
