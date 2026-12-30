# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit & local-socket tests for Phase 1.5 (+ HTTP API header capture): Probe Parsers & Runners."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from sla_punk.probes import (
    HttpApiEndpointProbe,
    IcmpPingProbe,
    MtrPathProbe,
    TcpConnectProbe,
    build_iperf3_command,
    build_ping_command,
    get_probe_plugin,
    parse_mtr_json_output,
    parse_ping_output,
)

SAMPLE_PING_OK = """\
PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.
64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=11.4 ms
64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=12.0 ms
64 bytes from 1.1.1.1: icmp_seq=3 ttl=57 time=11.7 ms
64 bytes from 1.1.1.1: icmp_seq=4 ttl=57 time=12.5 ms

--- 1.1.1.1 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3005ms
rtt min/avg/max/mdev = 11.412/11.905/12.510/0.402 ms
"""

SAMPLE_PING_LOSS_100 = """\
PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.

--- 192.0.2.1 ping statistics ---
4 packets transmitted, 0 received, 100% packet loss, time 3060ms
"""

SAMPLE_MTR_JSON = json.dumps(
    {
        "report": {
            "mtr": {"src": "probe-host", "dst": "1.1.1.1", "tests": 5},
            "hubs": [
                {"count": 1, "host": "192.168.1.1", "Loss%": 0.0, "Avg": 0.85, "StDev": 0.12},
                {"count": 2, "host": "96.120.0.1", "Loss%": 0.0, "Avg": 9.40, "StDev": 0.95},
                {"count": 3, "host": "1.1.1.1", "Loss%": 20.0, "Avg": 14.25, "StDev": 2.10},
            ],
        }
    }
)


def test_parse_ping_output_healthy() -> None:
    parsed = parse_ping_output(SAMPLE_PING_OK)
    assert parsed.succeeded is True
    assert parsed.packet_loss_pct == 0.0
    assert parsed.latency_ms == pytest.approx(11.905)
    assert parsed.jitter_ms == pytest.approx(0.402)


def test_parse_ping_output_100_pct_loss() -> None:
    parsed = parse_ping_output(SAMPLE_PING_LOSS_100)
    assert parsed.succeeded is False
    assert parsed.packet_loss_pct == 100.0
    assert parsed.latency_ms is None


def test_build_ping_command_binds_interface_and_blocks_option_injection() -> None:
    cmd = build_ping_command("1.1.1.1", source_binding="eth1", count=4, timeout_sec=2)
    assert "-I" in cmd
    assert "eth1" in cmd
    assert cmd[-1] == "1.1.1.1"

    with pytest.raises(ValueError, match="Invalid probe target"):
        build_ping_command("-f", source_binding="eth1")


def test_parse_mtr_json_output_extracts_final_hop_metrics() -> None:
    result = parse_mtr_json_output(SAMPLE_MTR_JSON)
    assert result.succeeded is True
    assert result.packet_loss_pct == pytest.approx(20.0)
    assert result.latency_ms == pytest.approx(14.25)
    assert result.jitter_ms == pytest.approx(2.10)
    assert len(result.hops) == 3


async def test_tcp_connect_probe_against_local_ephemeral_listener() -> None:
    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    probe = TcpConnectProbe()
    try:
        ok_res = await probe.execute(f"127.0.0.1:{port}", timeout_sec=1.0)
        assert ok_res.succeeded is True
        assert ok_res.latency_ms is not None and ok_res.latency_ms >= 0.0
    finally:
        server.close()
        await server.wait_closed()

    closed_res = await probe.execute(f"127.0.0.1:{port}", timeout_sec=0.5)
    assert closed_res.succeeded is False


async def test_http_api_endpoint_probe_captures_request_id_headers_on_5xx() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(
                503,
                headers={"X-Request-Id": "req_abc123", "CF-RAY": "8f99aa11-SEA"},
                text="Service Unavailable",
            )
        return httpx.Response(
            200,
            headers={"x-ms-request-id": "entra-guid-999"},
            text='{"issuer":"https://login.microsoftonline.com"}',
        )

    transport = httpx.MockTransport(handler)
    probe = HttpApiEndpointProbe(transport=transport)

    fail_res = await probe.execute(
        "https://api.openai.com/v1/models",
        expected_status_codes=[200, 401],
        capture_response_headers=["x-request-id", "cf-ray"],
    )
    assert fail_res.succeeded is False
    assert fail_res.http_status_code == 503
    assert fail_res.captured_headers == {"x-request-id": "req_abc123", "cf-ray": "8f99aa11-SEA"}

    ok_res = await probe.execute(
        "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration",
        expected_status_codes=[200],
        capture_response_headers=["x-ms-request-id"],
    )
    assert ok_res.succeeded is True
    assert ok_res.http_status_code == 200
    assert ok_res.captured_headers == {"x-ms-request-id": "entra-guid-999"}


def test_probe_plugin_registry_resolves_builtin_runners() -> None:
    assert isinstance(get_probe_plugin("icmp"), IcmpPingProbe)
    assert isinstance(get_probe_plugin("tcp"), TcpConnectProbe)
    assert isinstance(get_probe_plugin("mtr"), MtrPathProbe)
    assert isinstance(get_probe_plugin("http_endpoint"), HttpApiEndpointProbe)


def test_build_iperf3_command_supports_explicit_port_option() -> None:
    cmd = build_iperf3_command("198.51.100.10", port=5202, duration_sec=2, max_bitrate_mbps=0)
    assert "-p" in cmd
    assert cmd[cmd.index("-p") + 1] == "5202"
    assert "-b" not in cmd
