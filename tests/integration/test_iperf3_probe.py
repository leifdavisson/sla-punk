# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit & live-subprocess integration tests for Phase 3.3: `iperf3` Bandwidth Probe & Receiver Script."""

from __future__ import annotations

import asyncio
import json
import socket
import subprocess
from pathlib import Path

import pytest

from sla_punk.probes import (
    Iperf3BandwidthProbe,
    build_iperf3_command,
    parse_iperf3_json_output,
)
from sla_punk.scheduler import NicProbeLockRegistry

SAMPLE_IPERF3_TCP_JSON = json.dumps(
    {
        "start": {"connected": [{"remote_host": "10.50.0.2", "remote_port": 5201}]},
        "end": {
            "sum_sent": {"bits_per_second": 945_000_000.0, "retransmits": 2},
            "sum_received": {"bits_per_second": 941_500_000.0},
        },
    }
)

SAMPLE_IPERF3_UDP_JSON = json.dumps(
    {
        "end": {
            "sum": {
                "bits_per_second": 50_000_000.0,
                "jitter_ms": 0.42,
                "lost_percent": 0.15,
            }
        }
    }
)


def test_build_iperf3_command_enforces_bandwidth_cap_and_blocks_option_injection() -> None:
    cmd = build_iperf3_command(
        target="10.50.0.2:5205",
        source_binding="10.50.0.1",
        duration_sec=3,
        max_bitrate_mbps=50,
        udp=True,
    )
    assert cmd[:3] == ["iperf3", "-J", "-c"]
    assert "10.50.0.2" in cmd
    assert "-p" in cmd and "5205" in cmd
    assert "-B" in cmd and "10.50.0.1" in cmd
    assert "-b" in cmd and "50M" in cmd
    assert "-u" in cmd

    with pytest.raises(ValueError, match="Invalid probe target"):
        build_iperf3_command("--logfile=/etc/passwd")


def test_parse_iperf3_tcp_and_udp_json_outputs() -> None:
    tcp_res = parse_iperf3_json_output(SAMPLE_IPERF3_TCP_JSON)
    assert tcp_res.succeeded is True
    assert tcp_res.throughput_mbps == pytest.approx(941.5)
    assert tcp_res.packet_loss_pct == 0.0

    udp_res = parse_iperf3_json_output(SAMPLE_IPERF3_UDP_JSON)
    assert udp_res.succeeded is True
    assert udp_res.throughput_mbps == pytest.approx(50.0)
    assert udp_res.jitter_ms == pytest.approx(0.42)
    assert udp_res.packet_loss_pct == pytest.approx(0.15)

    err_res = parse_iperf3_json_output(json.dumps({"error": "unable to connect to server"}))
    assert err_res.succeeded is False


async def test_live_iperf3_client_against_ephemeral_local_server_with_nic_lock() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    server_proc = await asyncio.create_subprocess_exec(
        "iperf3",
        "-s",
        "-1",
        "-B",
        "127.0.0.1",
        "-p",
        str(port),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    await asyncio.sleep(0.15)

    locks = NicProbeLockRegistry()
    probe = Iperf3BandwidthProbe(lock_registry=locks)
    try:
        res = await probe.execute(
            f"127.0.0.1:{port}",
            source_binding="lo",
            duration_sec=1,
            max_bitrate_mbps=25,
        )
        assert res.succeeded is True, f"Live iperf3 failed: {res.raw_output}"
        assert res.throughput_mbps is not None and res.throughput_mbps > 1.0
    finally:
        if server_proc.returncode is None:
            server_proc.kill()
        await server_proc.communicate()


def test_companion_iperf3_receiver_deploy_script_passes_bash_syntax_check(project_root: Path) -> None:
    script = project_root / "scripts/deploy-iperf3-receiver.sh"
    assert script.exists()
    check = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
    assert check.returncode == 0, check.stderr
    body = script.read_text(encoding="utf-8")
    assert "AGPL-3.0" in body
    assert "set -euo pipefail" in body
