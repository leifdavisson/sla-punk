# SPDX-License-Identifier: AGPL-3.0-or-later
"""Roadmap Completion Gate Check — Ensures Phases 1–4 modules & built-in probe plugins are all online."""

from __future__ import annotations

from sla_punk.probes import get_probe_plugin


def test_all_eight_builtin_circuit_cloud_and_api_probe_plugins_are_registered() -> None:
    expected = (
        "icmp",
        "tcp",
        "mtr",
        "iperf3",
        "http_endpoint",
        "dns_check",
        "tls_check",
        "status_page_feed",
    )
    for name in expected:
        plugin = get_probe_plugin(name)
        assert plugin.name == name
