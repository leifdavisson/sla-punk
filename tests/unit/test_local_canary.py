# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for Phase 1.4: Local Gateway Canary & Daemon Heartbeat Gap Disambiguation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sla_punk.scheduler import OutageCause, classify_outage_cause


def test_daemon_reboot_or_power_loss_classified_as_probe_offline_gap() -> None:
    now = datetime(2026, 12, 27, 18, 0, tzinfo=UTC)
    stale_heartbeat = now - timedelta(minutes=12)

    cause = classify_outage_cause(
        canary_reachable=True,
        last_heartbeat_utc=stale_heartbeat,
        now_utc=now,
        max_heartbeat_gap_sec=90,
    )
    assert cause == OutageCause.PROBE_OFFLINE_GAP


def test_unreachable_local_gateway_classified_as_local_fault_suspected() -> None:
    now = datetime(2026, 12, 27, 18, 0, tzinfo=UTC)
    fresh_heartbeat = now - timedelta(seconds=30)

    cause = classify_outage_cause(
        canary_reachable=False,
        last_heartbeat_utc=fresh_heartbeat,
        now_utc=now,
        max_heartbeat_gap_sec=90,
    )
    assert cause == OutageCause.LOCAL_FAULT_SUSPECTED


def test_healthy_canary_and_fresh_heartbeat_classified_as_external_provider_breach() -> None:
    now = datetime(2026, 12, 27, 18, 0, tzinfo=UTC)
    fresh_heartbeat = now - timedelta(seconds=30)

    cause = classify_outage_cause(
        canary_reachable=True,
        last_heartbeat_utc=fresh_heartbeat,
        now_utc=now,
        max_heartbeat_gap_sec=90,
    )
    assert cause == OutageCause.EXTERNAL_PROVIDER_BREACH
