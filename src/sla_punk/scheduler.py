# SPDX-License-Identifier: AGPL-3.0-or-later
"""Staggered Offset Scheduler, NIC Mutex, Maintenance Windows & Local Canary Disambiguation."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from sla_punk.schema import MonitoredServiceContract, SlaTierMode


class OutageCause(StrEnum):
    EXTERNAL_PROVIDER_BREACH = "external_provider_breach"
    LOCAL_FAULT_SUSPECTED = "local_fault_suspected"
    PROBE_OFFLINE_GAP = "probe_offline_gap"


@dataclass(frozen=True, slots=True)
class MaintenanceWindow:
    service_id: str  # Exact `service_identifier` or `"*"` for global maintenance
    start_utc: datetime
    end_utc: datetime
    reason: str = ""


@dataclass(frozen=True, slots=True)
class ScheduledProbeSlot:
    service_id: str
    service_name: str
    source_binding: str | None
    interval_sec: int
    offset_sec: int
    probes: tuple[str, ...]
    is_heavy_probe: bool = False


class NicProbeLockRegistry:
    """Per-interface async mutex so heavy probes (`iperf3`) never collide with latency probes on the same NIC."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}

    @asynccontextmanager
    async def acquire(self, source_binding: str | None) -> AsyncIterator[None]:
        key = source_binding or "__default_route__"
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            yield


def derive_interval_from_sla(availability_pct: float | None, sla_tier_mode: SlaTierMode) -> int:
    """Derive probe interval (seconds) from contractual availability target."""
    if sla_tier_mode == SlaTierMode.BEST_EFFORT or availability_pct is None:
        return 900
    if availability_pct >= 99.999:
        return 180
    if availability_pct >= 99.95:
        return 300
    if availability_pct >= 99.9:
        return 600
    return 900


def compute_staggered_offsets(
    contracts: list[MonitoredServiceContract],
    min_gap_sec: int = 15,
) -> list[ScheduledProbeSlot]:
    """Assign non-colliding offsets across services sharing the same NIC/route."""
    nic_cursor: dict[str, int] = defaultdict(int)
    slots: list[ScheduledProbeSlot] = []

    for contract in contracts:
        if not contract.probe_config.is_probe_ready:
            continue
        nic_key = contract.probe_config.source_binding or "__default_route__"
        interval = contract.probe_config.recommended_interval_sec or derive_interval_from_sla(
            contract.sla_targets.availability_pct,
            contract.sla_tier_mode,
        )

        if contract.probe_config.lightweight_probes:
            offset = nic_cursor[nic_key] % interval
            slots.append(
                ScheduledProbeSlot(
                    service_id=contract.service_identifier,
                    service_name=contract.name,
                    source_binding=contract.probe_config.source_binding,
                    interval_sec=interval,
                    offset_sec=offset,
                    probes=tuple(contract.probe_config.lightweight_probes),
                    is_heavy_probe=False,
                )
            )
            nic_cursor[nic_key] += min_gap_sec

        if contract.probe_config.heavy_probes:
            heavy_interval = max(interval * 4, 900)
            heavy_offset = nic_cursor[nic_key] % heavy_interval
            slots.append(
                ScheduledProbeSlot(
                    service_id=contract.service_identifier,
                    service_name=contract.name,
                    source_binding=contract.probe_config.source_binding,
                    interval_sec=heavy_interval,
                    offset_sec=heavy_offset,
                    probes=tuple(contract.probe_config.heavy_probes),
                    is_heavy_probe=True,
                )
            )
            nic_cursor[nic_key] += max(min_gap_sec, 30)

    return slots


def is_in_maintenance_window(
    service_id: str,
    timestamp_utc: datetime,
    windows: list[MaintenanceWindow],
) -> bool:
    """Return True if `timestamp_utc` falls inside an active maintenance window `[start_utc, end_utc)`."""
    for win in windows:
        if win.service_id in (service_id, "*") and win.start_utc <= timestamp_utc < win.end_utc:
            return True
    return False


def classify_outage_cause(
    canary_reachable: bool | None,
    last_heartbeat_utc: datetime | None,
    now_utc: datetime,
    max_heartbeat_gap_sec: int = 90,
) -> OutageCause:
    """Separate genuine external SLA breaches from host power-loss gaps and local LAN/CPE failures."""
    if last_heartbeat_utc is not None:
        elapsed = (now_utc - last_heartbeat_utc).total_seconds()
        if elapsed > max_heartbeat_gap_sec:
            return OutageCause.PROBE_OFFLINE_GAP
    if canary_reachable is False:
        return OutageCause.LOCAL_FAULT_SUSPECTED
    return OutageCause.EXTERNAL_PROVIDER_BREACH
