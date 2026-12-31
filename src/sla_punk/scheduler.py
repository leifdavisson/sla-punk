# SPDX-License-Identifier: AGPL-3.0-or-later
"""Staggered Offset Scheduler, NIC Mutex, Maintenance Windows & Local Canary Disambiguation."""

from __future__ import annotations

import asyncio
import re
import sys
from collections import defaultdict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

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


def derive_interval_from_sla(
    availability_pct: float | None,
    sla_tier_mode: SlaTierMode,
    default_intervals_by_sla_pct: dict[str, int] | None = None,
) -> int:
    """Derive probe interval (seconds) from contractual availability target and system config map."""
    cfg_map = default_intervals_by_sla_pct or {}
    if sla_tier_mode == SlaTierMode.BEST_EFFORT or availability_pct is None:
        return int(cfg_map.get("best_effort", 900))
    if availability_pct >= 100.0 and "100.0" in cfg_map:
        return int(cfg_map["100.0"])
    if availability_pct >= 99.999:
        return int(cfg_map.get("99.999", cfg_map.get("100.0", 180)))
    if availability_pct >= 99.99 and "99.99" in cfg_map:
        return int(cfg_map["99.99"])
    if availability_pct >= 99.95:
        return int(cfg_map.get("99.95", cfg_map.get("99.99", 300)))
    if availability_pct >= 99.9:
        return int(cfg_map.get("99.9", 600))
    return int(cfg_map.get("99.0", 900))


def compute_staggered_offsets(
    contracts: list[MonitoredServiceContract],
    min_gap_sec: int = 15,
    auto_stagger: bool = True,
    default_intervals_by_sla_pct: dict[str, int] | None = None,
) -> list[ScheduledProbeSlot]:
    """Assign non-colliding offsets across services sharing the same NIC/route."""
    effective_gap = max(0, min_gap_sec) if auto_stagger else 0
    nic_cursor: dict[str, int] = defaultdict(int)
    slots: list[ScheduledProbeSlot] = []

    for contract in contracts:
        if not contract.probe_config.is_probe_ready:
            continue
        nic_key = contract.probe_config.source_binding or "__default_route__"
        interval = contract.probe_config.recommended_interval_sec or derive_interval_from_sla(
            contract.sla_targets.availability_pct,
            contract.sla_tier_mode,
            default_intervals_by_sla_pct=default_intervals_by_sla_pct,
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
            nic_cursor[nic_key] += effective_gap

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
            nic_cursor[nic_key] += max(effective_gap, 30) if auto_stagger else 0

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


def detect_linux_default_gateway(
    interface: str | None = None,
    route_table_text: str | None = None,
) -> str | None:
    """Parse Linux `/proc/net/route` default route (`Destination == 00000000`, `RTF_GATEWAY`) into dotted IPv4."""
    raw_text = route_table_text
    if raw_text is None:
        route_path = Path("/proc/net/route")
        if not sys.platform.startswith("linux") or not route_path.is_file():
            return None
        try:
            raw_text = route_path.read_text(encoding="utf-8")
        except OSError:
            return None

    candidates: list[tuple[int, str]] = []
    for line in raw_text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        iface, dest_hex, gw_hex, flags_hex = parts[0], parts[1], parts[2], parts[3]
        if dest_hex != "00000000" or gw_hex == "00000000" or len(gw_hex) != 8:
            continue
        try:
            flags = int(flags_hex, 16)
            gw_int = int(gw_hex, 16)
            metric = int(parts[6]) if len(parts) > 6 else 0
        except ValueError:
            continue
        if not (flags & 0x0002):
            continue
        if interface and iface != interface:
            continue
        octets = gw_int.to_bytes(4, sys.byteorder)
        candidates.append((metric, ".".join(str(b) for b in octets)))

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    return candidates[0][1]


_ICS_COMPACT_UTC_RE = re.compile(
    r"^(?P<y>\d{4})(?P<m>\d{2})(?P<d>\d{2})T(?P<hh>\d{2})(?P<mm>\d{2})(?P<ss>\d{2})(?P<z>Z)?$"
)


def _parse_ics_timestamp(raw_val: str) -> datetime:
    cleaned = raw_val.strip()
    m = _ICS_COMPACT_UTC_RE.match(cleaned)
    if m:
        return datetime(
            int(m.group("y")),
            int(m.group("m")),
            int(m.group("d")),
            int(m.group("hh")),
            int(m.group("mm")),
            int(m.group("ss")),
            tzinfo=UTC,
        )
    iso_norm = cleaned.replace("Z", "+00:00") if cleaned.endswith("Z") else cleaned
    dt = datetime.fromisoformat(iso_norm)
    return dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def parse_ics_maintenance_windows(
    ics_text: str,
    default_service_id: str = "*",
) -> list[MaintenanceWindow]:
    """Parse RFC 5545 iCalendar (`.ics`) `VEVENT` blocks into UTC `MaintenanceWindow` records."""
    # Unfold RFC 5545 continuation lines (CRLF or LF followed by SPACE or HTAB)
    unfolded_lines: list[str] = []
    for raw_line in ics_text.replace("\r\n", "\n").splitlines():
        if raw_line.startswith((" ", "\t")) and unfolded_lines:
            unfolded_lines[-1] += " " + raw_line.strip()
        else:
            unfolded_lines.append(raw_line.strip())

    windows: list[MaintenanceWindow] = []
    in_event = False
    dtstart: datetime | None = None
    dtend: datetime | None = None
    summary = ""

    for line in unfolded_lines:
        upper = line.upper()
        if upper == "BEGIN:VEVENT":
            in_event = True
            dtstart = None
            dtend = None
            summary = ""
            continue
        if upper == "END:VEVENT":
            if in_event and dtstart is not None and dtend is not None and dtend > dtstart:
                windows.append(
                    MaintenanceWindow(
                        service_id=default_service_id.strip() or "*",
                        start_utc=dtstart,
                        end_utc=dtend,
                        reason=summary or "Imported iCalendar Maintenance Window",
                    )
                )
            in_event = False
            continue
        if not in_event or ":" not in line:
            continue

        prop_part, _, val_part = line.partition(":")
        prop_name = prop_part.split(";", 1)[0].strip().upper()
        if prop_name == "DTSTART":
            dtstart = _parse_ics_timestamp(val_part)
        elif prop_name == "DTEND":
            dtend = _parse_ics_timestamp(val_part)
        elif prop_name == "SUMMARY" or (prop_name == "DESCRIPTION" and not summary):
            summary = val_part.strip()

    return windows
