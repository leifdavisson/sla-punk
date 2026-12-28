# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for Phase 1.4: Staggered Offset Scheduler, NIC Mutex & Maintenance Windows."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

from sla_punk.scheduler import (
    MaintenanceWindow,
    NicProbeLockRegistry,
    compute_staggered_offsets,
    derive_interval_from_sla,
    is_in_maintenance_window,
)
from sla_punk.schema import SlaTierMode, validate_contract_dict, validate_contract_yaml


def test_derive_interval_from_sla_tiers() -> None:
    assert derive_interval_from_sla(100.0, SlaTierMode.CONTRACTUAL) == 180
    assert derive_interval_from_sla(99.999, SlaTierMode.CONTRACTUAL) == 180
    assert derive_interval_from_sla(99.99, SlaTierMode.CONTRACTUAL) == 300
    assert derive_interval_from_sla(99.95, SlaTierMode.CONTRACTUAL) == 300
    assert derive_interval_from_sla(99.9, SlaTierMode.CONTRACTUAL) == 600
    assert derive_interval_from_sla(99.0, SlaTierMode.CONTRACTUAL) == 900
    assert derive_interval_from_sla(99.99, SlaTierMode.BEST_EFFORT) == 900
    assert derive_interval_from_sla(None, SlaTierMode.BEST_EFFORT) == 900


def test_multiple_circuits_on_same_nic_get_non_overlapping_offsets(project_root: Path) -> None:
    c1 = validate_contract_yaml(project_root / "templates/providers/isp/spectrum_enterprise_dfi.yaml")
    c2 = validate_contract_yaml(project_root / "templates/providers/isp/att_dedicated_internet.yaml")
    c3 = validate_contract_yaml(project_root / "templates/providers/isp/comcast_enterprise_edi.yaml")

    slots = compute_staggered_offsets([c1, c2, c3], min_gap_sec=20)
    lightweight_slots = [s for s in slots if not s.is_heavy_probe]
    assert len(lightweight_slots) == 3

    offsets = [s.offset_sec for s in lightweight_slots]
    assert len(set(offsets)) == 3
    sorted_offsets = sorted(offsets)
    assert sorted_offsets[1] - sorted_offsets[0] >= 20
    assert sorted_offsets[2] - sorted_offsets[1] >= 20


def test_circuits_on_different_nics_do_not_delay_each_other() -> None:
    base = {
        "service_category": "isp_circuit",
        "provider": "Carrier",
        "sla_tier_mode": "best_effort",
        "internal_contacts": {"helpdesk_email": "hd@example.org"},
    }
    eth1_circuit = validate_contract_dict(
        {
            **base,
            "name": "Spectrum WAN",
            "service_identifier": "CIR-ETH1",
            "probe_config": {"source_binding": "eth1", "target": "1.1.1.1"},
        }
    )
    eth2_circuit = validate_contract_dict(
        {
            **base,
            "name": "AT&T MAN",
            "service_identifier": "CIR-ETH2",
            "probe_config": {"source_binding": "eth2", "target": "10.20.30.1"},
        }
    )

    slots = compute_staggered_offsets([eth1_circuit, eth2_circuit], min_gap_sec=30)
    assert [s.offset_sec for s in slots] == [0, 0]


def test_heavy_iperf3_probe_receives_separate_staggered_slot() -> None:
    contract = validate_contract_dict(
        {
            "name": "Private MAN Fiber",
            "service_category": "private_circuit",
            "provider": "AT&T MAN",
            "sla_tier_mode": "best_effort",
            "service_identifier": "MAN-01",
            "probe_config": {
                "source_binding": "eth1",
                "target": "10.50.0.2",
                "recommended_interval_sec": 300,
                "lightweight_probes": ["icmp", "mtr"],
                "heavy_probes": ["iperf3"],
            },
            "internal_contacts": {"helpdesk_email": "hd@example.org"},
        }
    )

    slots = compute_staggered_offsets([contract], min_gap_sec=25)
    assert len(slots) == 2
    light = next(s for s in slots if not s.is_heavy_probe)
    heavy = next(s for s in slots if s.is_heavy_probe)
    assert abs(heavy.offset_sec - light.offset_sec) >= 25


def test_maintenance_window_suppression() -> None:
    windows = [
        MaintenanceWindow(
            service_id="EDI-987654321",
            start_utc=datetime(2026, 12, 28, 6, 0, tzinfo=UTC),
            end_utc=datetime(2026, 12, 28, 8, 0, tzinfo=UTC),
            reason="Comcast overnight fiber splice",
        )
    ]
    assert is_in_maintenance_window(
        "EDI-987654321", datetime(2026, 12, 28, 7, 15, tzinfo=UTC), windows
    ) is True
    assert is_in_maintenance_window(
        "EDI-987654321", datetime(2026, 12, 28, 8, 0, tzinfo=UTC), windows
    ) is False
    assert is_in_maintenance_window(
        "OTHER-CIRCUIT", datetime(2026, 12, 28, 7, 15, tzinfo=UTC), windows
    ) is False


async def test_nic_probe_lock_serializes_heavy_and_lightweight_probes_on_same_nic() -> None:
    locks = NicProbeLockRegistry()
    execution_log: list[str] = []

    async def run_heavy() -> None:
        async with locks.acquire("eth1"):
            execution_log.append("heavy_start")
            await asyncio.sleep(0.03)
            execution_log.append("heavy_end")

    async def run_light() -> None:
        await asyncio.sleep(0.005)
        async with locks.acquire("eth1"):
            execution_log.append("light_start")
            execution_log.append("light_end")

    await asyncio.gather(run_heavy(), run_light())
    assert execution_log == ["heavy_start", "heavy_end", "light_start", "light_end"]
