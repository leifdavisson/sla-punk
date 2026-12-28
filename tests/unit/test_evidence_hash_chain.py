# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for Tamper-Evident SHA-256 Arbitration Evidence Chain & Standalone ZIP Export."""

from __future__ import annotations

import subprocess
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from sla_punk.evidence import (
    GENESIS_HASH,
    export_arbitration_zip,
    freeze_evidence_bundle,
    verify_evidence_chain,
)
from sla_punk.schema import validate_contract_yaml


def test_sha256_evidence_chain_detects_single_character_tampering() -> None:
    b1 = freeze_evidence_bundle(
        bundle_id="ev-001",
        incident_id="inc-100",
        raw_logs=["PING 1.1.1.1: 100% packet loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=datetime(2026, 12, 27, 18, 0, tzinfo=UTC),
        ntp_clock_offset_ms=1.2,
    )
    b2 = freeze_evidence_bundle(
        bundle_id="ev-002",
        incident_id="inc-100",
        raw_logs=['{"report":{"hubs":[{"host":"96.120.0.1","Loss%":100.0}]}}'],
        prev_hash=b1.chain_sha256,
        created_at_utc=datetime(2026, 12, 27, 18, 3, tzinfo=UTC),
        ntp_clock_offset_ms=1.1,
    )

    assert verify_evidence_chain([b1, b2]) is True

    # Simulate tampering with raw_logs on bundle 1 without updating chain
    tampered_b1 = freeze_evidence_bundle(
        bundle_id="ev-001",
        incident_id="inc-100",
        raw_logs=["PING 1.1.1.1: 0% packet loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=datetime(2026, 12, 27, 18, 0, tzinfo=UTC),
        ntp_clock_offset_ms=1.2,
    )
    # b2 still points to original b1.chain_sha256 -> chain verification MUST fail!
    assert verify_evidence_chain([tampered_b1, b2]) is False


def test_exported_arbitration_zip_passes_standalone_linux_sha256sum_check(
    project_root: Path,
    tmp_path: Path,
) -> None:
    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/verizon_internet_dedicated.yaml"
    )
    b1 = freeze_evidence_bundle(
        bundle_id="ev-001",
        incident_id="inc-vz-42",
        raw_logs=["4 packets transmitted, 0 received, 100% packet loss"],
        prev_hash=GENESIS_HASH,
        created_at_utc=datetime(2026, 12, 27, 19, 0, tzinfo=UTC),
        ntp_clock_offset_ms=0.8,
    )

    zip_path = export_arbitration_zip(
        incident_id="inc-vz-42",
        contract=contract,
        bundles=[b1],
        output_dir=tmp_path,
    )
    assert zip_path.exists()

    extract_dir = tmp_path / "unzipped"
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(extract_dir)

    assert (extract_dir / "VERIFY.md").exists()
    assert (extract_dir / "sha256sums.txt").exists()

    proc = subprocess.run(
        ["sha256sum", "-c", "sha256sums.txt"],
        cwd=extract_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"sha256sum check failed: {proc.stdout} {proc.stderr}"
