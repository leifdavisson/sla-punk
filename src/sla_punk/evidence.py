# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tamper-Evident Arbitration Evidence Chain, NTP Offset Check & Standalone ZIP Export."""

from __future__ import annotations

import hashlib
import json
import shutil
import socket
import subprocess
import zipfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from sla_punk.schema import MonitoredServiceContract

GENESIS_HASH = "0" * 64

LEGAL_EVIDENTIARY_NOTICE = (
    "NOTICE: SLA PUNK records automated operational network/service telemetry and computes estimated "
    "contractual SLA credits from user-supplied parameters. Output constitutes technical diagnostic "
    "evidence and operational accounting estimates — not formal legal advice. Verify executed Master "
    "Service Agreements (MSAs) and consult qualified legal counsel prior to formal arbitration or fee disputes."
)


@dataclass(frozen=True, slots=True)
class NtpClockStatus:
    synchronized: bool
    offset_ms: float | None
    source: str
    warning: str | None = None


def _normalize_offset_ms(value: float) -> float:
    """Round to 4 decimal places and canonicalize IEEE 754 `-0.0` to `0.0` across JSON/SQLite/PostgreSQL."""
    rounded = round(float(value), 4)
    return 0.0 if rounded == 0.0 else rounded


def parse_chronyc_tracking_csv(csv_line: str, max_warn_offset_ms: float = 250.0) -> NtpClockStatus:
    """Parse `chronyc -c tracking` CSV output into millisecond clock offset & synchronization state."""
    parts = [p.strip() for p in csv_line.strip().splitlines()[0].split(",")]
    if len(parts) < 5:
        return NtpClockStatus(
            synchronized=False,
            offset_ms=None,
            source="chronyc_parse_error",
            warning="Unable to parse `chronyc -c tracking` output.",
        )

    leap_status = parts[12] if len(parts) > 12 else ""
    ref_id = parts[0]
    if leap_status.lower() == "not synchronised" or ref_id in ("00000000", ""):
        return NtpClockStatus(
            synchronized=False,
            offset_ms=None,
            source="chronyc",
            warning="Host NTP clock is NOT synchronised according to `chronyc tracking`.",
        )

    try:
        offset_sec = float(parts[4])
    except ValueError:
        return NtpClockStatus(
            synchronized=False,
            offset_ms=None,
            source="chronyc",
            warning="Invalid numeric offset in `chronyc -c tracking`.",
        )

    offset_ms = _normalize_offset_ms(offset_sec * 1000.0)
    warn: str | None = None
    if abs(offset_ms) > max_warn_offset_ms:
        warn = (
            f"Local NTP clock offset ({offset_ms:.2f} ms) exceeds arbitration threshold "
            f"({max_warn_offset_ms:g} ms)."
        )
    return NtpClockStatus(
        synchronized=True,
        offset_ms=offset_ms,
        source="chronyc",
        warning=warn,
    )


def read_local_ntp_status(max_warn_offset_ms: float = 250.0) -> NtpClockStatus:
    """Query host NTP synchronization via `chronyc` or `timedatectl` without fabricating `0.0 ms`."""
    chronyc_bin = shutil.which("chronyc")
    if chronyc_bin:
        try:
            proc = subprocess.run(
                [chronyc_bin, "-c", "tracking"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return parse_chronyc_tracking_csv(proc.stdout, max_warn_offset_ms=max_warn_offset_ms)
        except (OSError, subprocess.SubprocessError):
            pass

    timedatectl_bin = shutil.which("timedatectl")
    if timedatectl_bin:
        try:
            proc = subprocess.run(
                [timedatectl_bin, "show", "-p", "NTPSynchronized", "--value"],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            if proc.returncode == 0:
                synced = proc.stdout.strip().lower() == "yes"
                return NtpClockStatus(
                    synchronized=synced,
                    offset_ms=None,
                    source="timedatectl",
                    warning=None if synced else "Host clock reports NTPSynchronized=no via timedatectl.",
                )
        except (OSError, subprocess.SubprocessError):
            pass

    return NtpClockStatus(
        synchronized=False,
        offset_ms=None,
        source="unverified_system_clock",
        warning="Neither `chronyc` nor `timedatectl` could verify host NTP synchronization.",
    )


def compute_contract_sha256(contract: MonitoredServiceContract) -> str:
    """Compute canonical SHA-256 digest of a `MonitoredServiceContract` snapshot."""
    canonical = json.dumps(
        contract.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def current_vantage_hostname() -> str:
    """Return local probe host identifier for chain-of-custody metadata."""
    try:
        return socket.gethostname() or "sla-punk-probe"
    except OSError:
        return "sla-punk-probe"


@dataclass(frozen=True, slots=True)
class ArbitrationEvidenceBundle:
    bundle_id: str
    incident_id: str
    created_at_utc: str
    ntp_clock_offset_ms: float
    raw_logs: tuple[str, ...]
    prev_bundle_sha256: str
    payload_sha256: str
    chain_sha256: str
    ntp_sync_status: str = "unverified"
    provenance: str = "automated_probe"
    vantage_host: str = ""
    contract_sha256: str = ""


def _compute_hashes(
    bundle_id: str,
    incident_id: str,
    created_at_iso: str,
    ntp_clock_offset_ms: float,
    raw_logs: tuple[str, ...],
    prev_hash: str,
    ntp_sync_status: str = "unverified",
    provenance: str = "automated_probe",
    vantage_host: str = "",
    contract_sha256: str = "",
) -> tuple[str, str]:
    payload_dict: dict[str, Any] = {
        "bundle_id": bundle_id,
        "incident_id": incident_id,
        "created_at_utc": created_at_iso,
        "ntp_clock_offset_ms": _normalize_offset_ms(ntp_clock_offset_ms),
        "raw_logs": list(raw_logs),
    }
    # Bind extended chain-of-custody fields into SHA-256 while preserving backward compatibility for legacy rows
    if (
        ntp_sync_status != "unverified"
        or provenance != "automated_probe"
        or vantage_host != ""
        or contract_sha256 != ""
    ):
        payload_dict["ntp_sync_status"] = ntp_sync_status
        payload_dict["provenance"] = provenance
        payload_dict["vantage_host"] = vantage_host
        payload_dict["contract_sha256"] = contract_sha256

    canonical_payload = json.dumps(
        payload_dict,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    payload_sha = hashlib.sha256(canonical_payload).hexdigest()
    chain_input = f"{prev_hash}:{payload_sha}".encode("ascii")
    chain_sha = hashlib.sha256(chain_input).hexdigest()
    return payload_sha, chain_sha


def freeze_evidence_bundle(
    bundle_id: str,
    incident_id: str,
    raw_logs: list[str],
    prev_hash: str = GENESIS_HASH,
    created_at_utc: datetime | None = None,
    ntp_clock_offset_ms: float = 0.0,
    ntp_sync_status: str = "unverified",
    provenance: str = "automated_probe",
    vantage_host: str = "",
    contract_sha256: str = "",
) -> ArbitrationEvidenceBundle:
    """Create an immutable SHA-256 hash-chained arbitration evidence bundle."""
    ts_iso = (created_at_utc or datetime.now(UTC)).isoformat()
    logs_tuple = tuple(raw_logs)
    norm_offset = _normalize_offset_ms(ntp_clock_offset_ms)
    payload_sha, chain_sha = _compute_hashes(
        bundle_id=bundle_id,
        incident_id=incident_id,
        created_at_iso=ts_iso,
        ntp_clock_offset_ms=norm_offset,
        raw_logs=logs_tuple,
        prev_hash=prev_hash,
        ntp_sync_status=ntp_sync_status,
        provenance=provenance,
        vantage_host=vantage_host,
        contract_sha256=contract_sha256,
    )
    return ArbitrationEvidenceBundle(
        bundle_id=bundle_id,
        incident_id=incident_id,
        created_at_utc=ts_iso,
        ntp_clock_offset_ms=norm_offset,
        raw_logs=logs_tuple,
        prev_bundle_sha256=prev_hash,
        payload_sha256=payload_sha,
        chain_sha256=chain_sha,
        ntp_sync_status=ntp_sync_status,
        provenance=provenance,
        vantage_host=vantage_host,
        contract_sha256=contract_sha256,
    )


def verify_evidence_chain(bundles: list[ArbitrationEvidenceBundle]) -> bool:
    """Cryptographically verify every payload digest and chain link from GENESIS_HASH."""
    expected_prev = GENESIS_HASH
    for bundle in bundles:
        if bundle.prev_bundle_sha256 != expected_prev:
            return False
        recomputed_payload, recomputed_chain = _compute_hashes(
            bundle_id=bundle.bundle_id,
            incident_id=bundle.incident_id,
            created_at_iso=bundle.created_at_utc,
            ntp_clock_offset_ms=bundle.ntp_clock_offset_ms,
            raw_logs=bundle.raw_logs,
            prev_hash=bundle.prev_bundle_sha256,
            ntp_sync_status=bundle.ntp_sync_status,
            provenance=bundle.provenance,
            vantage_host=bundle.vantage_host,
            contract_sha256=bundle.contract_sha256,
        )
        if recomputed_payload != bundle.payload_sha256 or recomputed_chain != bundle.chain_sha256:
            return False
        expected_prev = bundle.chain_sha256
    return True


def export_arbitration_zip(
    incident_id: str,
    contract: MonitoredServiceContract,
    bundles: list[ArbitrationEvidenceBundle],
    output_dir: Path,
    audit_events: list[dict[str, Any]] | None = None,
    contract_sha256_override: str | None = None,
) -> Path:
    """Export an offline-verifiable ZIP bundle passing standard `sha256sum -c sha256sums.txt`."""
    if not verify_evidence_chain(bundles):
        raise ValueError(f"Refusing to export tampered evidence chain for incident {incident_id}")

    output_dir.mkdir(parents=True, exist_ok=True)
    zip_path = output_dir / f"arbitration_{incident_id}.zip"
    contract_digest = contract_sha256_override or compute_contract_sha256(contract)

    files_map: dict[str, bytes] = {}
    files_map["contract_snapshot.yaml"] = yaml.safe_dump(
        {"monitored_service": contract.model_dump(mode="json")},
        sort_keys=False,
    ).encode("utf-8")

    chain_json = json.dumps(
        [
            {
                **asdict(b),
                "raw_logs": list(b.raw_logs),
            }
            for b in bundles
        ],
        indent=2,
        sort_keys=True,
    ).encode("utf-8")
    files_map["evidence_chain.json"] = chain_json

    files_map["claim_audit_log.json"] = json.dumps(
        audit_events or [],
        indent=2,
        sort_keys=True,
    ).encode("utf-8")

    for b in bundles:
        log_body = "\n---\n".join(b.raw_logs) + "\n"
        files_map[f"logs/{b.bundle_id}.log"] = log_body.encode("utf-8")

    vantage_hosts = sorted({b.vantage_host for b in bundles if b.vantage_host}) or ["unrecorded"]
    provenances = sorted({b.provenance for b in bundles if b.provenance}) or ["automated_probe"]
    ntp_sources = sorted({b.ntp_sync_status for b in bundles if b.ntp_sync_status}) or ["unverified"]

    files_map["VERIFY.md"] = (
        f"# SLA PUNK Arbitration Evidence Package — `{incident_id}`\n\n"
        f"- **Provider:** {contract.provider}\n"
        f"- **Service Name:** {contract.name}\n"
        f"- **Service Identifier:** `{contract.service_identifier}`\n"
        f"- **Account Number:** `{contract.account_number or 'N/A'}`\n"
        f"- **Contract Snapshot SHA-256:** `{contract_digest}`\n"
        f"- **Vantage Host(s):** `{', '.join(vantage_hosts)}`\n"
        f"- **Telemetry Provenance:** `{', '.join(provenances)}`\n"
        f"- **NTP Clock Sync Source(s):** `{', '.join(ntp_sources)}`\n"
        f"- **Chain Integrity:** Verified ({len(bundles)} SHA-256 linked bundles, "
        f"{len(audit_events or [])} append-only claim audit event(s))\n\n"
        "## Standalone Cryptographic Verification\n"
        "Run the standard POSIX checksum verifier inside this extracted folder:\n\n"
        "```bash\n"
        "sha256sum -c sha256sums.txt\n"
        "```\n\n"
        "## Evidentiary & Legal Notice\n"
        f"> {LEGAL_EVIDENTIARY_NOTICE}\n"
    ).encode()

    checksum_lines = [
        f"{hashlib.sha256(content).hexdigest()}  {relpath}"
        for relpath, content in sorted(files_map.items())
    ]
    files_map["sha256sums.txt"] = ("\n".join(checksum_lines) + "\n").encode("utf-8")

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for relpath, content in sorted(files_map.items()):
            zf.writestr(relpath, content)

    return zip_path
