# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tamper-Evident Arbitration Chain, Ed25519 Signing, Kernel/Chrony NTP Check & FRE 902(13)/(14) ZIP Export."""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import json
import re
import secrets
import shutil
import socket
import subprocess
import sys
import zipfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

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


class _LinuxTimeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _LinuxTimex(ctypes.Structure):
    _fields_ = [
        ("modes", ctypes.c_uint),
        ("offset", ctypes.c_long),
        ("freq", ctypes.c_long),
        ("maxerror", ctypes.c_long),
        ("esterror", ctypes.c_long),
        ("status", ctypes.c_int),
        ("constant", ctypes.c_long),
        ("precision", ctypes.c_long),
        ("tolerance", ctypes.c_long),
        ("time", _LinuxTimeval),
        ("tick", ctypes.c_long),
        ("ppsfreq", ctypes.c_long),
        ("jitter", ctypes.c_long),
        ("shift", ctypes.c_int),
        ("stabil", ctypes.c_long),
        ("jitcnt", ctypes.c_long),
        ("calcnt", ctypes.c_long),
        ("errcnt", ctypes.c_long),
        ("stbcnt", ctypes.c_long),
        ("tai", ctypes.c_int),
        ("_pad", ctypes.c_int * 12),
    ]


def read_linux_kernel_ntp_adjtime(max_warn_offset_ms: float = 250.0) -> NtpClockStatus | None:
    """Read Linux kernel NTP PLL status & offset directly via `libc.ntp_adjtime` (works inside slim Docker containers)."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        libc_path = ctypes.util.find_library("c") or "libc.so.6"
        libc = ctypes.CDLL(libc_path, use_errno=True)
        if not hasattr(libc, "ntp_adjtime"):
            return None
        tx = _LinuxTimex()
        tx.modes = 0  # Strictly read-only query; requires zero root capabilities
        rc = int(libc.ntp_adjtime(ctypes.byref(tx)))
    except OSError:
        return None

    if rc < 0:
        return None

    sta_unsync = 0x0040
    sta_nano = 0x2000
    time_error = 5
    if rc == time_error or bool(tx.status & sta_unsync):
        return NtpClockStatus(
            synchronized=False,
            offset_ms=None,
            source="linux_kernel_ntp_adjtime",
            warning="Linux kernel NTP PLL discipline reports unsynchronized clock (STA_UNSYNC / TIME_ERROR).",
        )

    divisor = 1_000_000.0 if (tx.status & sta_nano) else 1_000.0
    offset_ms = _normalize_offset_ms(float(tx.offset) / divisor)
    warn: str | None = None
    if abs(offset_ms) > max_warn_offset_ms:
        warn = (
            f"Kernel NTP PLL offset ({offset_ms:.2f} ms) exceeds arbitration threshold "
            f"({max_warn_offset_ms:g} ms)."
        )
    return NtpClockStatus(
        synchronized=True,
        offset_ms=offset_ms,
        source="linux_kernel_ntp_adjtime",
        warning=warn,
    )


def read_local_ntp_status(max_warn_offset_ms: float = 250.0) -> NtpClockStatus:
    """Query host NTP synchronization via `chronyc`, Linux kernel `ntp_adjtime`, or `timedatectl`."""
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

    kernel_ntp = read_linux_kernel_ntp_adjtime(max_warn_offset_ms=max_warn_offset_ms)
    if kernel_ntp is not None:
        return kernel_ntp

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
        warning="Neither `chronyc`, Linux `ntp_adjtime`, nor `timedatectl` could verify host NTP synchronization.",
    )


def generate_ed25519_keypair_pem() -> tuple[str, str]:
    """Generate an RFC 8032 Ed25519 PKCS#8 private key PEM and SubjectPublicKeyInfo public key PEM."""
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def derive_ed25519_private_key_pem_from_master_key(master_key: str) -> str:
    """Derive a deterministic Ed25519 signing key from `SLA_PUNK_MASTER_KEY` when no separate PEM is configured."""
    seed = hashlib.sha256(f"slapunk-ed25519-evidence-signer:{master_key}".encode()).digest()
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def sign_chain_digest_ed25519(chain_sha256: str, private_key_pem: str) -> tuple[str, str]:
    """Sign `chain_sha256` with an Ed25519 private key PEM, returning `(signature_b64url, public_key_pem)`."""
    loaded = serialization.load_pem_private_key(private_key_pem.encode("ascii"), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError("Expected an Ed25519 private key PEM.")
    sig = loaded.sign(chain_sha256.encode("ascii"))
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    pub_pem = loaded.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return sig_b64, pub_pem


def verify_chain_digest_ed25519(chain_sha256: str, signature_b64url: str, public_key_pem: str) -> bool:
    """Verify an Ed25519 signature over `chain_sha256` against `public_key_pem`."""
    if not signature_b64url or not public_key_pem:
        return False
    try:
        loaded = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
        if not isinstance(loaded, Ed25519PublicKey):
            return False
        padded = signature_b64url + "=" * (-len(signature_b64url) % 4)
        sig_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        loaded.verify(sig_bytes, chain_sha256.encode("ascii"))
        return True
    except (ValueError, InvalidSignature):
        return False


_SHA256_OID_DER = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01"


def _der_encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    len_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(len_bytes)]) + len_bytes


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_encode_length(len(content)) + content


def _der_nonneg_integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("ASN.1 DER non-negative integer must be >= 0.")
    raw = b"\x00" if value == 0 else value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def build_rfc3161_timestamp_query(digest_hex: str, nonce: int | None = None) -> bytes:
    """Build an ASN.1 DER RFC 3161 `TimeStampReq` (`sha256`, `certReq=TRUE`) without external shelling."""
    digest_bytes = bytes.fromhex(digest_hex.strip())
    if len(digest_bytes) != 32:
        raise ValueError(f"RFC 3161 SHA-256 MessageImprint requires a 32-byte digest (got {len(digest_bytes)}).")

    resolved_nonce = (secrets.randbits(63) or 1) if nonce is None else int(nonce)
    alg_id = _der_tlv(0x30, _SHA256_OID_DER + b"\x05\x00")
    message_imprint = _der_tlv(0x30, alg_id + _der_tlv(0x04, digest_bytes))
    cert_req_true = b"\x01\x01\xff"
    body = _der_nonneg_integer(1) + message_imprint + _der_nonneg_integer(resolved_nonce) + cert_req_true
    return _der_tlv(0x30, body)


async def request_rfc3161_timestamp_token(
    chain_sha256: str,
    tsa_url: str,
    nonce: int | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_sec: float = 10.0,
) -> tuple[str, str]:
    """Request an RFC 3161 `.tsr` Time-Stamp Token from a Time-Stamp Authority, returning `(tsq_b64, tsr_b64)`."""
    tsq_der = build_rfc3161_timestamp_query(chain_sha256, nonce=nonce)
    digest_bytes = bytes.fromhex(chain_sha256.strip())

    async with httpx.AsyncClient(transport=transport, timeout=timeout_sec) as client:
        resp = await client.post(
            tsa_url,
            content=tsq_der,
            headers={
                "Content-Type": "application/timestamp-query",
                "Accept": "application/timestamp-reply",
            },
        )
    if resp.status_code != 200:
        raise ValueError(f"RFC 3161 TSA {tsa_url} returned HTTP {resp.status_code}.")
    tsr_der = resp.content
    if len(tsr_der) < 32 or tsr_der[0] != 0x30 or digest_bytes not in tsr_der:
        raise ValueError("RFC 3161 TSA response is malformed or does not contain the requested SHA-256 imprint.")

    return (
        base64.b64encode(tsq_der).decode("ascii"),
        base64.b64encode(tsr_der).decode("ascii"),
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
    signature_ed25519: str = ""
    public_key_ed25519: str = ""
    rfc3161_tsq_b64: str = ""
    rfc3161_tsr_b64: str = ""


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
    signing_private_key_pem: str | None = None,
    rfc3161_tsq_b64: str = "",
    rfc3161_tsr_b64: str = "",
) -> ArbitrationEvidenceBundle:
    """Create an immutable SHA-256 hash-chained (and optionally Ed25519/RFC3161-signed) evidence bundle."""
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
    sig_b64 = ""
    pub_pem = ""
    if signing_private_key_pem:
        sig_b64, pub_pem = sign_chain_digest_ed25519(chain_sha, signing_private_key_pem)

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
        signature_ed25519=sig_b64,
        public_key_ed25519=pub_pem,
        rfc3161_tsq_b64=rfc3161_tsq_b64,
        rfc3161_tsr_b64=rfc3161_tsr_b64,
    )


def verify_evidence_chain(
    bundles: list[ArbitrationEvidenceBundle],
    expected_public_key_pem: str | None = None,
) -> bool:
    """Cryptographically verify every SHA-256 payload/chain link and any Ed25519 signatures."""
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
        if expected_public_key_pem is not None:
            if not verify_chain_digest_ed25519(
                bundle.chain_sha256,
                bundle.signature_ed25519,
                expected_public_key_pem,
            ):
                return False
        elif bundle.signature_ed25519 and not verify_chain_digest_ed25519(
            bundle.chain_sha256,
            bundle.signature_ed25519,
            bundle.public_key_ed25519,
        ):
            return False
        expected_prev = bundle.chain_sha256
    return True


def _build_fre_902_certification_text(
    incident_id: str,
    contract: MonitoredServiceContract,
    bundles: list[ArbitrationEvidenceBundle],
    contract_digest: str,
) -> str:
    terminal_chain = bundles[-1].chain_sha256 if bundles else GENESIS_HASH
    vantage_hosts = sorted({b.vantage_host for b in bundles if b.vantage_host}) or ["unrecorded"]
    provenances = sorted({b.provenance for b in bundles if b.provenance}) or ["automated_probe"]
    ntp_sources = sorted({b.ntp_sync_status for b in bundles if b.ntp_sync_status}) or ["unverified"]
    pub_keys = [b.public_key_ed25519 for b in bundles if b.public_key_ed25519]
    pub_fp = (
        hashlib.sha256(pub_keys[-1].encode("ascii")).hexdigest()
        if pub_keys
        else "unsigned_legacy_bundle"
    )
    exported_at = datetime.now(UTC).isoformat()

    return (
        "================================================================================\n"
        "DRAFT CERTIFICATION OF ELECTRONIC SYSTEM RECORDS AND HASH-VERIFIED DATA COPY\n"
        "PURSUANT TO FED. R. EVID. 902(13), 902(14), 803(6), AND 28 U.S.C. § 1746\n"
        "================================================================================\n"
        f"[IMPORTANT: {LEGAL_EVIDENTIARY_NOTICE}]\n\n"
        "I, [CUSTODIAN FULL NAME], declare as follows:\n\n"
        "1. I am employed by [ORGANIZATION LEGAL NAME] as [TITLE], and by virtue of my\n"
        "   duties I am a qualified person familiar with the configuration, operation,\n"
        "   time synchronization, access controls, and data-preservation architecture of\n"
        "   our SLA PUNK automated network and service telemetry system.\n\n"
        f"2. Pursuant to Fed. R. Evid. 902(13) and 803(6), the {len(bundles)} SHA-256 hash-chained\n"
        f"   diagnostic bundle(s) for Incident `{incident_id}` ({contract.provider} —\n"
        f"   {contract.name}, Service Identifier `{contract.service_identifier}`,\n"
        f"   Account `{contract.account_number or 'N/A'}`) were recorded at or near the time\n"
        "   of the monitored events by an automated electronic process (`sla-punk`) running\n"
        f"   on vantage host(s) `{', '.join(vantage_hosts)}` (provenance: `{', '.join(provenances)}`;\n"
        f"   clock discipline source(s): `{', '.join(ntp_sources)}`) in the regular course of\n"
        "   operations, protected by database-level append-only triggers prohibiting\n"
        "   modification or deletion of recorded evidence rows.\n\n"
        f"3. Pursuant to Fed. R. Evid. 902(14), this archive (`arbitration_{incident_id}.zip`,\n"
        f"   generated at `{exported_at}`) is authenticated via cryptographic SHA-256 and\n"
        "   RFC 8032 Ed25519 digital identification:\n"
        f"   - Breach-Time Contract Snapshot SHA-256 : {contract_digest}\n"
        f"   - Terminal Evidence Chain SHA-256       : {terminal_chain}\n"
        f"   - Ed25519 Public Key SHA-256 Fingerprint: {pub_fp}\n"
        "   - Individual File Digests               : Verified via `sha256sum -c sha256sums.txt`\n\n"
        "4. The files enclosed in this archive are accurate, complete, and unaltered\n"
        "   duplicates of the electronic records generated and stored by the source system.\n\n"
        "I declare under penalty of perjury under the laws of the United States of America\n"
        "that the foregoing is true and correct. (28 U.S.C. § 1746)\n\n"
        "Executed on: ______________________   Location: ______________________________\n\n"
        "Signature  : _________________________________________________________________\n"
        "Printed    : [CUSTODIAN FULL NAME], [TITLE]\n"
    )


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
    safe_inc = re.sub(r"[^A-Za-z0-9._-]+", "_", incident_id).strip("_") or "incident"
    zip_path = output_dir / f"arbitration_{safe_inc}.zip"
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

    pub_pems = [b.public_key_ed25519 for b in bundles if b.public_key_ed25519]
    if pub_pems:
        files_map["evidence_public_key.pem"] = pub_pems[-1].encode("ascii")

    for b in bundles:
        log_body = "\n---\n".join(b.raw_logs) + "\n"
        files_map[f"logs/{b.bundle_id}.log"] = log_body.encode("utf-8")
        if b.rfc3161_tsq_b64:
            files_map[f"timestamps/{b.bundle_id}.tsq"] = base64.b64decode(b.rfc3161_tsq_b64.encode("ascii"))
        if b.rfc3161_tsr_b64:
            files_map[f"timestamps/{b.bundle_id}.tsr"] = base64.b64decode(b.rfc3161_tsr_b64.encode("ascii"))

    files_map["FRE_902_13_14_CERTIFICATION.txt"] = _build_fre_902_certification_text(
        incident_id=incident_id,
        contract=contract,
        bundles=bundles,
        contract_digest=contract_digest,
    ).encode("utf-8")

    vantage_hosts = sorted({b.vantage_host for b in bundles if b.vantage_host}) or ["unrecorded"]
    provenances = sorted({b.provenance for b in bundles if b.provenance}) or ["automated_probe"]
    ntp_sources = sorted({b.ntp_sync_status for b in bundles if b.ntp_sync_status}) or ["unverified"]
    signed_count = sum(1 for b in bundles if b.signature_ed25519)
    tsa_count = sum(1 for b in bundles if b.rfc3161_tsr_b64)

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
        f"{signed_count} Ed25519-signed, {tsa_count} RFC 3161 TSA-countersigned, "
        f"{len(audit_events or [])} append-only claim audit event(s))\n"
        "- **FRE 902(13)/(14) Draft Certificate:** `FRE_902_13_14_CERTIFICATION.txt`\n\n"
        "## Standalone Cryptographic Verification\n"
        "Run the standard POSIX checksum verifier (Linux / macOS) inside this extracted folder:\n\n"
        "```bash\n"
        "sha256sum -c sha256sums.txt\n"
        "# When RFC 3161 TSA tokens are present in timestamps/:\n"
        "openssl ts -verify -in timestamps/<BUNDLE_ID>.tsr -queryfile timestamps/<BUNDLE_ID>.tsq -CAfile <tsa_ca.pem>\n"
        "```\n\n"
        "Or verify on Windows PowerShell without external tools:\n\n"
        "```powershell\n"
        "Get-Content sha256sums.txt | ForEach-Object {\n"
        "  $expected, $rel = $_ -split '  ', 2\n"
        "  $actual = (Get-FileHash -Algorithm SHA256 $rel).Hash.ToLower()\n"
        "  if ($actual -ne $expected) { throw \"TAMPERED: $rel\" } else { \"OK: $rel\" }\n"
        "}\n"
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
