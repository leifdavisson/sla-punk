# SPDX-License-Identifier: AGPL-3.0-or-later
"""Circuit, SSO, Website & API Probe Plugin Registry and Subprocess/Async Runners."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shlex
import shutil
import socket
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urlparse

import httpx

_LOSS_RE = re.compile(r"(?P<loss>\d+(?:\.\d+)?)%\s+packet\s+loss")
_WIN_LOSS_RE = re.compile(r"\((?P<loss>\d+(?:\.\d+)?)%\s+loss\)", re.IGNORECASE)
_RTT_RE = re.compile(
    r"(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s*=\s*"
    r"(?P<min>\d+(?:\.\d+)?)/(?P<avg>\d+(?:\.\d+)?)/(?P<max>\d+(?:\.\d+)?)/(?P<jitter>\d+(?:\.\d+)?)\s*ms"
)
_WIN_RTT_RE = re.compile(
    r"Minimum\s*=\s*(?P<min>\d+(?:\.\d+)?)ms,\s*Maximum\s*=\s*(?P<max>\d+(?:\.\d+)?)ms,\s*"
    r"Average\s*=\s*(?P<avg>\d+(?:\.\d+)?)ms",
    re.IGNORECASE,
)
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:%/\[\]-]+$")


@dataclass(slots=True)
class ProbeResult:
    probe_type: str
    timestamp_utc: datetime
    succeeded: bool
    latency_ms: float | None = None
    jitter_ms: float | None = None
    packet_loss_pct: float | None = None
    throughput_mbps: float | None = None
    http_status_code: int | None = None
    captured_headers: dict[str, str] = field(default_factory=dict)
    hops: list[dict[str, Any]] = field(default_factory=list)
    vendor_incident_id: str | None = None
    executed_command: str = ""
    raw_output: str = ""


class ProbePlugin(Protocol):
    name: str

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult: ...


def _validate_target_token(value: str, label: str = "Invalid probe target") -> str:
    cleaned = value.strip()
    if not cleaned or cleaned.startswith("-") or not _SAFE_TOKEN_RE.match(cleaned):
        raise ValueError(f"{label}: {value!r}")
    return cleaned


def parse_target_host_and_port(
    target: str,
    default_port: int | None = None,
) -> tuple[str, int | None]:
    """Parse URL, bare IPv4/IPv6, `[ipv6]:port`, `[ipv6]`, `host:port`, or hostname into `(host, port)`."""
    cleaned = _validate_target_token(target)
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if not parsed.hostname:
            raise ValueError(f"Invalid probe target URL: {target!r}")
        scheme_port = 443 if parsed.scheme == "https" else 80
        resolved_port = parsed.port or (default_port if default_port is not None else scheme_port)
        return _validate_target_token(parsed.hostname), resolved_port

    # Bare IPv4 or bare IPv6 literal (e.g. `8.8.8.8`, `2606:4700:4700::1111`, `::1`)
    try:
        ipaddress.ip_address(cleaned)
        return cleaned, default_port
    except ValueError:
        pass

    # Bracketed IPv6 literal with or without port (`[2606:4700:4700::1111]:443` or `[::1]`)
    if cleaned.startswith("["):
        if "]:" in cleaned:
            raw_host, _, port_part = cleaned[1:].partition("]:")
            ipaddress.ip_address(raw_host)
            return raw_host, int(port_part)
        if cleaned.endswith("]"):
            raw_host = cleaned[1:-1]
            ipaddress.ip_address(raw_host)
            return raw_host, default_port
        raise ValueError(f"Malformed bracketed IPv6 target: {target!r}")

    if ":" in cleaned:
        host_part, _, port_part = cleaned.rpartition(":")
        if not host_part:
            raise ValueError(f"Invalid probe target: {target!r}")
        return _validate_target_token(host_part), int(port_part)

    return cleaned, default_port


def _format_host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _extract_host_from_target(target: str) -> str:
    host, _ = parse_target_host_and_port(target)
    return host


def build_ping_command(
    target: str,
    source_binding: str | None = None,
    count: int = 4,
    timeout_sec: int = 2,
    platform_name: str | None = None,
) -> list[str]:
    host = _extract_host_from_target(target)
    plat = (platform_name or sys.platform).lower()
    pkt_count = str(max(1, int(count)))
    t_sec = max(1, int(timeout_sec))

    if plat.startswith("win"):
        cmd = ["ping", "-n", pkt_count, "-w", str(t_sec * 1000)]
        if source_binding:
            nic = _validate_target_token(source_binding, label="Invalid source_binding")
            try:
                ipaddress.ip_address(nic)
                cmd.extend(["-S", nic])
            except ValueError:
                pass
        cmd.append(host)
        return cmd

    if plat == "darwin":
        cmd = ["ping", "-n", "-c", pkt_count, "-W", str(t_sec * 1000)]
        if source_binding:
            nic = _validate_target_token(source_binding, label="Invalid source_binding")
            try:
                ipaddress.ip_address(nic)
                cmd.extend(["-S", nic])
            except ValueError:
                cmd.extend(["-b", nic])
        cmd.append(host)
        return cmd

    cmd = ["ping", "-n", "-c", pkt_count, "-W", str(t_sec)]
    if source_binding:
        nic = _validate_target_token(source_binding, label="Invalid source_binding")
        cmd.extend(["-I", nic])
    cmd.append(host)
    return cmd


def parse_ping_output(stdout: str, timestamp_utc: datetime | None = None) -> ProbeResult:
    ts = timestamp_utc or datetime.now(UTC)
    loss_match = _LOSS_RE.search(stdout) or _WIN_LOSS_RE.search(stdout)
    loss_pct = float(loss_match.group("loss")) if loss_match else 100.0

    rtt_match = _RTT_RE.search(stdout)
    if rtt_match:
        avg_ms: float | None = float(rtt_match.group("avg"))
        jitter_ms: float | None = float(rtt_match.group("jitter"))
    else:
        win_rtt = _WIN_RTT_RE.search(stdout)
        avg_ms = float(win_rtt.group("avg")) if win_rtt else None
        jitter_ms = (
            round((float(win_rtt.group("max")) - float(win_rtt.group("min"))) / 2.0, 3)
            if win_rtt
            else None
        )

    succeeded = loss_match is not None and loss_pct < 100.0
    return ProbeResult(
        probe_type="icmp",
        timestamp_utc=ts,
        succeeded=succeeded,
        latency_ms=avg_ms,
        jitter_ms=jitter_ms,
        packet_loss_pct=loss_pct,
        raw_output=stdout,
    )


def build_mtr_command(
    target: str,
    source_binding: str | None = None,
    count: int = 5,
) -> list[str]:
    host = _extract_host_from_target(target)
    cmd = ["mtr", "-n", "--json", "-c", str(max(1, int(count)))]
    if source_binding:
        nic = _validate_target_token(source_binding, label="Invalid source_binding")
        try:
            ipaddress.ip_address(nic)
            cmd.extend(["-a", nic])
        except ValueError:
            cmd.extend(["-I", nic])
    cmd.append(host)
    return cmd


def parse_mtr_json_output(stdout: str, timestamp_utc: datetime | None = None) -> ProbeResult:
    ts = timestamp_utc or datetime.now(UTC)
    payload = json.loads(stdout)
    hubs: list[dict[str, Any]] = payload.get("report", {}).get("hubs", [])
    if not hubs:
        return ProbeResult(
            probe_type="mtr",
            timestamp_utc=ts,
            succeeded=False,
            packet_loss_pct=100.0,
            raw_output=stdout,
        )

    final_hop = hubs[-1]
    loss_pct = float(final_hop.get("Loss%", 100.0))
    host_name = str(final_hop.get("host", "???"))
    reachable = host_name != "???" and loss_pct < 100.0
    latency = float(final_hop["Avg"]) if reachable and "Avg" in final_hop else None
    jitter = float(final_hop["StDev"]) if reachable and "StDev" in final_hop else None

    return ProbeResult(
        probe_type="mtr",
        timestamp_utc=ts,
        succeeded=reachable,
        latency_ms=latency,
        jitter_ms=jitter,
        packet_loss_pct=loss_pct,
        hops=hubs,
        raw_output=stdout,
    )


class IcmpPingProbe:
    """Lightweight ICMP RTT & packet loss runner (`ping`)."""

    name = "icmp"

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        count = int(options.get("count", 4))
        timeout_sec = int(options.get("timeout_sec", 2))
        cmd = build_ping_command(target, source_binding=source_binding, count=count, timeout_sec=timeout_sec)
        cmd_str = shlex.join(cmd)
        ts = datetime.now(UTC)
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=count * timeout_sec + 5)
        except TimeoutError:
            proc.kill()
            await proc.communicate()
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output="ICMP probe subprocess timed out.",
            )
        except OSError as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"ICMP ping binary failed to execute: {exc}",
            )
        parsed = parse_ping_output(out_bytes.decode("utf-8", errors="replace"))
        parsed.executed_command = cmd_str
        return parsed


class TcpConnectProbe:
    """Lightweight TCP socket reachability & handshake latency probe."""

    name = "tcp"

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        timeout_sec = float(options.get("timeout_sec", 3.0))
        default_port = int(options.get("port", 443))
        host, parsed_port = parse_target_host_and_port(target, default_port=default_port)
        port = parsed_port if parsed_port is not None else default_port

        local_addr: tuple[str, int] | None = None
        if source_binding:
            try:
                ipaddress.ip_address(source_binding)
                local_addr = (source_binding, 0)
            except ValueError:
                local_addr = None

        ts = datetime.now(UTC)
        hp_label = _format_host_port(host, port)
        cmd_str = f"tcp://{hp_label}" + (f" (bind={source_binding})" if source_binding else "")
        start = time.perf_counter()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, local_addr=local_addr),
                timeout=timeout_sec,
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            writer.close()
            await writer.wait_closed()
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=True,
                latency_ms=round(elapsed_ms, 3),
                packet_loss_pct=0.0,
                executed_command=cmd_str,
                raw_output=f"TCP connect {hp_label} succeeded in {elapsed_ms:.2f} ms",
            )
        except (OSError, TimeoutError) as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"TCP connect {hp_label} failed: {exc}",
            )


class MtrPathProbe:
    """Hop-by-hop path & loss snapshot (`mtr --json`) for carrier arbitration."""

    name = "mtr"

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        count = int(options.get("count", 5))
        cmd = build_mtr_command(target, source_binding=source_binding, count=count)
        cmd_str = shlex.join(cmd)
        ts = datetime.now(UTC)
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out_bytes, err_bytes = await asyncio.wait_for(proc.communicate(), timeout=count * 3 + 10)
        except TimeoutError:
            proc.kill()
            await proc.communicate()
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output="MTR subprocess timed out.",
            )
        except OSError as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"MTR binary unavailable or failed to execute: {exc}",
            )

        stdout = out_bytes.decode("utf-8", errors="replace").strip()
        stderr = err_bytes.decode("utf-8", errors="replace").strip()
        if proc.returncode != 0 or not stdout.startswith("{"):
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=stderr or stdout or f"mtr exited with status {proc.returncode}",
            )
        parsed = parse_mtr_json_output(stdout, timestamp_utc=ts)
        parsed.executed_command = cmd_str
        return parsed


class HttpApiEndpointProbe:
    """Website, SSO OIDC & REST/GraphQL API probe capturing status codes, TTFB & Request-ID headers."""

    name = "http_endpoint"

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        method = str(options.get("method", "GET")).upper()
        expected_codes: list[int] = list(options.get("expected_status_codes", [200]))
        header_names: list[str] = [h.lower() for h in options.get("capture_response_headers", ["x-request-id"])]
        expected_substring: str | None = options.get("expected_body_substring")
        max_resp_ms = options.get("max_response_time_ms")
        timeout_sec = float(options.get("timeout_sec", 10.0))
        if max_resp_ms is not None:
            timeout_sec = max(timeout_sec, float(max_resp_ms) / 1000.0 + 2.0)

        url = target if "://" in target else f"https://{target}"
        cmd_str = f"{method} {url}"
        ts = datetime.now(UTC)
        start = time.perf_counter()

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=timeout_sec,
                follow_redirects=False,
            ) as client:
                resp = await client.request(method, url)
            elapsed_ms = (time.perf_counter() - start) * 1000.0

            captured: dict[str, str] = {}
            for key in header_names:
                val = resp.headers.get(key)
                if val is not None:
                    captured[key] = val

            body_ok = True
            if expected_substring is not None:
                body_ok = expected_substring in resp.text

            succeeded = resp.status_code in expected_codes and body_ok
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=succeeded,
                latency_ms=round(elapsed_ms, 3),
                packet_loss_pct=0.0 if succeeded else 100.0,
                http_status_code=resp.status_code,
                captured_headers=captured,
                executed_command=cmd_str,
                raw_output=f"{method} {url} -> HTTP {resp.status_code} ({elapsed_ms:.1f} ms) headers={captured}",
            )
        except httpx.HTTPError as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"{method} {url} failed: {exc}",
            )


from contextlib import nullcontext

from sla_punk.scheduler import NicProbeLockRegistry


def build_iperf3_command(
    target: str,
    source_binding: str | None = None,
    duration_sec: int = 5,
    max_bitrate_mbps: int = 50,
    udp: bool = False,
    port: int | None = None,
) -> list[str]:
    """Build safe, bandwidth-capped `iperf3 -J` client invocation."""
    explicit_port: int | None = int(port) if port is not None else None
    host, parsed_port = parse_target_host_and_port(target, default_port=None)
    resolved_port = explicit_port if explicit_port is not None else parsed_port

    cmd = ["iperf3", "-J", "-c", host, "-t", str(max(1, int(duration_sec)))]
    if resolved_port is not None:
        cmd.extend(["-p", str(resolved_port)])
    if max_bitrate_mbps > 0:
        cmd.extend(["-b", f"{int(max_bitrate_mbps)}M"])
    if udp:
        cmd.append("-u")
    if source_binding:
        try:
            ipaddress.ip_address(source_binding)
            cmd.extend(["-B", source_binding])
        except ValueError:
            pass
    return cmd


def parse_iperf3_json_output(stdout: str, timestamp_utc: datetime | None = None) -> ProbeResult:
    """Parse `iperf3 -J` TCP or UDP summary output into `ProbeResult`."""
    ts = timestamp_utc or datetime.now(UTC)
    payload = json.loads(stdout)
    if "error" in payload:
        return ProbeResult(
            probe_type="iperf3",
            timestamp_utc=ts,
            succeeded=False,
            packet_loss_pct=100.0,
            raw_output=stdout,
        )

    end_block = payload.get("end", {})
    if "sum_received" in end_block:
        bps = float(end_block["sum_received"].get("bits_per_second", 0.0))
        return ProbeResult(
            probe_type="iperf3",
            timestamp_utc=ts,
            succeeded=bps > 0.0,
            throughput_mbps=round(bps / 1_000_000.0, 3),
            packet_loss_pct=0.0,
            raw_output=stdout,
        )

    udp_sum = end_block.get("sum", {})
    bps = float(udp_sum.get("bits_per_second", 0.0))
    jitter = float(udp_sum["jitter_ms"]) if "jitter_ms" in udp_sum else None
    loss = float(udp_sum.get("lost_percent", 0.0))
    return ProbeResult(
        probe_type="iperf3",
        timestamp_utc=ts,
        succeeded=bps > 0.0 and loss < 100.0,
        throughput_mbps=round(bps / 1_000_000.0, 3),
        jitter_ms=jitter,
        packet_loss_pct=loss,
        raw_output=stdout,
    )


class Iperf3BandwidthProbe:
    """Scheduled, bandwidth-capped throughput/jitter runner (`iperf3 -J`) serialized per NIC."""

    name = "iperf3"

    def __init__(self, lock_registry: NicProbeLockRegistry | None = None) -> None:
        self._lock_registry = lock_registry

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        duration_sec = int(options.get("duration_sec", 5))
        max_bitrate_mbps = int(options.get("max_bitrate_mbps", 50))
        udp = bool(options.get("udp", False))
        port = int(options["port"]) if options.get("port") is not None else None
        cmd = build_iperf3_command(
            target=target,
            source_binding=source_binding,
            duration_sec=duration_sec,
            max_bitrate_mbps=max_bitrate_mbps,
            udp=udp,
            port=port,
        )
        cmd_str = shlex.join(cmd)
        lock_ctx = self._lock_registry.acquire(source_binding) if self._lock_registry else nullcontext()
        ts = datetime.now(UTC)
        async with lock_ctx:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                out_bytes, err_bytes = await asyncio.wait_for(
                    proc.communicate(),
                    timeout=duration_sec + 10,
                )
            except TimeoutError:
                proc.kill()
                await proc.communicate()
                return ProbeResult(
                    probe_type=self.name,
                    timestamp_utc=ts,
                    succeeded=False,
                    packet_loss_pct=100.0,
                    executed_command=cmd_str,
                    raw_output="iperf3 subprocess timed out.",
                )
            except OSError as exc:
                return ProbeResult(
                    probe_type=self.name,
                    timestamp_utc=ts,
                    succeeded=False,
                    packet_loss_pct=100.0,
                    executed_command=cmd_str,
                    raw_output=f"iperf3 binary unavailable or failed to execute: {exc}",
                )

        stdout = out_bytes.decode("utf-8", errors="replace").strip()
        stderr = err_bytes.decode("utf-8", errors="replace").strip()
        if not stdout.startswith("{"):
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=stderr or stdout or f"iperf3 exited with {proc.returncode}",
            )
        parsed = parse_iperf3_json_output(stdout, timestamp_utc=ts)
        parsed.executed_command = cmd_str
        return parsed


import importlib.util
import ssl
import xml.etree.ElementTree as ET
from collections.abc import Awaitable, Callable
from pathlib import Path


class DnsCheckProbe:
    """Async DNS A/AAAA resolution & lookup latency probe (`dns_check`)."""

    name = "dns_check"

    def __init__(self, resolver: Callable[[str], Awaitable[list[str]]] | None = None) -> None:
        self._resolver = resolver

    async def _default_resolve(self, host: str) -> list[str]:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return sorted({str(info[4][0]) for info in infos})

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        host = _extract_host_from_target(target)
        cmd_str = f"dns://A+AAAA/{host}"
        resolver = self._resolver or self._default_resolve
        ts = datetime.now(UTC)
        start = time.perf_counter()
        try:
            addrs = await resolver(host)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            ok = len(addrs) > 0
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=ok,
                latency_ms=round(elapsed_ms, 3),
                packet_loss_pct=0.0 if ok else 100.0,
                executed_command=cmd_str,
                raw_output=f"DNS {host} -> {addrs} ({elapsed_ms:.2f} ms)",
            )
        except OSError as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"DNS resolution failed for {host}: {exc}",
            )


def evaluate_tls_cert_expiry(
    not_after_str: str,
    now_utc: datetime | None = None,
    min_days_remaining: int = 7,
) -> tuple[bool, float]:
    """Parse OpenSSL `notAfter` string (`%b %d %H:%M:%S %Y GMT`) and check days remaining."""
    anchor = now_utc or datetime.now(UTC)
    exp_ts = ssl.cert_time_to_seconds(not_after_str)
    exp_dt = datetime.fromtimestamp(exp_ts, tz=UTC)
    days_left = (exp_dt - anchor).total_seconds() / 86400.0
    return days_left >= float(min_days_remaining), round(days_left, 2)


class TlsCheckProbe:
    """TLS 1.2/1.3 handshake & X.509 certificate expiration check (`tls_check`)."""

    name = "tls_check"

    def _handshake_sync(self, host: str, port: int, timeout_sec: float) -> tuple[float, str]:
        ctx = ssl.create_default_context()
        start = time.perf_counter()
        with (
            socket.create_connection((host, port), timeout=timeout_sec) as sock,
            ctx.wrap_socket(sock, server_hostname=host) as tls_sock,
        ):
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            cert = tls_sock.getpeercert() or {}
            not_after = str(cert.get("notAfter", ""))
            return elapsed_ms, not_after

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        host = _extract_host_from_target(target)
        port = int(options.get("port", 443))
        timeout_sec = float(options.get("timeout_sec", 5.0))
        min_days = int(options.get("min_days_remaining", 7))
        cmd_str = f"tls://{host}:{port} (min_days_remaining={min_days})"
        ts = datetime.now(UTC)
        try:
            elapsed_ms, not_after = await asyncio.to_thread(self._handshake_sync, host, port, timeout_sec)
            if not not_after:
                return ProbeResult(
                    probe_type=self.name,
                    timestamp_utc=ts,
                    succeeded=False,
                    packet_loss_pct=100.0,
                    executed_command=cmd_str,
                    raw_output=f"TLS peer {host}:{port} returned no X.509 certificate.",
                )
            ok, days_left = evaluate_tls_cert_expiry(not_after, now_utc=ts, min_days_remaining=min_days)
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=ok,
                latency_ms=round(elapsed_ms, 3),
                packet_loss_pct=0.0 if ok else 100.0,
                executed_command=cmd_str,
                raw_output=f"TLS {host}:{port} valid={ok} days_remaining={days_left} notAfter={not_after}",
            )
        except (OSError, ssl.SSLError, ValueError) as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"TLS handshake failed for {host}:{port}: {exc}",
            )


class StatusPageFeedProbe:
    """Atom, RSS 2.0, and Statuspage JSON feed monitor capturing active `vendor_incident_id`s."""

    name = "status_page_feed"

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    def _parse_feed(self, body: str) -> tuple[bool, str | None, str]:
        stripped = body.lstrip()
        if stripped.startswith("{"):
            data = json.loads(stripped)
            incidents = data.get("incidents", [])
            for inc in incidents:
                if str(inc.get("status", "")).lower() not in ("resolved", "completed", "postmortem"):
                    inc_id = str(inc.get("id") or inc.get("shortlink") or "active-incident")
                    return False, inc_id, f"Active JSON status incident: {inc.get('name', inc_id)}"
            return True, None, "Vendor JSON status page healthy."

        if "<!DOCTYPE" in stripped.upper() or "<!ENTITY" in stripped.upper():
            raise ValueError("Refusing XML feed containing DTD/ENTITY declarations.")

        root = ET.fromstring(stripped)
        active_keywords = ("investigating", "identified", "monitoring", "degraded", "outage", "elevated")
        resolved_keywords = ("resolved", "completed", "this incident has been resolved")

        entries = root.findall("{http://www.w3.org/2005/Atom}entry") + root.findall(".//item")
        if not entries:
            return True, None, "Feed contains no incident entries."

        latest = entries[0]
        entry_id = (
            latest.findtext("{http://www.w3.org/2005/Atom}id")
            or latest.findtext("guid")
            or latest.findtext("link")
            or "vendor-feed-incident"
        ).strip()
        title = (
            latest.findtext("{http://www.w3.org/2005/Atom}title")
            or latest.findtext("title")
            or ""
        ).strip()
        summary = (
            latest.findtext("{http://www.w3.org/2005/Atom}content")
            or latest.findtext("{http://www.w3.org/2005/Atom}summary")
            or latest.findtext("description")
            or ""
        ).strip()
        combined_lower = f"{title} {summary}".lower()

        if any(rk in combined_lower for rk in resolved_keywords):
            return True, None, f"Latest feed entry resolved: {title}"
        if any(ak in combined_lower for ak in active_keywords):
            return False, entry_id, f"Active vendor incident ({entry_id}): {title}"
        return True, None, f"Feed healthy (latest: {title})"

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        feed_url = str(options.get("status_page_feed_url") or target)
        cmd_str = f"GET {feed_url}"
        ts = datetime.now(UTC)
        start = time.perf_counter()
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=10.0,
                follow_redirects=True,
                max_redirects=3,
            ) as client:
                resp = await client.get(feed_url)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            if resp.status_code != 200:
                return ProbeResult(
                    probe_type=self.name,
                    timestamp_utc=ts,
                    succeeded=False,
                    latency_ms=round(elapsed_ms, 3),
                    http_status_code=resp.status_code,
                    executed_command=cmd_str,
                    raw_output=f"Status feed {feed_url} returned HTTP {resp.status_code}",
                )
            healthy, vendor_inc_id, summary = self._parse_feed(resp.text)
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=healthy,
                latency_ms=round(elapsed_ms, 3),
                packet_loss_pct=0.0 if healthy else 100.0,
                http_status_code=200,
                vendor_incident_id=vendor_inc_id,
                executed_command=cmd_str,
                raw_output=summary,
            )
        except (httpx.HTTPError, ET.ParseError, ValueError) as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"Status feed check failed ({feed_url}): {exc}",
            )


def load_custom_plugins_from_dir(plugins_dir: Path) -> dict[str, ProbePlugin]:
    """Dynamically load drop-in `.py` probe plugins implementing `name: str` and `async def execute(...)`."""
    discovered: dict[str, ProbePlugin] = {}
    if not plugins_dir.is_dir():
        return discovered

    for py_file in sorted(plugins_dir.glob("*.py")):
        if py_file.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"slapunk_ext_{py_file.stem}", py_file)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for attr_name in dir(module):
            obj = getattr(module, attr_name)
            if (
                isinstance(obj, type)
                and hasattr(obj, "name")
                and isinstance(obj.name, str)
                and callable(getattr(obj, "execute", None))
            ):
                instance = obj()
                discovered[instance.name] = instance
    return discovered


def try_bind_socket_to_device(sock: socket.socket, source_binding: str | None) -> bool:
    """Bind a socket to either a source IP or a Linux network interface via `SO_BINDTODEVICE`."""
    if not source_binding:
        return False
    cleaned = _validate_target_token(source_binding, label="Invalid source_binding")
    try:
        ipaddress.ip_address(cleaned)
        sock.bind((cleaned, 0))
        return True
    except ValueError:
        pass
    except OSError:
        return False

    so_bind = getattr(socket, "SO_BINDTODEVICE", None)
    if so_bind is None:
        return False
    try:
        sock.setsockopt(socket.SOL_SOCKET, so_bind, cleaned.encode("ascii") + b"\x00")
        return True
    except OSError:
        return False


class UdpDataPlaneProbe:
    """Active UDP/TWAMP-lite data-plane RTT, inter-packet jitter & loss probe with DSCP (`IP_TOS`) marking."""

    name = "udp_dataplane"

    def _probe_sync(
        self,
        host: str,
        port: int,
        source_binding: str | None,
        count: int,
        timeout_sec: float,
        dscp: int,
        payload_size: int,
    ) -> tuple[list[float], int]:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        family, socktype, proto, _, sockaddr = infos[0]
        rtts_ms: list[float] = []
        tos = (max(0, min(63, dscp)) & 0x3F) << 2

        with socket.socket(family, socktype, proto) as sock:
            sock.settimeout(timeout_sec)
            try_bind_socket_to_device(sock, source_binding)
            if tos > 0:
                try:
                    if family == socket.AF_INET6 and hasattr(socket, "IPV6_TCLASS"):
                        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, tos)
                    else:
                        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
                except OSError:
                    pass

            for seq in range(count):
                prefix = f"SLAPUNK-TWAMP:{seq}:{time.time_ns()}:".encode("ascii")
                pkt = prefix.ljust(payload_size, b"X")[:payload_size]
                t0 = time.perf_counter()
                try:
                    sock.sendto(pkt, sockaddr)
                    reply, _ = sock.recvfrom(max(2048, payload_size + 64))
                    if reply:
                        rtts_ms.append((time.perf_counter() - t0) * 1000.0)
                except (TimeoutError, OSError):
                    # FCC CAF DA 18-710 methodology: timeouts MUST be counted as lost packets, never discarded
                    continue

        return rtts_ms, count

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        count = max(1, int(options.get("count", 5)))
        timeout_sec = float(options.get("timeout_sec", 1.5))
        dscp = int(options.get("dscp", 0))
        payload_size = max(24, min(1400, int(options.get("payload_size", 64))))
        default_port = int(options.get("port", 862))  # RFC 5357 TWAMP default UDP reflector port
        host, parsed_port = parse_target_host_and_port(target, default_port=default_port)
        port = parsed_port if parsed_port is not None else default_port
        hp_label = _format_host_port(host, port)

        cmd_str = f"udp://{hp_label} (count={count}, dscp={dscp})" + (
            f" (bind={source_binding})" if source_binding else ""
        )
        ts = datetime.now(UTC)
        try:
            rtts, total_sent = await asyncio.to_thread(
                self._probe_sync,
                host,
                port,
                source_binding,
                count,
                timeout_sec,
                dscp,
                payload_size,
            )
        except OSError as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"UDP data-plane probe {hp_label} failed: {exc}",
            )

        received = len(rtts)
        loss_pct = round(((total_sent - received) / total_sent) * 100.0, 3)
        avg_ms = round(sum(rtts) / received, 3) if received > 0 else None
        if received >= 2:
            diffs = [abs(rtts[idx] - rtts[idx - 1]) for idx in range(1, received)]
            jitter_ms: float | None = round(sum(diffs) / len(diffs), 3)
        elif received == 1:
            jitter_ms = 0.0
        else:
            jitter_ms = None

        ok = received > 0
        return ProbeResult(
            probe_type=self.name,
            timestamp_utc=ts,
            succeeded=ok,
            latency_ms=avg_ms,
            jitter_ms=jitter_ms,
            packet_loss_pct=loss_pct,
            executed_command=cmd_str,
            raw_output=(
                f"UDP TWAMP-lite {host}:{port} dscp={dscp}: {total_sent} sent, {received} received, "
                f"{loss_pct:g}% packet loss, avg_rtt={avg_ms} ms, jitter={jitter_ms} ms"
            ),
        )


def build_ecmp_trace_command(
    target: str,
    source_binding: str | None = None,
    count: int = 5,
    fixed_port: int = 33434,
    fixed_src_port: int = 44444,
) -> list[str]:
    """Build Paris/Dublin ECMP-locked UDP flow traceroute (`trip` or constant-5-tuple `mtr --udp`)."""
    host = _extract_host_from_target(target)
    if shutil.which("trip"):
        cmd = [
            "trip",
            host,
            "--mode",
            "json",
            "-C",
            str(max(1, int(count))),
            "--multipath-strategy",
            "paris",
            "--udp",
            "-P",
            str(int(fixed_port)),
            "-S",
            str(int(fixed_src_port)),
        ]
        if source_binding:
            nic = _validate_target_token(source_binding, label="Invalid source_binding")
            try:
                ipaddress.ip_address(nic)
                cmd.extend(["-A", nic])
            except ValueError:
                cmd.extend(["-I", nic])
        return cmd

    cmd = [
        "mtr",
        "-n",
        "--json",
        "--udp",
        "-c",
        str(max(1, int(count))),
        "-P",
        str(int(fixed_port)),
        "-L",
        str(int(fixed_src_port)),
    ]
    if source_binding:
        nic = _validate_target_token(source_binding, label="Invalid source_binding")
        try:
            ipaddress.ip_address(nic)
            cmd.extend(["-a", nic])
        except ValueError:
            cmd.extend(["-I", nic])
    cmd.append(host)
    return cmd


def parse_trippy_json_output(stdout: str, timestamp_utc: datetime | None = None) -> ProbeResult:
    """Parse `trip --mode json` Paris/Dublin ECMP flow-traceroute JSON report into `ProbeResult`."""
    ts = timestamp_utc or datetime.now(UTC)
    payload = json.loads(stdout)
    if "report" in payload:
        mtr_res = parse_mtr_json_output(stdout, timestamp_utc=ts)
        mtr_res.probe_type = "ecmp_trace"
        return mtr_res

    hops: list[dict[str, Any]] = payload.get("hops", [])
    if not hops:
        return ProbeResult(
            probe_type="ecmp_trace",
            timestamp_utc=ts,
            succeeded=False,
            packet_loss_pct=100.0,
            raw_output=stdout,
        )

    final_hop = hops[-1]
    loss_pct = float(final_hop.get("loss_pct", 100.0))
    hosts = final_hop.get("hosts") or []
    reachable = bool(hosts) and str(hosts[0]) != "???" and loss_pct < 100.0
    avg_val = final_hop.get("avg_ms", final_hop.get("avg"))
    jitter_val = final_hop.get("stddev_ms", final_hop.get("stddev"))
    latency = float(avg_val) if reachable and avg_val is not None else None
    jitter = float(jitter_val) if reachable and jitter_val is not None else None

    return ProbeResult(
        probe_type="ecmp_trace",
        timestamp_utc=ts,
        succeeded=reachable,
        latency_ms=latency,
        jitter_ms=jitter,
        packet_loss_pct=loss_pct,
        hops=hops,
        raw_output=stdout,
    )


class EcmpFlowTraceProbe:
    """Paris/Dublin ECMP-locked flow traceroute (`trip` or constant-5-tuple `mtr --udp`)."""

    name = "ecmp_trace"

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        count = int(options.get("count", 5))
        fixed_port = int(options.get("fixed_port", 33434))
        fixed_src_port = int(options.get("fixed_src_port", 44444))
        cmd = build_ecmp_trace_command(
            target,
            source_binding=source_binding,
            count=count,
            fixed_port=fixed_port,
            fixed_src_port=fixed_src_port,
        )
        cmd_str = shlex.join(cmd)
        ts = datetime.now(UTC)
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            out_bytes, err_bytes = await asyncio.wait_for(proc.communicate(), timeout=count * 3 + 10)
        except (OSError, TimeoutError) as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"ECMP flow traceroute failed: {exc}",
            )

        stdout = out_bytes.decode("utf-8", errors="replace").strip()
        stderr = err_bytes.decode("utf-8", errors="replace").strip()
        if proc.returncode != 0 or not stdout.startswith("{"):
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=stderr or stdout or f"ecmp_trace exited with status {proc.returncode}",
            )
        parsed = parse_trippy_json_output(stdout, timestamp_utc=ts)
        parsed.executed_command = cmd_str
        return parsed


_ETHR_NUM_RE = re.compile(r"^\s*(?P<num>\d+(?:\.\d+)?)\s*(?P<unit>[A-Za-z/]*)\s*$")


def build_ethr_command(
    target: str,
    test_type: str = "l",
    protocol: str = "tcp",
    duration_sec: int = 5,
) -> list[str]:
    """Build Microsoft `ethr` client invocation (Azure VM / ExpressRoute latency, PPS, CPS & bandwidth)."""
    host = _extract_host_from_target(target)
    t_clean = test_type.strip().lower()
    p_clean = protocol.strip().lower()
    if t_clean not in {"b", "c", "p", "l"}:
        raise ValueError(f"Unsupported ethr test_type: {test_type!r}")
    if p_clean not in {"tcp", "udp", "icmp", "http"}:
        raise ValueError(f"Unsupported ethr protocol: {protocol!r}")
    return ["ethr", "-c", host, "-t", t_clean, "-p", p_clean, "-d", f"{max(1, int(duration_sec))}s"]


def _parse_ethr_duration_ms(raw_val: str) -> float | None:
    m = _ETHR_NUM_RE.match(raw_val)
    if not m:
        return None
    val = float(m.group("num"))
    unit = m.group("unit").lower()
    if unit in ("us", "µs"):
        return round(val / 1000.0, 4)
    if unit == "s":
        return round(val * 1000.0, 4)
    return round(val, 4)


def _parse_ethr_bandwidth_mbps(raw_val: str) -> float | None:
    m = _ETHR_NUM_RE.match(raw_val)
    if not m:
        return None
    val = float(m.group("num"))
    unit = m.group("unit").lower()
    if unit.startswith("g"):
        return round(val * 1000.0, 3)
    if unit.startswith("k"):
        return round(val / 1000.0, 3)
    return round(val, 3)


def parse_ethr_json_output(stdout: str, timestamp_utc: datetime | None = None) -> ProbeResult:
    """Parse Microsoft `ethr` JSON/JSONL output lines into `ProbeResult`."""
    ts = timestamp_utc or datetime.now(UTC)
    latencies: list[float] = []
    bandwidths: list[float] = []

    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if "Avg" in obj and isinstance(obj["Avg"], str):
            ms = _parse_ethr_duration_ms(obj["Avg"])
            if ms is not None:
                latencies.append(ms)
        if "Bandwidth" in obj and isinstance(obj["Bandwidth"], str):
            mbps = _parse_ethr_bandwidth_mbps(obj["Bandwidth"])
            if mbps is not None:
                bandwidths.append(mbps)

    ok = bool(latencies or bandwidths)
    avg_lat = round(sum(latencies) / len(latencies), 3) if latencies else None
    avg_bw = round(sum(bandwidths) / len(bandwidths), 3) if bandwidths else None
    return ProbeResult(
        probe_type="ethr",
        timestamp_utc=ts,
        succeeded=ok,
        latency_ms=avg_lat,
        throughput_mbps=avg_bw,
        packet_loss_pct=0.0 if ok else 100.0,
        raw_output=stdout,
    )


class EthrNetworkProbe:
    """Microsoft `ethr` active network SLA probe (`ethr -c`) serialized per NIC."""

    name = "ethr"

    def __init__(self, lock_registry: NicProbeLockRegistry | None = None) -> None:
        self._lock_registry = lock_registry

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        test_type = str(options.get("test_type", "l"))
        protocol = str(options.get("protocol", "tcp"))
        duration_sec = int(options.get("duration_sec", 5))
        cmd = build_ethr_command(target, test_type=test_type, protocol=protocol, duration_sec=duration_sec)
        cmd_str = shlex.join(cmd)
        lock_ctx = self._lock_registry.acquire(source_binding) if self._lock_registry else nullcontext()
        ts = datetime.now(UTC)
        try:
            async with lock_ctx:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                out_bytes, err_bytes = await asyncio.wait_for(proc.communicate(), timeout=duration_sec + 10)
        except (OSError, TimeoutError) as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"ethr execution failed: {exc}",
            )

        stdout = out_bytes.decode("utf-8", errors="replace").strip()
        stderr = err_bytes.decode("utf-8", errors="replace").strip()
        parsed = parse_ethr_json_output(stdout, timestamp_utc=ts)
        if not parsed.succeeded and stderr:
            parsed.raw_output = stderr
        parsed.executed_command = cmd_str
        return parsed


class OidcDeepHealthProbe:
    """Multi-step OIDC health probe (`/.well-known/openid-configuration` -> `jwks_uri` + `token_endpoint`, `BKL-04`)."""

    name = "oidc_deep_health"

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        url = target if "://" in target else f"https://{target}"
        header_names = [
            h.lower()
            for h in options.get(
                "capture_response_headers",
                ["x-ms-request-id", "x-okta-request-id", "x-request-id", "alt-svc"],
            )
        ]
        cmd_str = f"OIDC_DEEP(discovery+jwks+token) {url}"
        ts = datetime.now(UTC)
        start = time.perf_counter()
        captured: dict[str, str] = {}

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=10.0,
                follow_redirects=True,
            ) as client:
                disc_resp = await client.get(url)
                for hk in header_names:
                    if disc_resp.headers.get(hk):
                        captured[hk] = disc_resp.headers[hk]
                if disc_resp.status_code != 200:
                    return ProbeResult(
                        probe_type=self.name,
                        timestamp_utc=ts,
                        succeeded=False,
                        packet_loss_pct=100.0,
                        http_status_code=disc_resp.status_code,
                        captured_headers=captured,
                        executed_command=cmd_str,
                        raw_output=f"OIDC discovery {url} failed with HTTP {disc_resp.status_code}",
                    )
                disc_json = disc_resp.json()
                jwks_uri = str(disc_json.get("jwks_uri") or "")
                token_ep = str(disc_json.get("token_endpoint") or "")
                if not jwks_uri.startswith(("https://", "http://")) or not token_ep.startswith(("https://", "http://")):
                    return ProbeResult(
                        probe_type=self.name,
                        timestamp_utc=ts,
                        succeeded=False,
                        packet_loss_pct=100.0,
                        http_status_code=200,
                        captured_headers=captured,
                        executed_command=cmd_str,
                        raw_output=f"OIDC discovery missing jwks_uri ({jwks_uri!r}) or token_endpoint ({token_ep!r})",
                    )

                jwks_resp = await client.get(jwks_uri)
                if jwks_resp.status_code != 200:
                    return ProbeResult(
                        probe_type=self.name,
                        timestamp_utc=ts,
                        succeeded=False,
                        packet_loss_pct=100.0,
                        http_status_code=jwks_resp.status_code,
                        captured_headers=captured,
                        executed_command=cmd_str,
                        raw_output=f"OIDC jwks_uri {jwks_uri} failed with HTTP {jwks_resp.status_code}",
                    )
                keys = jwks_resp.json().get("keys")
                if not isinstance(keys, list) or len(keys) == 0:
                    return ProbeResult(
                        probe_type=self.name,
                        timestamp_utc=ts,
                        succeeded=False,
                        packet_loss_pct=100.0,
                        http_status_code=200,
                        captured_headers=captured,
                        executed_command=cmd_str,
                        raw_output=f"OIDC jwks_uri {jwks_uri} returned empty signing key set",
                    )

                tok_resp = await client.post(
                    token_ep,
                    data={
                        "grant_type": "authorization_code",
                        "client_id": "slapunk-synthetic-health",
                        "code": "syntheticprobe",
                    },
                )
                for hk in header_names:
                    if tok_resp.headers.get(hk):
                        captured[hk] = tok_resp.headers[hk]
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                # Unauthenticated synthetic probe expects 400/401/403 (or 200); HTTP 5xx indicates IdP token outage!
                tok_ok = tok_resp.status_code in (200, 400, 401, 403)
                return ProbeResult(
                    probe_type=self.name,
                    timestamp_utc=ts,
                    succeeded=tok_ok,
                    latency_ms=round(elapsed_ms, 3),
                    packet_loss_pct=0.0 if tok_ok else 100.0,
                    http_status_code=tok_resp.status_code,
                    captured_headers=captured,
                    executed_command=cmd_str,
                    raw_output=(
                        f"OIDC deep check {url}: discovery=200, jwks=200 ({len(keys)} keys), "
                        f"token_endpoint={tok_resp.status_code} ({elapsed_ms:.1f} ms) headers={captured}"
                    ),
                )
        except (httpx.HTTPError, ValueError) as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                captured_headers=captured,
                executed_command=cmd_str,
                raw_output=f"OIDC deep check {url} failed: {exc}",
            )


_PROBE_REQUIRED_BINARIES: dict[str, tuple[tuple[str, ...], str]] = {
    "icmp": (("ping",), "Install `iputils-ping` (Linux) or ensure `ping` is on PATH."),
    "mtr": (("mtr",), "Install `mtr-tiny` / `mtr` so Stage-2 hop-by-hop arbitration traces can run."),
    "ecmp_trace": (("trip", "mtr"), "Install `trippy` (`trip`) or `mtr-tiny` (`mtr`) for ECMP flow traces."),
    "iperf3": (("iperf3",), "Install `iperf3` so scheduled heavy bandwidth SLA probes can run."),
    "ethr": (("ethr",), "Install Microsoft `ethr` on PATH for `ethr` probes."),
}


def check_probe_binaries_preflight(contracts: list[Any]) -> list[str]:
    """Check upfront whether active contracts reference external diagnostic binaries missing from PATH."""
    needed_probes: set[str] = set()
    for c in contracts:
        p_cfg = getattr(c, "probe_config", None)
        if p_cfg is None or not getattr(p_cfg, "is_probe_ready", False):
            continue
        needed_probes.update(getattr(p_cfg, "lightweight_probes", []) or [])
        needed_probes.update(getattr(p_cfg, "heavy_probes", []) or [])

    warnings: list[str] = []
    for probe_name in sorted(needed_probes):
        req = _PROBE_REQUIRED_BINARIES.get(probe_name)
        if req is None:
            continue
        candidate_bins, hint = req
        if not any(shutil.which(b) for b in candidate_bins):
            bins_str = " or ".join(f"`{b}`" for b in candidate_bins)
            warnings.append(f"Probe `{probe_name}` requires {bins_str} on PATH, which was not found. {hint}")
    return warnings


def get_probe_plugin(name: str, plugins_dir: Path | None = None) -> ProbePlugin:
    """Resolve a built-in or third-party `plugins/` probe runner by identifier."""
    registry: dict[str, ProbePlugin] = {
        "icmp": IcmpPingProbe(),
        "tcp": TcpConnectProbe(),
        "mtr": MtrPathProbe(),
        "ecmp_trace": EcmpFlowTraceProbe(),
        "udp_dataplane": UdpDataPlaneProbe(),
        "http_endpoint": HttpApiEndpointProbe(),
        "oidc_deep_health": OidcDeepHealthProbe(),
        "iperf3": Iperf3BandwidthProbe(),
        "ethr": EthrNetworkProbe(),
        "dns_check": DnsCheckProbe(),
        "tls_check": TlsCheckProbe(),
        "status_page_feed": StatusPageFeedProbe(),
    }
    if plugins_dir is not None:
        registry.update(load_custom_plugins_from_dir(plugins_dir))
    if name not in registry:
        raise KeyError(f"Unknown probe plugin: {name!r}")
    return registry[name]
