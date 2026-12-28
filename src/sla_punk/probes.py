# SPDX-License-Identifier: AGPL-3.0-or-later
"""Circuit, SSO, Website & API Probe Plugin Registry and Subprocess/Async Runners."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shlex
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urlparse

import httpx

_LOSS_RE = re.compile(r"(?P<loss>\d+(?:\.\d+)?)%\s+packet\s+loss")
_RTT_RE = re.compile(
    r"(?:rtt|round-trip)\s+min/avg/max/(?:mdev|stddev)\s*=\s*"
    r"(?P<min>\d+(?:\.\d+)?)/(?P<avg>\d+(?:\.\d+)?)/(?P<max>\d+(?:\.\d+)?)/(?P<jitter>\d+(?:\.\d+)?)\s*ms"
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


def _extract_host_from_target(target: str) -> str:
    cleaned = _validate_target_token(target)
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if not parsed.hostname:
            raise ValueError(f"Invalid probe target URL: {target!r}")
        return _validate_target_token(parsed.hostname)
    if ":" in cleaned and not cleaned.startswith("["):
        host, _, _ = cleaned.rpartition(":")
        if host and "." in host:
            return _validate_target_token(host)
    return cleaned


def build_ping_command(
    target: str,
    source_binding: str | None = None,
    count: int = 4,
    timeout_sec: int = 2,
) -> list[str]:
    host = _extract_host_from_target(target)
    cmd = ["ping", "-n", "-c", str(max(1, int(count))), "-W", str(max(1, int(timeout_sec)))]
    if source_binding:
        nic = _validate_target_token(source_binding, label="Invalid source_binding")
        cmd.extend(["-I", nic])
    cmd.append(host)
    return cmd


def parse_ping_output(stdout: str, timestamp_utc: datetime | None = None) -> ProbeResult:
    ts = timestamp_utc or datetime.now(UTC)
    loss_match = _LOSS_RE.search(stdout)
    loss_pct = float(loss_match.group("loss")) if loss_match else 100.0

    rtt_match = _RTT_RE.search(stdout)
    avg_ms = float(rtt_match.group("avg")) if rtt_match else None
    jitter_ms = float(rtt_match.group("jitter")) if rtt_match else None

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
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            out_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=count * timeout_sec + 5)
        except TimeoutError:
            proc.kill()
            await proc.communicate()
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=datetime.now(UTC),
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output="ICMP probe subprocess timed out.",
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
        cleaned = _validate_target_token(target)

        if "://" in cleaned:
            parsed = urlparse(cleaned)
            host = _validate_target_token(parsed.hostname or "")
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        elif ":" in cleaned and not cleaned.startswith("["):
            host_part, _, port_part = cleaned.rpartition(":")
            host = _validate_target_token(host_part)
            port = int(port_part)
        else:
            host = cleaned
            port = default_port

        local_addr: tuple[str, int] | None = None
        if source_binding:
            try:
                ipaddress.ip_address(source_binding)
                local_addr = (source_binding, 0)
            except ValueError:
                local_addr = None

        ts = datetime.now(UTC)
        cmd_str = f"tcp://{host}:{port}" + (f" (bind={source_binding})" if source_binding else "")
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
                raw_output=f"TCP connect {host}:{port} succeeded in {elapsed_ms:.2f} ms",
            )
        except (OSError, TimeoutError) as exc:
            return ProbeResult(
                probe_type=self.name,
                timestamp_utc=ts,
                succeeded=False,
                packet_loss_pct=100.0,
                executed_command=cmd_str,
                raw_output=f"TCP connect {host}:{port} failed: {exc}",
            )


class MtrPathProbe:
    """Hop-by-hop path & loss snapshot (`mtr --json`) for carrier arbitration."""

    name = "mtr"

    async def execute(self, target: str, source_binding: str | None = None, **options: Any) -> ProbeResult:
        count = int(options.get("count", 5))
        cmd = build_mtr_command(target, source_binding=source_binding, count=count)
        cmd_str = shlex.join(cmd)
        ts = datetime.now(UTC)
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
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
) -> list[str]:
    """Build safe, bandwidth-capped `iperf3 -J` client invocation."""
    cleaned = _validate_target_token(target)
    port: int | None = None
    if ":" in cleaned and not cleaned.startswith("["):
        host_part, _, port_part = cleaned.rpartition(":")
        host = _validate_target_token(host_part)
        port = int(port_part)
    else:
        host = cleaned

    cmd = ["iperf3", "-J", "-c", host, "-t", str(max(1, int(duration_sec)))]
    if port is not None:
        cmd.extend(["-p", str(port)])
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
        cmd = build_iperf3_command(
            target=target,
            source_binding=source_binding,
            duration_sec=duration_sec,
            max_bitrate_mbps=max_bitrate_mbps,
            udp=udp,
        )
        cmd_str = shlex.join(cmd)
        lock_ctx = self._lock_registry.acquire(source_binding) if self._lock_registry else nullcontext()
        ts = datetime.now(UTC)
        async with lock_ctx:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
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
import socket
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
            async with httpx.AsyncClient(transport=self._transport, timeout=10.0) as client:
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


def get_probe_plugin(name: str, plugins_dir: Path | None = None) -> ProbePlugin:
    """Resolve a built-in or third-party `plugins/` probe runner by identifier."""
    registry: dict[str, ProbePlugin] = {
        "icmp": IcmpPingProbe(),
        "tcp": TcpConnectProbe(),
        "mtr": MtrPathProbe(),
        "http_endpoint": HttpApiEndpointProbe(),
        "iperf3": Iperf3BandwidthProbe(),
        "dns_check": DnsCheckProbe(),
        "tls_check": TlsCheckProbe(),
        "status_page_feed": StatusPageFeedProbe(),
    }
    if plugins_dir is not None:
        registry.update(load_custom_plugins_from_dir(plugins_dir))
    if name not in registry:
        raise KeyError(f"Unknown probe plugin: {name!r}")
    return registry[name]
