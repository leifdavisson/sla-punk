# SPDX-License-Identifier: AGPL-3.0-or-later
"""Two-Stage Automatic Contract-Driven SLA Monitor & Background Daemon Worker."""

from __future__ import annotations

import asyncio
import html
import os
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx

from sla_punk.auth_and_mail import decrypt_secret
from sla_punk.evidence import (
    ArbitrationEvidenceBundle,
    compute_contract_sha256,
    current_vantage_hostname,
    derive_ed25519_private_key_pem_from_master_key,
    freeze_evidence_bundle,
    read_local_ntp_status,
)
from sla_punk.exporters import (
    WebhookTargetType,
    build_evidence_witness_receipt,
    build_webhook_payload,
    dispatch_webhook_with_retry,
)
from sla_punk.incidents import (
    IncidentRecord,
    IncidentTracker,
    compute_claim_deadlines,
    estimate_service_credit,
)
from sla_punk.notifications import (
    DueReminder,
    GoogleSmtpRelayConfig,
    M365GraphMailConfig,
    build_breach_notification_packages,
    evaluate_due_reminders,
    send_via_google_workspace_relay,
    send_via_m365_graph,
)
from sla_punk.probes import ProbePlugin, ProbeResult, get_probe_plugin
from sla_punk.reporting import prune_and_rollup_raw_metrics
from sla_punk.scheduler import (
    MaintenanceWindow,
    NicProbeLockRegistry,
    OutageCause,
    classify_outage_cause,
    compute_staggered_offsets,
    is_in_maintenance_window,
)
from sla_punk.schema import MonitoredServiceContract, ServiceCategory

_STAGE2_PROBES = {"mtr", "status_page_feed"}
_CIRCUIT_CATEGORIES = {ServiceCategory.ISP_CIRCUIT, ServiceCategory.PRIVATE_CIRCUIT}


def select_routine_and_escalation_probes(
    contract: MonitoredServiceContract,
) -> tuple[list[str], list[str]]:
    """Derive Stage 1 (routine tick) and Stage 2 (on-anomaly proof) probes from a contract YAML."""
    configured = list(contract.probe_config.lightweight_probes)
    has_feed_url = bool(
        contract.probe_config.http_config and contract.probe_config.http_config.status_page_feed_url
    )

    if not configured:
        if contract.service_category in _CIRCUIT_CATEGORIES:
            return ["icmp", "tcp"], ["mtr"]
        escalation = ["status_page_feed"] if has_feed_url else []
        return ["http_endpoint", "dns_check", "tls_check"], escalation

    routine = [p for p in configured if p not in _STAGE2_PROBES]
    escalation = [p for p in configured if p in _STAGE2_PROBES]
    if has_feed_url and "status_page_feed" not in escalation:
        escalation.append("status_page_feed")

    if not routine:
        return configured, []
    return routine, escalation


def evaluate_probe_against_sla_targets(
    result: ProbeResult,
    contract: MonitoredServiceContract,
) -> tuple[bool, list[str]]:
    """Evaluate a ProbeResult against both hard reachability and contractual SLA degradation ceilings."""
    reasons: list[str] = []
    targets = contract.sla_targets
    http_cfg = contract.probe_config.http_config

    if not result.succeeded:
        reasons.append(f"Probe `{result.probe_type}` failed reachability/status check.")

    if (
        result.latency_ms is not None
        and targets.max_latency_ms is not None
        and result.latency_ms > targets.max_latency_ms
    ):
        reasons.append(
            f"Latency {result.latency_ms:.2f} ms exceeded contractual max {targets.max_latency_ms:g} ms."
        )

    if (
        result.probe_type == "http_endpoint"
        and result.latency_ms is not None
        and http_cfg is not None
        and http_cfg.max_response_time_ms is not None
        and result.latency_ms > float(http_cfg.max_response_time_ms)
    ):
        reasons.append(
            f"HTTP response time {result.latency_ms:.2f} ms exceeded contractual max "
            f"{http_cfg.max_response_time_ms} ms."
        )

    if (
        result.packet_loss_pct is not None
        and targets.max_packet_loss_pct is not None
        and result.packet_loss_pct > targets.max_packet_loss_pct
    ):
        reasons.append(
            f"Packet loss {result.packet_loss_pct:.2f}% exceeded contractual max {targets.max_packet_loss_pct:g}%."
        )

    if (
        result.jitter_ms is not None
        and targets.max_jitter_ms is not None
        and result.jitter_ms > targets.max_jitter_ms
    ):
        reasons.append(
            f"Jitter {result.jitter_ms:.2f} ms exceeded contractual max {targets.max_jitter_ms:g} ms."
        )

    if (
        result.throughput_mbps is not None
        and targets.min_throughput_mbps is not None
        and result.throughput_mbps < targets.min_throughput_mbps
    ):
        reasons.append(
            f"Throughput {result.throughput_mbps:.2f} Mbps fell below contractual min {targets.min_throughput_mbps:g} Mbps."
        )

    return len(reasons) == 0, reasons


def evaluate_rolling_http_error_rate(
    results: list[ProbeResult],
    contract: MonitoredServiceContract,
) -> tuple[bool, float | None, str | None]:
    """Evaluate rolling HTTP error percentage across recent `http_endpoint` samples."""
    max_err_pct = contract.sla_targets.max_http_error_rate_pct
    http_samples = [r for r in results if r.probe_type == "http_endpoint"]
    if not http_samples:
        return True, None, None

    failed = sum(1 for r in http_samples if not r.succeeded)
    rate_pct = round((failed / len(http_samples)) * 100.0, 4)
    if max_err_pct is not None and rate_pct > max_err_pct:
        return (
            False,
            rate_pct,
            f"Rolling HTTP error rate {rate_pct:.2f}% exceeded contractual max {max_err_pct:g}%.",
        )
    return True, rate_pct, None


class AutomaticSlaMonitor:
    """Continuously executes contract-driven staggered probes, Stage 2 proof escalation, and alerts."""

    def __init__(
        self,
        storage: Any,
        master_key: str,
        maintenance_windows: list[MaintenanceWindow] | None = None,
        probe_resolver: Callable[[str], ProbePlugin] | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
        recovery_consecutive_healthy: int = 3,
        merge_flapping_window_sec: int = 900,
        max_warn_ntp_offset_ms: float = 250.0,
        min_same_interface_gap_sec: int = 15,
        raw_retention_days: int = 90,
    ) -> None:
        self.storage = storage
        self.master_key = master_key
        self.maintenance_windows = maintenance_windows or []
        self._resolve_probe = probe_resolver or get_probe_plugin
        self._http_transport = http_transport
        self.recovery_consecutive_healthy = recovery_consecutive_healthy
        self.merge_flapping_window_sec = merge_flapping_window_sec
        self.max_warn_ntp_offset_ms = max_warn_ntp_offset_ms
        self.min_same_interface_gap_sec = min_same_interface_gap_sec
        self.raw_retention_days = raw_retention_days
        self._nic_locks = NicProbeLockRegistry()
        self._trackers: dict[str, IncidentTracker] = {}
        self._staged_logs: dict[str, list[str]] = {}
        self._last_healthy_log: dict[str, str] = {}
        self._sent_reminder_keys: set[tuple[str, str]] = set()
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def _active_maintenance_windows(self) -> list[MaintenanceWindow]:
        combined = list(self.maintenance_windows)
        if hasattr(self.storage, "list_maintenance_windows"):
            for row in self.storage.list_maintenance_windows():
                combined.append(
                    MaintenanceWindow(
                        service_id=str(row["service_identifier"]),
                        start_utc=datetime.fromisoformat(str(row["start_utc"])),
                        end_utc=datetime.fromisoformat(str(row["end_utc"])),
                        reason=str(row.get("reason") or ""),
                    )
                )
        return combined

    def _tracker_for(self, contract: MonitoredServiceContract) -> IncidentTracker:
        sid = contract.service_identifier
        existing = self._trackers.get(sid)
        needed = contract.probe_config.breach_consecutive_failures
        if existing is None or existing.breach_consecutive_failures != needed:
            existing = IncidentTracker(
                breach_consecutive_failures=needed,
                recovery_consecutive_healthy=self.recovery_consecutive_healthy,
                merge_flapping_window_sec=self.merge_flapping_window_sec,
            )
            self._trackers[sid] = existing
        return existing

    async def _send_email_via_active_relay(
        self,
        recipients: list[str],
        subject: str,
        body_html: str,
        attachments: list[tuple[str, bytes]],
    ) -> None:
        relay = self.storage.get_mail_relay_config()
        if relay is None or relay["transport"] == "none":
            return

        cfg = relay["config"]
        secret = decrypt_secret(relay["encrypted_secret"], self.master_key) if relay["encrypted_secret"] else ""
        if relay["transport"] == "m365_graph":
            await send_via_m365_graph(
                M365GraphMailConfig(
                    tenant_id=cfg["tenant_id"],
                    client_id=cfg["client_id"],
                    client_secret=secret,
                    from_mailbox=cfg["from_mailbox"],
                ),
                recipients=recipients,
                subject=subject,
                body_html=body_html,
                attachments=attachments,
                transport=self._http_transport,
            )
        elif relay["transport"] == "google_workspace_relay":
            await send_via_google_workspace_relay(
                GoogleSmtpRelayConfig(
                    host=cfg["host"],
                    port=int(cfg["port"]),
                    from_address=cfg["from_address"],
                    use_starttls=bool(cfg.get("use_starttls", True)),
                    use_implicit_tls=bool(cfg.get("use_implicit_tls", False)),
                    username=cfg["from_address"] if secret else None,
                    password=secret or None,
                ),
                recipients=recipients,
                subject=subject,
                body_html=body_html,
                attachments=attachments,
            )

    async def _dispatch_packages_via_active_relay(
        self,
        contract: MonitoredServiceContract,
        incident: IncidentRecord,
        bundles: list[ArbitrationEvidenceBundle],
    ) -> None:
        relay = self.storage.get_mail_relay_config()
        if relay is None or relay["transport"] == "none":
            return

        monthly_uptime = max(0.0, 100.0 - (incident.downtime_minutes / 43200.0) * 100.0)
        credit_est = estimate_service_credit(
            incident.downtime_minutes,
            monthly_uptime,
            contract,
            single_incident_minutes=incident.downtime_minutes,
        )
        anchor_dt = incident.resolved_at_utc or incident.last_failure_utc
        deadlines = compute_claim_deadlines(anchor_dt, contract.credit_rules)
        packages = build_breach_notification_packages(
            contract=contract,
            incident=incident,
            evidence_bundles=bundles,
            credit_estimate=credit_est,
            deadlines=deadlines,
        )
        for pkg in packages:
            raw_atts = [(att.filename, att.content) for att in pkg.attachments]
            await self._send_email_via_active_relay(pkg.recipients, pkg.subject, pkg.body_html, raw_atts)

    async def _dispatch_webhooks_for_incident(
        self,
        contract: MonitoredServiceContract,
        incident: IncidentRecord,
        event_state: str = "breach",
    ) -> None:
        if not hasattr(self.storage, "list_webhook_targets"):
            return
        targets = self.storage.list_webhook_targets(only_enabled=True)
        if not targets:
            return

        monthly_uptime = max(0.0, 100.0 - (incident.downtime_minutes / 43200.0) * 100.0)
        credit_est = estimate_service_credit(
            incident.downtime_minutes,
            monthly_uptime,
            contract,
            single_incident_minutes=incident.downtime_minutes,
        )
        if not credit_est.eligible:
            credit_str = "Best-Effort / $0.00"
        elif credit_est.credit_unit == "service_days":
            credit_str = f"{credit_est.credit_amount:g} service days"
        else:
            credit_str = f"${credit_est.credit_amount:,.2f} {credit_est.credit_unit}"

        for row in targets:
            ttype = WebhookTargetType(row["target_type"])
            if ttype == WebhookTargetType.EVIDENCE_WITNESS:
                continue
            url = decrypt_secret(row["encrypted_url"], self.master_key)
            rkey = (
                decrypt_secret(row["encrypted_routing_key"], self.master_key)
                if row.get("encrypted_routing_key")
                else None
            )
            payload = build_webhook_payload(
                target_type=ttype,
                contract=contract,
                incident=incident,
                estimated_credit_str=credit_str,
                routing_key=rkey,
                event_state=event_state,
            )
            await dispatch_webhook_with_retry(url, payload, max_attempts=2, transport=self._http_transport)

    async def _stream_off_host_witness_receipt(
        self,
        contract: MonitoredServiceContract,
        bundle: ArbitrationEvidenceBundle,
    ) -> None:
        if not hasattr(self.storage, "list_webhook_targets"):
            return
        witness_targets = [
            r
            for r in self.storage.list_webhook_targets(only_enabled=True)
            if r["target_type"] == WebhookTargetType.EVIDENCE_WITNESS.value
        ]
        if not witness_targets:
            return
        receipt = build_evidence_witness_receipt(bundle, contract)
        for row in witness_targets:
            url = decrypt_secret(row["encrypted_url"], self.master_key)
            await dispatch_webhook_with_retry(url, receipt, max_attempts=2, transport=self._http_transport)

    def _resolve_signing_key_pem(self) -> str:
        env_pem = os.environ.get("SLA_PUNK_EVIDENCE_PRIVATE_KEY", "").strip()
        if env_pem:
            return env_pem
        return derive_ed25519_private_key_pem_from_master_key(self.master_key)

    def _freeze_and_store_incident_bundle(
        self,
        contract: MonitoredServiceContract,
        inc: IncidentRecord,
        logs_to_freeze: list[str],
        ts: datetime,
    ) -> ArbitrationEvidenceBundle:
        ntp = read_local_ntp_status(max_warn_offset_ms=self.max_warn_ntp_offset_ms)
        enriched_logs = list(logs_to_freeze)
        if ntp.warning:
            enriched_logs.append(f"[{ts.isoformat()}] NTP Clock Warning: {ntp.warning}")

        prev_hash = self.storage.get_latest_evidence_hash(inc.incident_id)
        bundle = freeze_evidence_bundle(
            bundle_id=f"EV-{uuid.uuid4().hex[:8].upper()}",
            incident_id=inc.incident_id,
            raw_logs=enriched_logs,
            prev_hash=prev_hash,
            created_at_utc=ts,
            ntp_clock_offset_ms=ntp.offset_ms if ntp.offset_ms is not None else 0.0,
            ntp_sync_status=ntp.source if ntp.synchronized else f"unsynced:{ntp.source}",
            provenance="automated_probe",
            vantage_host=current_vantage_hostname(),
            contract_sha256=compute_contract_sha256(contract),
            signing_private_key_pem=self._resolve_signing_key_pem(),
        )
        self.storage.append_evidence_bundle(bundle)
        return bundle

    async def run_service_cycle(
        self,
        contract: MonitoredServiceContract,
        now_utc: datetime | None = None,
    ) -> str:
        """Execute one two-stage check cycle for a single `MonitoredServiceContract`."""
        if not contract.probe_config.is_probe_ready or not contract.probe_config.target:
            return "draft_skipped"

        ts = now_utc or datetime.now(UTC)
        sid = contract.service_identifier
        if is_in_maintenance_window(sid, ts, self._active_maintenance_windows()):
            return "maintenance_skipped"

        routine_probes, escalation_probes = select_routine_and_escalation_probes(contract)
        http_opts = contract.probe_config.http_config.model_dump() if contract.probe_config.http_config else {}
        target = contract.probe_config.target
        nic = contract.probe_config.source_binding

        cycle_healthy = True
        cycle_logs: list[str] = []
        healthy_cycle_logs: list[str] = []

        # Stage 1: Routine lightweight probes serialized per NIC
        async with self._nic_locks.acquire(nic):
            for p_name in routine_probes:
                res = await self._resolve_probe(p_name).execute(target, source_binding=nic, **http_opts)
                self.storage.record_probe_result(sid, res)
                passed, violations = evaluate_probe_against_sla_targets(res, contract)
                cmd_note = f" (cmd: {res.executed_command})" if res.executed_command else ""
                if not passed:
                    cycle_healthy = False
                    cycle_logs.append(
                        f"[{ts.isoformat()}] {p_name}{cmd_note} SLA violation: {'; '.join(violations)}\n{res.raw_output}"
                    )
                else:
                    healthy_cycle_logs.append(
                        f"[{ts.isoformat()}] {p_name}{cmd_note} healthy:\n{res.raw_output}"
                    )

        if cycle_healthy and contract.sla_targets.max_http_error_rate_pct is not None:
            recent = self.storage.get_recent_probe_results(sid, limit=20)
            rate_ok, _, rate_reason = evaluate_rolling_http_error_rate(recent, contract)
            if not rate_ok and rate_reason:
                cycle_healthy = False
                cycle_logs.append(f"[{ts.isoformat()}] Rolling HTTP error-rate SLA violation: {rate_reason}")

        tracker = self._tracker_for(contract)
        had_active_incident = sid in tracker._states and tracker._states[sid].active_incident is not None

        if not cycle_healthy:
            # Stage 2 Gate A: Check daemon heartbeat gap & local LAN gateway canary
            canary_ok: bool | None = None
            canary_ip = contract.probe_config.local_gateway_canary
            if canary_ip:
                canary_res = await self._resolve_probe("icmp").execute(canary_ip, source_binding=nic)
                canary_ok = canary_res.succeeded

            cause = classify_outage_cause(
                canary_reachable=canary_ok,
                last_heartbeat_utc=self.storage.get_last_heartbeat(),
                now_utc=ts,
                max_heartbeat_gap_sec=3600,
            )
            if cause == OutageCause.PROBE_OFFLINE_GAP:
                self.storage.record_heartbeat(ts)
                return "probe_offline_gap"
            if cause == OutageCause.LOCAL_FAULT_SUSPECTED:
                return "local_fault_suspected"

            # Stage 2 Gate B: Gather heavy arbitration proof (`mtr` / `status_page_feed`) immediately!
            async with self._nic_locks.acquire(nic):
                for esc_name in escalation_probes:
                    esc_res = await self._resolve_probe(esc_name).execute(target, source_binding=nic, **http_opts)
                    self.storage.record_probe_result(sid, esc_res)
                    cmd_note = f" (cmd: {esc_res.executed_command})" if esc_res.executed_command else ""
                    cycle_logs.append(
                        f"[{ts.isoformat()}] Stage-2 `{esc_name}`{cmd_note} evidence:\n{esc_res.raw_output}"
                    )

            self._staged_logs.setdefault(sid, []).extend(cycle_logs)

            # Stage 2 Gate C: Feed IncidentTracker -> open/update Incident & freeze SHA-256 chain!
            inc = tracker.observe(sid, probe_succeeded=False, timestamp_utc=ts)
            if inc is None:
                return "anomaly_staging"

            self.storage.upsert_incident(inc, now_utc=ts, contract=contract)
            logs_to_freeze = self._staged_logs.pop(sid, []) or cycle_logs
            if not had_active_incident and sid in self._last_healthy_log:
                logs_to_freeze = [
                    f"[Pre-Outage Healthy Bookend]\n{self._last_healthy_log.pop(sid)}",
                    *logs_to_freeze,
                ]
            bundle = self._freeze_and_store_incident_bundle(contract, inc, logs_to_freeze, ts)
            await self._stream_off_host_witness_receipt(contract, bundle)

            if not had_active_incident:
                all_bundles = self.storage.list_evidence_bundles(inc.incident_id)
                await self._dispatch_packages_via_active_relay(contract, inc, all_bundles)
                await self._dispatch_webhooks_for_incident(contract, inc, event_state="breach")
            return "incident_open"

        # Stage 1 passed all SLA targets -> clear unused staging buffer or advance healthy recovery
        inc_after_ok = tracker.observe(sid, probe_succeeded=True, timestamp_utc=ts)
        if inc_after_ok is None:
            self._staged_logs.pop(sid, None)
            if healthy_cycle_logs:
                self._last_healthy_log[sid] = "\n".join(healthy_cycle_logs)
            return "healthy"

        self.storage.upsert_incident(inc_after_ok, now_utc=ts, contract=contract)
        if inc_after_ok.resolved_at_utc is not None:
            self._staged_logs.pop(sid, None)
            recovery_summary = "\n".join(healthy_cycle_logs) or f"[{ts.isoformat()}] Recovery confirmed."
            self._last_healthy_log[sid] = recovery_summary
            rec_bundle = self._freeze_and_store_incident_bundle(
                contract,
                inc_after_ok,
                [f"[Post-Outage Recovery Bookend]\n{recovery_summary}"],
                ts,
            )
            await self._stream_off_host_witness_receipt(contract, rec_bundle)
            await self._dispatch_webhooks_for_incident(contract, inc_after_ok, event_state="resolved")
            return "incident_resolved"
        return "incident_open"

    async def run_heavy_probe_cycle(
        self,
        contract: MonitoredServiceContract,
        now_utc: datetime | None = None,
    ) -> str:
        """Execute scheduled heavy bandwidth/jitter probes (`iperf3`) serialized per NIC."""
        if (
            not contract.probe_config.is_probe_ready
            or not contract.probe_config.target
            or not contract.probe_config.heavy_probes
        ):
            return "heavy_skipped"

        ts = now_utc or datetime.now(UTC)
        sid = contract.service_identifier
        if is_in_maintenance_window(sid, ts, self._active_maintenance_windows()):
            return "maintenance_skipped"

        target = contract.probe_config.target
        nic = contract.probe_config.source_binding
        healthy = True
        heavy_logs: list[str] = []

        async with self._nic_locks.acquire(nic):
            for hp_name in contract.probe_config.heavy_probes:
                res = await self._resolve_probe(hp_name).execute(target, source_binding=nic)
                self.storage.record_probe_result(sid, res)
                passed, violations = evaluate_probe_against_sla_targets(res, contract)
                if not passed:
                    healthy = False
                    cmd_note = f" (cmd: {res.executed_command})" if res.executed_command else ""
                    heavy_logs.append(
                        f"[{ts.isoformat()}] Heavy probe `{hp_name}`{cmd_note} SLA violation: "
                        f"{'; '.join(violations)}\n{res.raw_output}"
                    )

        if healthy:
            return "healthy"

        self._staged_logs.setdefault(sid, []).extend(heavy_logs)
        tracker = self._tracker_for(contract)
        had_active = sid in tracker._states and tracker._states[sid].active_incident is not None
        inc = tracker.observe(sid, probe_succeeded=False, timestamp_utc=ts)
        if inc is None:
            return "anomaly_staging"

        self.storage.upsert_incident(inc, now_utc=ts, contract=contract)
        logs_to_freeze = self._staged_logs.pop(sid, []) or heavy_logs
        h_bundle = self._freeze_and_store_incident_bundle(contract, inc, logs_to_freeze, ts)
        await self._stream_off_host_witness_receipt(contract, h_bundle)
        if not had_active:
            all_bundles = self.storage.list_evidence_bundles(inc.incident_id)
            await self._dispatch_packages_via_active_relay(contract, inc, all_bundles)
        return "incident_open"

    async def _dispatch_due_reminder(self, reminder: DueReminder) -> None:
        body = (
            f"<p><strong>{html.escape(reminder.subject)}</strong></p>"
            f"<p>{html.escape(reminder.detail)}</p>"
        )
        await self._send_email_via_active_relay(
            recipients=reminder.recipients,
            subject=reminder.subject,
            body_html=body,
            attachments=[],
        )

    async def _evaluate_all_reminders(self, now_utc: datetime) -> None:
        contracts = {c.service_identifier: c for c in self.storage.list_contracts()}
        for inc_row in self.storage.list_incidents():
            contract = contracts.get(inc_row["service_identifier"])
            if contract is None:
                continue
            for rem in evaluate_due_reminders(inc_row, contract, now_utc=now_utc):
                dedup = (rem.incident_id, rem.reminder_type)
                if dedup in self._sent_reminder_keys:
                    continue
                self._sent_reminder_keys.add(dedup)
                await self._dispatch_due_reminder(rem)

    async def _loop(self, poll_tick_sec: float = 5.0) -> None:
        next_due: dict[tuple[str, bool], float] = {}
        boot_mono = time.monotonic()
        last_prune_mono = -86400.0

        while not self._stop_event.is_set():
            now_utc = datetime.now(UTC)
            now_mono = time.monotonic()
            self.storage.record_heartbeat(now_utc)

            if now_mono - last_prune_mono >= 86400.0:
                last_prune_mono = now_mono
                prune_and_rollup_raw_metrics(
                    self.storage,
                    now_utc=now_utc,
                    raw_retention_days=self.raw_retention_days,
                )

            contracts = self.storage.list_contracts()
            contract_map = {c.service_identifier: c for c in contracts}
            slots = compute_staggered_offsets(contracts, min_gap_sec=self.min_same_interface_gap_sec)

            active_keys = {(s.service_id, s.is_heavy_probe) for s in slots}
            for stale_key in list(next_due):
                if stale_key not in active_keys:
                    next_due.pop(stale_key, None)

            for slot in slots:
                slot_key = (slot.service_id, slot.is_heavy_probe)
                if slot_key not in next_due:
                    next_due[slot_key] = boot_mono + float(slot.offset_sec)
                if now_mono >= next_due[slot_key]:
                    next_due[slot_key] = now_mono + float(slot.interval_sec)
                    contract = contract_map.get(slot.service_id)
                    if contract is not None:
                        if slot.is_heavy_probe:
                            await self.run_heavy_probe_cycle(contract, now_utc=now_utc)
                        else:
                            await self.run_service_cycle(contract, now_utc=now_utc)

            await self._evaluate_all_reminders(now_utc)

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=poll_tick_sec)
            except TimeoutError:
                continue

    def start(self, poll_tick_sec: float = 5.0) -> None:
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._loop(poll_tick_sec=poll_tick_sec))

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    @property
    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()
