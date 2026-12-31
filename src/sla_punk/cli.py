# SPDX-License-Identifier: AGPL-3.0-or-later
"""`sla-punk` CLI (`validate`, `schedule preview`, `probe run`, `setup-sso`, `init-key`, `delete`, `verify-evidence`, `export-evidence`, `daemon start`)."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import httpx
from pydantic import ValidationError

from sla_punk.auth_and_mail import (
    generate_master_key,
    hash_break_glass_password,
    load_dotenv_file,
    resolve_or_persist_master_key,
    validate_break_glass_hash,
)
from sla_punk.evidence import (
    LEGAL_EVIDENTIARY_NOTICE,
    export_arbitration_zip,
    generate_ed25519_keypair_pem,
    verify_evidence_chain,
)
from sla_punk.monitor import (
    evaluate_probe_against_sla_targets,
    ingest_http_access_log_jsonl,
    select_routine_and_escalation_probes,
)
from sla_punk.notifications import process_inbound_carrier_mime_message
from sla_punk.probes import check_probe_binaries_preflight, get_probe_plugin
from sla_punk.reporting import prune_and_rollup_raw_metrics
from sla_punk.scheduler import compute_staggered_offsets, parse_ics_maintenance_windows
from sla_punk.schema import (
    ContractImportError,
    MonitoredServiceContract,
    resolve_bundled_path,
    resolve_system_config,
    validate_contracts_yaml_str,
)
from sla_punk.security import sign_vantage_report_hmac
from sla_punk.setup_wizard import (
    SsoConnectorSetupInput,
    SsoProviderType,
    configure_sso_and_provision_sla,
)
from sla_punk.storage import create_storage_engine


def _collect_yaml_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    return sorted(target.rglob("*.yaml"))


def _cmd_validate(path: Path) -> int:
    files = _collect_yaml_files(path)
    if not files:
        print(f"No YAML contract files found at {path}", file=sys.stderr)
        return 1

    passed = 0
    for yaml_path in files:
        try:
            contracts = validate_contracts_yaml_str(yaml_path.read_text(encoding="utf-8"))
            for contract in contracts:
                print(
                    f"[OK] {yaml_path.name} -> {contract.name} "
                    f"({contract.service_category.value}, {contract.sla_tier_mode.value})"
                )
            passed += 1
        except (ContractImportError, ValidationError, ValueError, TypeError) as exc:
            print(f"[FAIL] {yaml_path.name}:\n{exc}", file=sys.stderr)

    print(f"Validated {passed}/{len(files)} contract YAML files.")
    return 0 if passed == len(files) else 1


def _cmd_schedule_preview(path: Path) -> int:
    sys_cfg = resolve_system_config()
    files = _collect_yaml_files(path)
    contracts: list[MonitoredServiceContract] = []
    for f in files:
        contracts.extend(validate_contracts_yaml_str(f.read_text(encoding="utf-8")))
    slots = compute_staggered_offsets(
        contracts,
        min_gap_sec=sys_cfg.scheduler.min_same_interface_gap_sec,
        auto_stagger=sys_cfg.scheduler.auto_stagger_offsets,
        default_intervals_by_sla_pct=sys_cfg.scheduler.default_intervals_by_sla_pct,
    )
    for slot in slots:
        kind = "HEAVY" if slot.is_heavy_probe else "LIGHT"
        nic = slot.source_binding or "default-route"
        print(
            f"[{kind}] {slot.service_name} ({slot.service_id}) | NIC={nic} "
            f"| interval={slot.interval_sec}s | offset=+{slot.offset_sec}s | probes={list(slot.probes)}"
        )
    return 0


async def _execute_contract_probes(
    contract: MonitoredServiceContract,
    target_override: str | None,
    db_path: Path,
    include_heavy: bool = False,
    plugins_dir: Path | None = None,
) -> int:
    db = create_storage_engine(db_path=db_path)
    db.init_schema()
    db.upsert_contract(contract)

    target = target_override or contract.probe_config.target
    if not target:
        print(f"[DRAFT] Contract `{contract.service_identifier}` has no probe target configured.", file=sys.stderr)
        return 1

    http_opts = contract.probe_config.http_config.model_dump() if contract.probe_config.http_config else {}
    probe_names = list(contract.probe_config.lightweight_probes)
    if include_heavy:
        for hp in contract.probe_config.heavy_probes:
            if hp not in probe_names:
                probe_names.append(hp)

    failures = 0
    for probe_name in probe_names:
        runner = get_probe_plugin(probe_name, plugins_dir=plugins_dir)
        res = await runner.execute(
            target=target,
            source_binding=contract.probe_config.source_binding,
            **http_opts,
        )
        db.record_probe_result(contract.service_identifier, res)
        passed_sla, violations = evaluate_probe_against_sla_targets(res, contract)
        ok = res.succeeded and passed_sla
        status = "SUCCEEDED" if ok else "FAILED"
        print(
            f"[{status}] {contract.name} | probe={probe_name} | target={target} "
            f"| latency_ms={res.latency_ms} | loss_pct={res.packet_loss_pct} | cmd={res.executed_command}"
        )
        if violations:
            print(f"  -> SLA violations: {'; '.join(violations)}", file=sys.stderr)
        if not ok:
            failures += 1

    return 0 if failures == 0 else 2


def _resolve_db_path(cli_db: Path | None) -> Path:
    if cli_db is not None:
        return cli_db
    return Path(os.environ.get("SLA_PUNK_DB_PATH", "data/slapunk.sqlite3"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sla-punk",
        description="SLA PUNK — Service, Circuit, SSO, Website & API SLA Notifier CLI.",
        epilog=LEGAL_EVIDENTIARY_NOTICE,
    )
    parser.add_argument("--version", action="version", version="sla-punk 0.3.0")
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help="Optional path to a .env file (defaults to ./.env or SLA_PUNK_ENV_FILE if present).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate a contract YAML file or directory of presets.")
    p_val.add_argument("path", type=Path)

    p_sched = sub.add_parser("schedule", help="Preview staggered probe offsets.")
    sched_sub = p_sched.add_subparsers(dest="schedule_cmd", required=True)
    p_preview = sched_sub.add_parser("preview", help="Preview staggered NIC offsets for YAML contracts.")
    p_preview.add_argument("path", type=Path)

    p_probe = sub.add_parser("probe", help="Execute ad-hoc probes against a contract.")
    probe_sub = p_probe.add_subparsers(dest="probe_cmd", required=True)
    p_run = probe_sub.add_parser("run", help="Run configured probes once and persist results.")
    p_run.add_argument("--contract", type=Path, required=True)
    p_run.add_argument("--target", type=str, default=None)
    p_run.add_argument("--include-heavy", action="store_true", help="Also execute heavy_probes (e.g., iperf3).")
    p_run.add_argument("--plugins-dir", type=Path, default=None, help="Directory of custom drop-in .py probes.")
    p_run.add_argument("--db", type=Path, default=None)

    p_sso = sub.add_parser("setup-sso", help="Configure OIDC SSO and auto-provision SSO SLA monitoring.")
    p_sso.add_argument("--provider", choices=[p.value for p in SsoProviderType], required=True)
    p_sso.add_argument("--tenant", required=True, help="Entra Tenant ID, Workspace domain, or Okta org.")
    p_sso.add_argument("--client-id", required=True)
    p_sso.add_argument("--client-secret", required=True)
    p_sso.add_argument("--mrc", type=float, default=None)
    p_sso.add_argument("--no-auto-sla", action="store_true")
    p_sso.add_argument("--templates-root", type=Path, default=None)
    p_sso.add_argument("--out-dir", type=Path, default=Path("data/contracts"))
    p_sso.add_argument("--db", type=Path, default=None)

    sub.add_parser("init-key", help="Generate a new SLA_PUNK_MASTER_KEY for .env.")

    p_sig = sub.add_parser(
        "init-signing-key",
        help="Generate an RFC 8032 Ed25519 private/public PEM keypair for asymmetric evidence signing.",
    )
    p_sig.add_argument("--private-out", type=Path, required=True, help="Output path for Ed25519 private key PEM (0600).")
    p_sig.add_argument("--public-out", type=Path, required=True, help="Output path for Ed25519 public key PEM.")

    p_hash = sub.add_parser(
        "hash-password",
        help="Generate an RFC 7914 scrypt password hash for SLA_PUNK_BREAKGLASS_PASSWORD_HASH.",
    )
    p_hash.add_argument(
        "--password",
        default=None,
        help="Password to hash (omit to enter interactively via hidden prompt without shell history).",
    )

    p_del = sub.add_parser("delete", help="Remove a monitored contract by service_identifier.")
    p_del.add_argument("--service-id", required=True, help="Service / Circuit / Draft identifier to delete.")
    p_del.add_argument("--db", type=Path, default=None)

    p_ver = sub.add_parser("verify-evidence", help="Cryptographically verify SHA-256 & Ed25519 evidence chain.")
    p_ver.add_argument("--incident-id", required=True)
    p_ver.add_argument("--public-key", type=Path, default=None, help="Optional pinned Ed25519 public key PEM.")
    p_ver.add_argument("--db", type=Path, default=None)

    p_exp = sub.add_parser(
        "export-evidence",
        help="Export a standalone, offline-verifiable SHA-256 Arbitration ZIP package for an incident.",
    )
    p_exp.add_argument("--incident-id", required=True, help="Incident ID (e.g., INC-00001).")
    p_exp.add_argument("--out-dir", type=Path, default=Path("data/exports"))
    p_exp.add_argument("--db", type=Path, default=None)

    p_maint = sub.add_parser(
        "maintenance",
        help="Manage scheduled maintenance windows (.ics import, add, list, delete) and metric pruning.",
    )
    maint_sub = p_maint.add_subparsers(dest="maint_cmd", required=True)

    p_mlist = maint_sub.add_parser("list", help="List scheduled maintenance windows.")
    p_mlist.add_argument("--db", type=Path, default=None)

    p_madd = maint_sub.add_parser("add", help="Schedule a new maintenance window in UTC.")
    p_madd.add_argument("--service-id", default="*", help="Service identifier or '*' for all services.")
    p_madd.add_argument("--start", required=True, help="Start timestamp in ISO-8601 UTC (e.g., 2026-12-31T01:00:00Z).")
    p_madd.add_argument("--end", required=True, help="End timestamp in ISO-8601 UTC (e.g., 2026-12-31T03:00:00Z).")
    p_madd.add_argument("--reason", default="Scheduled Maintenance", help="Carrier/CHG maintenance summary.")
    p_madd.add_argument("--db", type=Path, default=None)

    p_mdel = maint_sub.add_parser("delete", help="Delete a maintenance window by window_id.")
    p_mdel.add_argument("--window-id", required=True)
    p_mdel.add_argument("--db", type=Path, default=None)

    p_mics = maint_sub.add_parser("import-ics", help="Import carrier maintenance windows from an RFC 5545 .ics file.")
    p_mics.add_argument("--file", type=Path, required=True, help="Path to .ics calendar file.")
    p_mics.add_argument("--service-id", default="*", help="Service identifier or '*' for global maintenance.")
    p_mics.add_argument("--db", type=Path, default=None)

    p_mprune = maint_sub.add_parser("prune", help="Roll up and prune raw probe_metrics older than N days.")
    p_mprune.add_argument("--retention-days", type=int, default=90)
    p_mprune.add_argument("--db", type=Path, default=None)

    p_ingest = sub.add_parser(
        "ingest-logs",
        help="Evaluate passive production HTTP access-log JSONL intervals against contractual 5xx error-rate SLAs.",
    )
    p_ingest.add_argument("--contract", type=Path, required=True, help="Path to contract YAML.")
    p_ingest.add_argument("--file", type=Path, required=True, help="Path to production JSONL access log.")
    p_ingest.add_argument("--interval-minutes", type=int, default=5, help="Evaluation window size in minutes.")
    p_ingest.add_argument("--db", type=Path, default=None)

    p_email = sub.add_parser(
        "ingest-email",
        help="Ingest RFC 5322 carrier .eml message(s) for .ics maintenance windows and ticket RFO attachments.",
    )
    p_email.add_argument("--eml", type=Path, required=True, help="Path to an .eml file or directory of .eml files.")
    p_email.add_argument("--service-id", default="*", help="Default service identifier for .ics maintenance attachments.")
    p_email.add_argument("--db", type=Path, default=None)

    p_agent = sub.add_parser(
        "agent",
        help="Run remote multi-vantage spoke probes and push HMAC-signed telemetry to a central SLA PUNK hub.",
    )
    agent_sub = p_agent.add_subparsers(dest="agent_cmd", required=True)
    p_aprobe = agent_sub.add_parser("probe", help="Execute contract probes once from this vantage and report to hub.")
    p_aprobe.add_argument("--hub", required=True, help="Base URL of central SLA PUNK hub (e.g., https://sla.example.org).")
    p_aprobe.add_argument("--vantage-id", required=True, help="Unique spoke identifier (e.g., spoke-aws-us-west-2).")
    p_aprobe.add_argument("--asn", required=True, help="Autonomous System Number or transit label (e.g., AS16509).")
    p_aprobe.add_argument("--contract", type=Path, required=True, help="Path to contract YAML.")
    p_aprobe.add_argument("--target", default=None, help="Optional target IP/URL override.")

    p_daemon = sub.add_parser("daemon", help="Run SLA PUNK Web UI & background probe daemon.")
    daemon_sub = p_daemon.add_subparsers(dest="daemon_cmd", required=True)
    p_dstart = daemon_sub.add_parser("start", help="Start FastAPI Web UI & probe engine.")
    p_dstart.add_argument("--host", default=None)
    p_dstart.add_argument("--port", type=int, default=None)
    p_dstart.add_argument("--db", type=Path, default=None)
    p_dstart.add_argument("--templates-root", type=Path, default=None)
    p_dstart.add_argument("--config", type=Path, default=None, help="Path to system config YAML.")
    p_dstart.add_argument("--reload", action="store_true", help="Auto-reload Web UI on code changes.")
    p_dstart.add_argument(
        "--enforce-auth",
        action="store_true",
        help="Require OIDC SSO or Break-Glass login (recommended for all production deployments).",
    )
    p_dstart.add_argument(
        "--no-auto-monitor",
        action="store_true",
        help="Disable background automatic contract probing loop.",
    )
    return parser


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        return _dispatch_cli(args)
    except (ContractImportError, OSError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


def _dispatch_cli(args: argparse.Namespace) -> int:
    load_dotenv_file(getattr(args, "env_file", None))
    db_path = _resolve_db_path(getattr(args, "db", None))

    if args.command == "init-key":
        print(generate_master_key())
        return 0
    if args.command == "init-signing-key":
        priv_pem, pub_pem = generate_ed25519_keypair_pem()
        args.private_out.parent.mkdir(parents=True, exist_ok=True)
        args.public_out.parent.mkdir(parents=True, exist_ok=True)
        args.private_out.write_text(priv_pem, encoding="utf-8")
        try:
            os.chmod(args.private_out, 0o600)
        except OSError:
            pass
        args.public_out.write_text(pub_pem, encoding="utf-8")
        print(f"[GENERATED] Ed25519 private key: {args.private_out} | public key: {args.public_out}")
        return 0
    if args.command == "hash-password":
        pw = args.password if args.password is not None else getpass.getpass("Break-Glass Admin Password: ")
        if not pw:
            print("Password cannot be empty.", file=sys.stderr)
            return 1
        print(hash_break_glass_password(pw))
        return 0
    if args.command == "delete":
        db = create_storage_engine(db_path=db_path)
        db.init_schema()
        if db.delete_contract(args.service_id):
            print(f"[DELETED] Removed contract `{args.service_id}` from active monitoring.")
            return 0
        print(f"[NOT FOUND] No contract with service_identifier `{args.service_id}`.", file=sys.stderr)
        return 1
    if args.command == "validate":
        return _cmd_validate(args.path)
    if args.command == "schedule" and args.schedule_cmd == "preview":
        return _cmd_schedule_preview(args.path)
    if args.command == "probe" and args.probe_cmd == "run":
        contracts = validate_contracts_yaml_str(args.contract.read_text(encoding="utf-8"))
        for warn_msg in check_probe_binaries_preflight(contracts):
            print(f"[WARN] {warn_msg}", file=sys.stderr)
        worst_rc = 0
        for contract in contracts:
            rc = asyncio.run(
                _execute_contract_probes(
                    contract=contract,
                    target_override=args.target,
                    db_path=db_path,
                    include_heavy=args.include_heavy,
                    plugins_dir=args.plugins_dir,
                )
            )
            worst_rc = max(worst_rc, rc)
        return worst_rc
    if args.command == "setup-sso":
        uses_pg = bool(
            os.environ.get("DATABASE_URL", "").strip().startswith(("postgres://", "postgresql://", "postgresql+psycopg://"))
        )
        key = resolve_or_persist_master_key(db_path=db_path, require_explicit=uses_pg)
        db = create_storage_engine(db_path=db_path)
        db.init_schema()
        out_path = configure_sso_and_provision_sla(
            setup_input=SsoConnectorSetupInput(
                provider=SsoProviderType(args.provider),
                tenant_or_domain=args.tenant,
                client_id=args.client_id,
                client_secret=args.client_secret,
                auto_enable_sso_sla_monitor=not args.no_auto_sla,
                monthly_identity_spend_usd=args.mrc,
            ),
            templates_root=args.templates_root or resolve_bundled_path("templates"),
            output_contracts_dir=args.out_dir,
            storage=db,
            master_key=key,
        )
        print(f"SSO connector `{args.provider}` saved. Auto-SLA contract: {out_path}")
        return 0
    if args.command == "verify-evidence":
        db = create_storage_engine(db_path=db_path)
        db.init_schema()
        bundles = db.list_evidence_bundles(args.incident_id)
        if not bundles:
            print(f"No evidence bundles found for {args.incident_id}", file=sys.stderr)
            return 1
        pub_pem = args.public_key.read_text(encoding="utf-8") if args.public_key is not None else None
        if verify_evidence_chain(bundles, expected_public_key_pem=pub_pem):
            print(f"[VERIFIED] Incident {args.incident_id}: {len(bundles)} SHA-256/Ed25519 chain link(s) intact.")
            return 0
        print(f"[TAMPERED] Incident {args.incident_id}: SHA-256/Ed25519 chain verification FAILED!", file=sys.stderr)
        return 2
    if args.command == "export-evidence":
        db = create_storage_engine(db_path=db_path)
        db.init_schema()
        inc_row = db.get_incident(args.incident_id)
        if inc_row is None:
            print(f"Incident `{args.incident_id}` not found.", file=sys.stderr)
            return 1
        contract, contract_sha = db.get_incident_contract(args.incident_id)
        if contract is None:
            print(f"Contract snapshot for `{args.incident_id}` not found.", file=sys.stderr)
            return 1
        bundles = db.list_evidence_bundles(args.incident_id)
        if not bundles:
            print(f"No evidence bundles found for `{args.incident_id}`.", file=sys.stderr)
            return 1
        audit_events = db.list_incident_audit_events(args.incident_id)
        try:
            zip_path = export_arbitration_zip(
                incident_id=args.incident_id,
                contract=contract,
                bundles=bundles,
                output_dir=args.out_dir,
                audit_events=audit_events,
                contract_sha256_override=contract_sha,
            )
        except ValueError as exc:
            print(f"[TAMPERED] {exc}", file=sys.stderr)
            return 2
        print(f"[EXPORTED] {zip_path} (SHA-256 chain verified, contract_sha256={contract_sha})")
        return 0
    if args.command == "maintenance":
        db = create_storage_engine(db_path=db_path)
        db.init_schema()
        if args.maint_cmd == "list":
            rows = db.list_maintenance_windows()
            for r in rows:
                print(
                    f"[{r['window_id']}] service={r['service_identifier']} | "
                    f"{r['start_utc']} -> {r['end_utc']} | {r['reason']}"
                )
            print(f"Total maintenance windows: {len(rows)}")
            return 0
        if args.maint_cmd == "add":
            s_dt = datetime.fromisoformat(args.start).astimezone(UTC)
            e_dt = datetime.fromisoformat(args.end).astimezone(UTC)
            wid = db.add_maintenance_window(args.service_id, s_dt, e_dt, reason=args.reason, created_by="cli")
            print(f"[ADDED] Maintenance window {wid} ({args.service_id}): {s_dt.isoformat()} -> {e_dt.isoformat()}")
            return 0
        if args.maint_cmd == "delete":
            if db.delete_maintenance_window(args.window_id):
                print(f"[DELETED] Maintenance window {args.window_id}")
                return 0
            print(f"[NOT FOUND] Maintenance window {args.window_id}", file=sys.stderr)
            return 1
        if args.maint_cmd == "import-ics":
            parsed_wins = parse_ics_maintenance_windows(
                args.file.read_text(encoding="utf-8"),
                default_service_id=args.service_id,
            )
            if not parsed_wins:
                print(f"No valid VEVENT maintenance blocks found in {args.file}", file=sys.stderr)
                return 1
            for w in parsed_wins:
                wid = db.add_maintenance_window(w.service_id, w.start_utc, w.end_utc, reason=w.reason, created_by="cli-ics")
                print(f"[IMPORTED] {wid} ({w.service_id}): {w.start_utc.isoformat()} -> {w.end_utc.isoformat()} | {w.reason}")
            return 0
        if args.maint_cmd == "prune":
            stats = prune_and_rollup_raw_metrics(db, raw_retention_days=args.retention_days)
            print(
                f"[PRUNED] Rolled up {stats['rollup_buckets_written']} hourly bucket(s); "
                f"deleted {stats['pruned_raw_rows']} raw probe row(s) older than {args.retention_days} days."
            )
            return 0
    if args.command == "ingest-logs":
        contracts = validate_contracts_yaml_str(args.contract.read_text(encoding="utf-8"))
        jsonl_body = args.file.read_text(encoding="utf-8")
        key = resolve_or_persist_master_key(db_path=db_path)
        db = create_storage_engine(db_path=db_path)
        db.init_schema()
        any_breach = False
        for contract in contracts:
            db.upsert_contract(contract)
            stats = ingest_http_access_log_jsonl(
                jsonl_text=jsonl_body,
                contract=contract,
                storage=db,
                master_key=key,
                interval_minutes=args.interval_minutes,
            )
            print(
                f"[INGESTED] {contract.service_identifier}: {stats['total_requests']} reqs, "
                f"{stats['error_5xx_requests']} HTTP 5xx, {stats['breached_windows']}/{stats['windows_evaluated']} "
                "window(s) breached SLA."
            )
            if stats["breached_windows"] > 0:
                any_breach = True
        return 2 if any_breach else 0
    if args.command == "ingest-email":
        eml_files = [args.eml] if args.eml.is_file() else sorted(args.eml.rglob("*.eml"))
        if not eml_files:
            print(f"No .eml files found at {args.eml}", file=sys.stderr)
            return 1
        key = resolve_or_persist_master_key(db_path=db_path)
        db = create_storage_engine(db_path=db_path)
        db.init_schema()
        tot_maint = 0
        tot_rfo = 0
        for ef in eml_files:
            st = process_inbound_carrier_mime_message(
                raw_mime_bytes=ef.read_bytes(),
                storage=db,
                master_key=key,
                default_service_id=args.service_id,
            )
            tot_maint += st["imported_maintenance_windows"]
            tot_rfo += st["matched_rfo_incidents"]
        print(
            f"[INGESTED EMAIL] Processed {len(eml_files)} message(s): "
            f"{tot_maint} maintenance window(s), {tot_rfo} incident RFO update(s)."
        )
        return 0
    if args.command == "agent" and args.agent_cmd == "probe":
        shared_key = (
            os.environ.get("SLA_PUNK_AGENT_SHARED_KEY", "").strip()
            or os.environ.get("SLA_PUNK_MASTER_KEY", "").strip()
        )
        if not shared_key:
            print("Set SLA_PUNK_AGENT_SHARED_KEY (or SLA_PUNK_MASTER_KEY) to sign spoke telemetry.", file=sys.stderr)
            return 1
        contracts = validate_contracts_yaml_str(args.contract.read_text(encoding="utf-8"))
        hub_endpoint = args.hub.rstrip("/") + "/api/v1/vantage/report"

        async def _push_spoke() -> int:
            rc = 0
            async with httpx.AsyncClient(timeout=15.0) as client:
                for contract in contracts:
                    target = args.target or contract.probe_config.target
                    if not target:
                        continue
                    routine, _ = select_routine_and_escalation_probes(contract)
                    http_opts = (
                        contract.probe_config.http_config.model_dump()
                        if contract.probe_config.http_config
                        else {}
                    )
                    for p_name in routine:
                        res = await get_probe_plugin(p_name).execute(
                            target,
                            source_binding=contract.probe_config.source_binding,
                            **http_opts,
                        )
                        payload = {
                            "service_identifier": contract.service_identifier,
                            "vantage_id": args.vantage_id,
                            "asn_or_network": args.asn,
                            "timestamp_utc": res.timestamp_utc.isoformat(),
                            "probe_type": res.probe_type,
                            "succeeded": res.succeeded,
                            "latency_ms": res.latency_ms,
                            "packet_loss_pct": res.packet_loss_pct,
                            "http_status_code": res.http_status_code,
                            "captured_headers": res.captured_headers,
                            "executed_command": res.executed_command,
                            "raw_output": res.raw_output,
                        }
                        sig = sign_vantage_report_hmac(payload, shared_key)
                        resp = await client.post(
                            hub_endpoint,
                            json=payload,
                            headers={"X-SLA-Punk-Signature": sig},
                        )
                        if resp.status_code != 201:
                            print(f"[FAIL] Hub returned HTTP {resp.status_code}: {resp.text}", file=sys.stderr)
                            rc = 1
                        else:
                            print(f"[REPORTED] {contract.service_identifier} ({p_name}) -> {hub_endpoint}")
            return rc

        return asyncio.run(_push_spoke())
    if args.command == "daemon" and args.daemon_cmd == "start":
        import uvicorn

        sys_cfg = resolve_system_config(default_path=args.config)
        enforce_auth = args.enforce_auth or os.environ.get("SLA_PUNK_ENFORCE_AUTH", "0") == "1"
        uses_pg = bool(
            os.environ.get("DATABASE_URL", "").strip().startswith(("postgres://", "postgresql://", "postgresql+psycopg://"))
        )
        resolved_key = resolve_or_persist_master_key(
            db_path=db_path,
            env_var=sys_cfg.security.master_key_env,
            require_explicit=enforce_auth or uses_pg,
        )
        bg_hash = validate_break_glass_hash(
            os.environ.get(sys_cfg.security.break_glass_admin.password_hash_env, "")
        )
        db = create_storage_engine(db_path=db_path)
        db.init_schema()
        if enforce_auth:
            has_bg = sys_cfg.security.break_glass_admin.enabled and bool(
                bg_hash or db.get_rotated_break_glass_hash()
            )
            has_sso = any(db.get_sso_connector(p.value) is not None for p in SsoProviderType)
            if not (has_bg or has_sso):
                raise ValueError(
                    "Cannot start daemon with --enforce-auth: no valid SLA_PUNK_BREAKGLASS_PASSWORD_HASH "
                    "(`sla-punk hash-password`) or configured OIDC SSO connector (`sla-punk setup-sso`) found."
                )

        for warn_msg in check_probe_binaries_preflight(db.list_contracts()):
            print(f"[WARN] {warn_msg}", file=sys.stderr)

        host = args.host or sys_cfg.app.host
        port = args.port if args.port is not None else int(os.environ.get("SLA_PUNK_PORT", sys_cfg.app.port))
        enable_mon = not args.no_auto_monitor
        os.environ["SLA_PUNK_DB_PATH"] = str(db_path)
        os.environ[sys_cfg.security.master_key_env] = resolved_key
        os.environ["SLA_PUNK_ENABLE_AUTO_MONITOR"] = "1" if enable_mon else "0"
        if enforce_auth:
            os.environ["SLA_PUNK_ENFORCE_AUTH"] = "1"
        if args.config is not None:
            os.environ["SLA_PUNK_CONFIG"] = str(args.config)
        if args.templates_root is not None:
            os.environ["SLA_PUNK_TEMPLATES_ROOT"] = str(args.templates_root)

        if args.reload:
            uvicorn.run(
                "sla_punk.webapp:create_app",
                factory=True,
                host=host,
                port=port,
                reload=True,
                proxy_headers=True,
            )
        else:
            from sla_punk.webapp import create_app

            app = create_app(
                db_path=db_path,
                templates_root=args.templates_root or resolve_bundled_path("templates"),
                master_key=resolved_key,
                enforce_auth=enforce_auth,
                enable_background_monitor=enable_mon,
                system_config_path=args.config,
            )
            uvicorn.run(app, host=host, port=port, proxy_headers=True)
        return 0
    return 1


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
