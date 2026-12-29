# SPDX-License-Identifier: AGPL-3.0-or-later
"""Integration tests for Storage, Secret Encryption, SSO Auto-SLA Setup, and `sla-punk` CLI."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.fernet import InvalidToken

from sla_punk.auth_and_mail import (
    decrypt_secret,
    encrypt_secret,
    generate_master_key,
    hash_break_glass_password,
    verify_break_glass_password,
)
from sla_punk.cli import run_cli
from sla_punk.probes import ProbeResult
from sla_punk.schema import CreditUnit, ServiceCategory, validate_contract_yaml
from sla_punk.setup_wizard import (
    SsoConnectorSetupInput,
    SsoProviderType,
    configure_sso_and_provision_sla,
)
from sla_punk.storage import SqliteStorageEngine


def test_secret_encryption_and_break_glass_password_hashing() -> None:
    key = generate_master_key()
    ciphertext = encrypt_secret("super-secret-entra-client-secret", key)
    assert "super-secret" not in ciphertext
    assert decrypt_secret(ciphertext, key) == "super-secret-entra-client-secret"

    wrong_key = generate_master_key()
    with pytest.raises(InvalidToken):
        decrypt_secret(ciphertext, wrong_key)

    pw_hash = hash_break_glass_password("PunkRock!1985")
    assert verify_break_glass_password("PunkRock!1985", pw_hash) is True
    assert verify_break_glass_password("WrongPassword", pw_hash) is False


def test_sqlite_storage_persists_contracts_metrics_and_heartbeats(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db = SqliteStorageEngine(tmp_path / "slapunk.db")
    db.init_schema()

    contract = validate_contract_yaml(
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    )
    db.upsert_contract(contract)
    loaded = db.list_contracts()
    assert len(loaded) == 1
    assert loaded[0].provider == "Comcast Business Enterprise"

    ts = datetime(2026, 12, 27, 18, 20, tzinfo=UTC)
    db.record_probe_result(
        service_id=contract.service_identifier,
        result=ProbeResult(
            probe_type="icmp",
            timestamp_utc=ts,
            succeeded=True,
            latency_ms=12.4,
            jitter_ms=0.5,
            packet_loss_pct=0.0,
            raw_output="4 packets transmitted, 4 received, 0% packet loss",
        ),
    )
    recent = db.get_recent_probe_results(contract.service_identifier, limit=5)
    assert len(recent) == 1
    assert recent[0].latency_ms == pytest.approx(12.4)

    db.record_heartbeat(ts)
    assert db.get_last_heartbeat() == ts


def test_sso_setup_encrypts_secret_and_auto_provisions_entra_and_google_slas(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db = SqliteStorageEngine(tmp_path / "slapunk.db")
    db.init_schema()
    master_key = generate_master_key()
    out_dir = tmp_path / "active_contracts"

    entra_path = configure_sso_and_provision_sla(
        setup_input=SsoConnectorSetupInput(
            provider=SsoProviderType.MICROSOFT_ENTRA_ID,
            tenant_or_domain="11112222-3333-4444-5555-666677778888",
            client_id="entra-app-id",
            client_secret="raw-entra-secret-xyz",
            auto_enable_sso_sla_monitor=True,
            monthly_identity_spend_usd=1850.00,
            reseller_csp_email="csp-billing@partner.example",
        ),
        templates_root=project_root / "templates",
        output_contracts_dir=out_dir,
        storage=db,
        master_key=master_key,
    )
    assert entra_path is not None and entra_path.exists()
    entra_contract = validate_contract_yaml(entra_path)
    assert entra_contract.service_category == ServiceCategory.SSO_IDENTITY
    assert "11112222-3333-4444-5555-666677778888" in entra_contract.probe_config.target
    assert entra_contract.billing.monthly_recurring_charge == 1850.00
    assert entra_contract.external_contacts.reseller_csp_email == "csp-billing@partner.example"

    # Ensure raw OIDC secret is NEVER stored in plaintext in SQLite
    stored_sso = db.get_sso_connector("microsoft_entra_id")
    assert stored_sso is not None
    assert "raw-entra-secret-xyz" not in stored_sso["encrypted_client_secret"]
    assert decrypt_secret(stored_sso["encrypted_client_secret"], master_key) == "raw-entra-secret-xyz"

    google_path = configure_sso_and_provision_sla(
        setup_input=SsoConnectorSetupInput(
            provider=SsoProviderType.GOOGLE_WORKSPACE,
            tenant_or_domain="punkcorp.org",
            client_id="google-client-id",
            client_secret="google-secret-abc",
            auto_enable_sso_sla_monitor=True,
            monthly_identity_spend_usd=960.00,
        ),
        templates_root=project_root / "templates",
        output_contracts_dir=out_dir,
        storage=db,
        master_key=master_key,
    )
    assert google_path is not None
    google_contract = validate_contract_yaml(google_path)
    assert google_contract.service_identifier == "punkcorp.org"
    assert google_contract.credit_rules.credit_unit == CreditUnit.SERVICE_DAYS
    assert len(db.list_contracts()) == 2


def test_cli_validate_command_passes_all_31_templates(
    project_root: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = run_cli(["validate", str(project_root / "templates/providers")])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "31/31" in captured.out


async def test_cli_probe_run_executes_live_tcp_probe_and_persists_to_db(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    contract_file = tmp_path / "local_tcp_service.yaml"
    contract_file.write_text(
        f"""\
monitored_service:
  name: "Local TCP Test Circuit"
  service_category: "private_circuit"
  provider: "Internal MAN"
  sla_tier_mode: "best_effort"
  service_identifier: "MAN-LOCAL-1"
  probe_config:
    target: "127.0.0.1:{port}"
    lightweight_probes: ["tcp"]
  internal_contacts:
    helpdesk_email: "hd@example.org"
""",
        encoding="utf-8",
    )
    db_path = tmp_path / "probe_run.db"
    try:
        exit_code = await asyncio.to_thread(
            run_cli,
            ["probe", "run", "--contract", str(contract_file), "--db", str(db_path)],
        )
    finally:
        server.close()
        await server.wait_closed()

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "SUCCEEDED" in captured.out

    db = SqliteStorageEngine(db_path)
    results = db.get_recent_probe_results("MAN-LOCAL-1")
    assert len(results) == 1
    assert results[0].succeeded is True


def test_cli_verify_evidence_and_daemon_parser(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from sla_punk.cli import build_parser
    from sla_punk.evidence import GENESIS_HASH, freeze_evidence_bundle

    db_path = tmp_path / "verify_cli.db"
    db = SqliteStorageEngine(db_path)
    db.init_schema()

    b1 = freeze_evidence_bundle(
        bundle_id="EV-CLI-1",
        incident_id="INC-CLI-9",
        raw_logs=["PING 1.1.1.1: 100% packet loss"],
        prev_hash=GENESIS_HASH,
    )
    db.append_evidence_bundle(b1)

    exit_code = run_cli(["verify-evidence", "--incident-id", "INC-CLI-9", "--db", str(db_path)])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "VERIFIED" in captured.out

    # Verify `sla-punk daemon start` parses cleanly for Dockerfile CMD
    parsed = build_parser().parse_args(["daemon", "start", "--host", "127.0.0.1", "--port", "8085"])
    assert parsed.command == "daemon"
    assert parsed.port == 8085
