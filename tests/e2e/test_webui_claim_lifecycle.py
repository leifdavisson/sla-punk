# SPDX-License-Identifier: AGPL-3.0-or-later
"""End-to-end tests for Phase 2.4 & 2.5: FastAPI 'Office' Web UI, Claim Tracker & Setup Wizards."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import generate_master_key
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


def test_office_webui_full_contract_to_credit_recovery_lifecycle(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "webui.db"
    key = generate_master_key()
    app = create_app(
        db_path=db_path,
        templates_root=project_root / "templates",
        contracts_out_dir=tmp_path / "contracts",
        master_key=key,
    )
    client = TestClient(app)

    # 1. Clean Office Dashboard renders
    dash = client.get("/")
    assert dash.status_code == 200
    assert "SLA PUNK" in dash.text
    assert "Operations &amp; Credit Recovery Portal" in dash.text or "Operations & Credit Recovery Portal" in dash.text

    # 2. Contract Import page includes copy-paste BYO-LLM prompt and 24 provider presets
    new_page = client.get("/contracts/new")
    assert new_page.status_code == 200
    assert "monitored_service" in new_page.text
    assert "comcast_enterprise_edi.yaml" in new_page.text

    # 3. Import Comcast EDI YAML via paste form
    comcast_yaml = (
        project_root / "templates/providers/isp/comcast_enterprise_edi.yaml"
    ).read_text(encoding="utf-8").replace("REPLACE-WITH-EDI-CIRCUIT-ID", "EDI-778899")
    imp_resp = client.post(
        "/contracts/import",
        data={"yaml_content": comcast_yaml},
        follow_redirects=True,
    )
    assert imp_resp.status_code == 200
    assert "EDI-778899" in imp_resp.text

    # 4. Log a 35-minute breach with real probe evidence -> triggers `ticket_open` urgency banner!
    breach_resp = client.post(
        "/services/EDI-778899/record-outage",
        data={
            "downtime_minutes": "35",
            "raw_probe_log": "PING 8.8.8.8: 4 packets transmitted, 0 received, 100% packet loss",
        },
        follow_redirects=True,
    )
    assert breach_resp.status_code == 200
    assert "ACTION REQUIRED IMMEDIATELY" in breach_resp.text
    assert "$145.00" in breach_resp.text

    db = SqliteStorageEngine(db_path)
    incidents = db.list_incidents()
    assert len(incidents) == 1
    inc_id = incidents[0]["incident_id"]

    # 5. Help Desk logs Carrier Ticket # -> urgency banner clears!
    hd_resp = client.post(
        f"/incidents/{inc_id}/claim",
        data={
            "status": "ticket_opened",
            "carrier_ticket_number": "ETS-889900",
            "rfo_summary": "",
            "approved_credit_amount": "",
        },
        follow_redirects=True,
    )
    assert hd_resp.status_code == 200
    assert "ETS-889900" in hd_resp.text
    assert "ACTION REQUIRED IMMEDIATELY" not in hd_resp.text

    # 6. Business Office (CBO) records RFO & Credit Approved ($145.00)
    cbo_resp = client.post(
        f"/incidents/{inc_id}/claim",
        data={
            "status": "credit_approved",
            "carrier_ticket_number": "ETS-889900",
            "rfo_summary": "Fiber cut repaired at splice vault",
            "approved_credit_amount": "145.00",
        },
        follow_redirects=True,
    )
    assert cbo_resp.status_code == 200
    assert "credit_approved" in cbo_resp.text
    assert "145.00" in cbo_resp.text

    # 7. Download tamper-evident Arbitration Evidence ZIP from Web UI
    zip_resp = client.get(f"/incidents/{inc_id}/arbitration.zip")
    assert zip_resp.status_code == 200
    assert zip_resp.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(zip_resp.content), "r") as zf:
        names = set(zf.namelist())
        assert "VERIFY.md" in names
        assert "sha256sums.txt" in names
        assert "contract_snapshot.yaml" in names
        assert "evidence_chain.json" in names


def test_email_relay_and_sso_setup_wizards_encrypt_secrets_and_auto_monitor_sso_sla(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "wizards.db"
    key = generate_master_key()
    app = create_app(
        db_path=db_path,
        templates_root=project_root / "templates",
        contracts_out_dir=tmp_path / "contracts",
        master_key=key,
    )
    client = TestClient(app)

    # 1. Email Setup Wizard explains M365 Basic Auth 550 5.7.30 deprecation & Google smtp-relay.gmail.com
    mail_page = client.get("/admin/email-setup")
    assert mail_page.status_code == 200
    assert "550 5.7.30" in mail_page.text
    assert "Mail.Send" in mail_page.text
    assert "smtp-relay.gmail.com" in mail_page.text
    assert "24 hours" in mail_page.text

    save_m365 = client.post(
        "/admin/email-setup/m365",
        data={
            "tenant_id": "tenant-abc",
            "client_id": "client-def",
            "client_secret": "ultra-secret-m365-key",
            "from_mailbox": "sla-punk@punkcorp.org",
        },
        follow_redirects=True,
    )
    assert save_m365.status_code == 200
    assert "ultra-secret-m365-key" not in save_m365.text

    db = SqliteStorageEngine(db_path)
    saved_relay = db.get_mail_relay_config()
    assert saved_relay is not None
    assert saved_relay["transport"] == "m365_graph"
    assert "ultra-secret-m365-key" not in (saved_relay["encrypted_secret"] or "")

    # 2. SSO Setup Wizard saves encrypted OIDC config & auto-provisions Microsoft Entra ID 99.99% SLA!
    sso_page = client.get("/admin/sso-setup")
    assert sso_page.status_code == 200
    assert "Microsoft Entra ID" in sso_page.text
    assert "Google Workspace" in sso_page.text

    save_sso = client.post(
        "/admin/sso-setup",
        data={
            "provider": "microsoft_entra_id",
            "tenant_or_domain": "99990000-aaaa-bbbb-cccc-ddddeeeeffff",
            "client_id": "oidc-client-1",
            "client_secret": "oidc-secret-xyz",
            "monthly_identity_spend_usd": "1200.00",
            "auto_enable_sso_sla": "on",
        },
        follow_redirects=True,
    )
    assert save_sso.status_code == 200

    dash = client.get("/")
    assert "Microsoft Entra ID (SSO Connector SLA)" in dash.text
    assert "99990000-aaaa-bbbb-cccc-ddddeeeeffff" in dash.text


def test_contract_import_page_has_copy_paste_buttons_and_accounting_friendly_guide(
    project_root: Path,
    tmp_path: Path,
) -> None:
    app = create_app(
        db_path=tmp_path / "steve_ui.db",
        templates_root=project_root / "templates",
        contracts_out_dir=tmp_path / "contracts",
        master_key=generate_master_key(),
    )
    client = TestClient(app)

    page = client.get("/contracts/new")
    assert page.status_code == 200
    body = page.text

    # 1. Interactive Copy Prompt, Test-Plan Prompt & Paste Reply buttons + Clear button + HTTP fallback copy
    assert 'id="btn-copy-prompt"' in body
    assert 'id="btn-copy-test-plan-prompt"' in body
    assert 'id="btn-paste-yaml"' in body
    assert 'id="btn-clear-yaml"' in body
    assert "navigator.clipboard" in body
    assert "execCommand('copy')" in body

    # 2. Friendly 4-step plain-English instructions (no YAML/CLI jargon required)
    assert "Step 1:" in body
    assert "Step 2:" in body
    assert "Step 3:" in body
    assert "Step 4:" in body
    assert 'id="services-filter-input"' in body

    # 3. Clean prompt payload inside hidden/copyable source (no ```text wrapper fences!)
    assert "```text" not in body


def test_delete_contract_via_webui_and_cli_while_preserving_arbitration_evidence(
    project_root: Path,
    tmp_path: Path,
) -> None:
    from sla_punk.auth_and_mail import UserRole
    from sla_punk.cli import run_cli
    from sla_punk.security import SessionTokenManager

    db_path = tmp_path / "delete_test.db"
    key = generate_master_key()
    app = create_app(
        db_path=db_path,
        templates_root=project_root / "templates",
        contracts_out_dir=tmp_path / "contracts",
        master_key=key,
        enforce_auth=True,
    )

    neteng = TestClient(app)
    neteng.cookies.set("slapunk_session", SessionTokenManager(key).issue_token("eng@org", UserRole.NETENG))

    helpdesk = TestClient(app)
    helpdesk.cookies.set("slapunk_session", SessionTokenManager(key).issue_token("hd@org", UserRole.HELPDESK))

    # Load 2 contracts
    neteng.post(
        "/contracts/from-preset",
        data={"preset_relpath": "isp/comcast_enterprise_edi.yaml", "service_identifier": "EDI-DEL-1"},
    )
    neteng.post(
        "/contracts/from-preset",
        data={"preset_relpath": "isp/starlink_business_priority.yaml", "service_identifier": "STAR-DEL-2"},
    )

    # Record an outage on EDI-DEL-1 so it has append-only arbitration evidence
    neteng.post(
        "/services/EDI-DEL-1/record-outage",
        data={"downtime_minutes": "20", "raw_probe_log": "100% packet loss"},
    )

    # Help Desk is blocked (403 Forbidden) from deleting contracts
    assert helpdesk.post("/contracts/EDI-DEL-1/delete").status_code == 403

    # NetEng deletes EDI-DEL-1 from Web UI -> disappears from Dashboard, while legal evidence stays intact!
    del_resp = neteng.post("/contracts/EDI-DEL-1/delete", follow_redirects=True)
    assert del_resp.status_code == 200

    db = SqliteStorageEngine(db_path)
    assert db.get_contract("EDI-DEL-1") is None
    inc_id = db.list_incidents()[0]["incident_id"]
    assert len(db.list_evidence_bundles(inc_id)) == 1

    # CLI `sla-punk delete --service-id STAR-DEL-2` deletes the second contract cleanly
    exit_code = run_cli(["delete", "--service-id", "STAR-DEL-2", "--db", str(db_path)])
    assert exit_code == 0
    assert db.get_contract("STAR-DEL-2") is None
