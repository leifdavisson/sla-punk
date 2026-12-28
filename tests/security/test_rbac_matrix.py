# SPDX-License-Identifier: AGPL-3.0-or-later
"""Security tests for Phase 3.2: RBAC Route Matrix across NetEng, Help Desk & Business Office (CBO)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import UserRole, generate_master_key
from sla_punk.security import SessionTokenManager
from sla_punk.storage import SqliteStorageEngine
from sla_punk.webapp import create_app


def _client_with_role(app, key: str, role: UserRole, email: str) -> TestClient:
    client = TestClient(app)
    token = SessionTokenManager(key).issue_token(email=email, role=role, ttl_sec=3600)
    client.cookies.set("slapunk_session", token)
    return client


def test_rbac_enforces_strict_boundaries_across_neteng_helpdesk_and_cbo(
    project_root: Path,
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "rbac.db"
    key = generate_master_key()
    app = create_app(
        db_path=db_path,
        templates_root=project_root / "templates",
        contracts_out_dir=tmp_path / "contracts",
        master_key=key,
        enforce_auth=True,
    )

    neteng = _client_with_role(app, key, UserRole.NETENG, "eng@punkcorp.org")
    helpdesk = _client_with_role(app, key, UserRole.HELPDESK, "tier1@punkcorp.org")
    cbo = _client_with_role(app, key, UserRole.CBO, "cfo@punkcorp.org")

    # 1. Help Desk & CBO CANNOT import contracts or modify email/SSO admin settings (403 Forbidden)
    assert helpdesk.post(
        "/contracts/from-preset",
        data={"preset_relpath": "isp/comcast_enterprise_edi.yaml", "service_identifier": "EDI-1"},
    ).status_code == 403
    assert cbo.post(
        "/contracts/from-preset",
        data={"preset_relpath": "isp/comcast_enterprise_edi.yaml", "service_identifier": "EDI-1"},
    ).status_code == 403
    assert helpdesk.post(
        "/admin/email-setup/google",
        data={"host": "smtp-relay.gmail.com", "port": "587", "from_address": "a@b.org"},
    ).status_code == 403
    assert cbo.post(
        "/admin/sso-setup",
        data={"provider": "google_workspace", "tenant_or_domain": "b.org", "client_id": "1", "client_secret": "2"},
    ).status_code == 403

    # 2. NetEng CAN import preset and record outage
    assert neteng.post(
        "/contracts/from-preset",
        data={"preset_relpath": "isp/comcast_enterprise_edi.yaml", "service_identifier": "EDI-RBAC-1"},
        follow_redirects=False,
    ).status_code == 303
    assert neteng.post(
        "/services/EDI-RBAC-1/record-outage",
        data={"downtime_minutes": "45", "raw_probe_log": "100% loss"},
        follow_redirects=False,
    ).status_code == 303

    inc_id = SqliteStorageEngine(db_path).list_incidents()[0]["incident_id"]

    # 3. Help Desk CAN log Carrier Ticket # (`ticket_opened`), but CANNOT approve financial `$` credits!
    assert helpdesk.post(
        f"/incidents/{inc_id}/claim",
        data={"status": "ticket_opened", "carrier_ticket_number": "ETS-101"},
        follow_redirects=False,
    ).status_code == 303
    assert helpdesk.post(
        f"/incidents/{inc_id}/claim",
        data={"status": "credit_approved", "approved_credit_amount": "145.00"},
        follow_redirects=False,
    ).status_code == 403

    # 4. CBO CAN approve financial credits (`credit_approved` + `$145.00`), but CANNOT trigger probes!
    assert cbo.post("/services/EDI-RBAC-1/probe").status_code == 403
    assert cbo.post(
        f"/incidents/{inc_id}/claim",
        data={
            "status": "credit_approved",
            "carrier_ticket_number": "ETS-101",
            "rfo_summary": "Carrier confirmed fiber cut",
            "approved_credit_amount": "145.00",
        },
        follow_redirects=False,
    ).status_code == 303
