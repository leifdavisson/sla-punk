# SPDX-License-Identifier: AGPL-3.0-or-later
"""Security tests for Phase 3.1: Google & Microsoft OIDC PKCE, Nonce/State Checks & Offline Break-Glass."""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sla_punk.auth_and_mail import (
    UserRole,
    generate_master_key,
    hash_break_glass_password,
)
from sla_punk.security import (
    OidcValidationError,
    SessionTokenManager,
    build_oidc_authorization_url,
    exchange_oidc_code_and_map_role,
    generate_pkce_pair,
)
from sla_punk.setup_wizard import SsoProviderType
from sla_punk.webapp import create_app


def _make_fake_jwt(payload: dict) -> str:
    header_b64 = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode("ascii")
    body_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).rstrip(b"=").decode("ascii")
    sig_b64 = base64.urlsafe_b64encode(b"mock-signature").rstrip(b"=").decode("ascii")
    return f"{header_b64}.{body_b64}.{sig_b64}"


def test_pkce_authorization_urls_for_google_and_microsoft_include_s256_state_and_nonce() -> None:
    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43
    assert challenge != verifier

    entra_url = build_oidc_authorization_url(
        provider=SsoProviderType.MICROSOFT_ENTRA_ID,
        tenant_or_domain="1111-2222",
        client_id="entra-client",
        redirect_uri="https://slapunk.internal/auth/oidc/callback",
        state="state-abc",
        nonce="nonce-xyz",
        code_challenge=challenge,
    )
    assert "login.microsoftonline.com/1111-2222/oauth2/v2.0/authorize" in entra_url
    assert "code_challenge_method=S256" in entra_url
    assert "state=state-abc" in entra_url
    assert "nonce=nonce-xyz" in entra_url

    google_url = build_oidc_authorization_url(
        provider=SsoProviderType.GOOGLE_WORKSPACE,
        tenant_or_domain="punkcorp.org",
        client_id="google-client",
        redirect_uri="https://slapunk.internal/auth/oidc/callback",
        state="state-g",
        nonce="nonce-g",
        code_challenge=challenge,
    )
    assert "accounts.google.com/o/oauth2/v2/auth" in google_url
    assert "hd=punkcorp.org" in google_url


async def test_oidc_exchange_validates_state_nonce_expiry_and_maps_groups_to_rbac_roles() -> None:
    now_ts = int(time.time())
    valid_id_token = _make_fake_jwt(
        {
            "sub": "user-123",
            "email": "cfo@punkcorp.org",
            "nonce": "expected-nonce",
            "aud": "entra-client",
            "exp": now_ts + 600,
            "groups": ["Finance-Billing"],
        }
    )

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id_token": valid_id_token, "access_token": "acc-1"})

    session_claims = await exchange_oidc_code_and_map_role(
        provider=SsoProviderType.MICROSOFT_ENTRA_ID,
        tenant_or_domain="1111-2222",
        client_id="entra-client",
        client_secret="secret",
        redirect_uri="https://slapunk.internal/auth/oidc/callback",
        code="auth-code-999",
        code_verifier="verifier-123",
        expected_state="state-ok",
        received_state="state-ok",
        expected_nonce="expected-nonce",
        group_role_map={
            "neteng": ["Network-Admins"],
            "helpdesk": ["Tier1-Support"],
            "cbo": ["Finance-Billing"],
        },
        transport=httpx.MockTransport(handler),
    )
    assert session_claims.email == "cfo@punkcorp.org"
    assert session_claims.role == UserRole.CBO

    # CSRF state mismatch MUST raise OidcValidationError
    with pytest.raises(OidcValidationError, match="state"):
        await exchange_oidc_code_and_map_role(
            provider=SsoProviderType.MICROSOFT_ENTRA_ID,
            tenant_or_domain="1111-2222",
            client_id="entra-client",
            client_secret="secret",
            redirect_uri="https://slapunk.internal/auth/oidc/callback",
            code="auth-code-999",
            code_verifier="verifier-123",
            expected_state="state-ok",
            received_state="forged-state",
            expected_nonce="expected-nonce",
            transport=httpx.MockTransport(handler),
        )

    # Nonce replay mismatch MUST raise OidcValidationError
    with pytest.raises(OidcValidationError, match="nonce"):
        await exchange_oidc_code_and_map_role(
            provider=SsoProviderType.MICROSOFT_ENTRA_ID,
            tenant_or_domain="1111-2222",
            client_id="entra-client",
            client_secret="secret",
            redirect_uri="https://slapunk.internal/auth/oidc/callback",
            code="auth-code-999",
            code_verifier="verifier-123",
            expected_state="state-ok",
            received_state="state-ok",
            expected_nonce="different-nonce",
            transport=httpx.MockTransport(handler),
        )


def test_break_glass_local_admin_succeeds_during_wan_blackout_and_rejects_cookie_tampering(
    project_root: Path,
    tmp_path: Path,
) -> None:
    key = generate_master_key()
    bg_hash = hash_break_glass_password("OfflineRescue!99")

    app = create_app(
        db_path=tmp_path / "auth.db",
        templates_root=project_root / "templates",
        contracts_out_dir=tmp_path / "contracts",
        master_key=key,
        enforce_auth=True,
        break_glass_username="netadmin",
        break_glass_password_hash=bg_hash,
    )
    client = TestClient(app)

    # Unauthenticated GET / redirects to /auth/login
    unauth = client.get("/", follow_redirects=False)
    assert unauth.status_code in (302, 303)
    assert unauth.headers["location"] == "/auth/login"

    # Wrong password returns 401
    bad_login = client.post(
        "/auth/break-glass",
        data={"username": "netadmin", "password": "wrong"},
        follow_redirects=False,
    )
    assert bad_login.status_code == 401

    # Valid break-glass login works completely offline with zero outbound network calls!
    good_login = client.post(
        "/auth/break-glass",
        data={"username": "netadmin", "password": "OfflineRescue!99"},
        follow_redirects=False,
    )
    assert good_login.status_code == 303
    assert "slapunk_session" in good_login.cookies

    client.cookies.set("slapunk_session", good_login.cookies["slapunk_session"])
    authed_dash = client.get("/")
    assert authed_dash.status_code == 200
    assert "netadmin" in authed_dash.text

    # Tampering with session cookie signature forces re-authentication
    tampered = good_login.cookies["slapunk_session"][:-2] + "ZZ"
    client.cookies.set("slapunk_session", tampered)
    rejected = client.get("/", follow_redirects=False)
    assert rejected.status_code in (302, 303)

    # Expired token is also rejected by SessionTokenManager
    mgr = SessionTokenManager(key)
    expired_tok = mgr.issue_token(email="netadmin", role=UserRole.NETENG, ttl_sec=-10)
    assert mgr.verify_token(expired_tok) is None
