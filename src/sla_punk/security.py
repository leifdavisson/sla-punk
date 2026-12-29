# SPDX-License-Identifier: AGPL-3.0-or-later
"""OIDC PKCE SSO (Google Workspace, Microsoft Entra ID, Okta), Signed Sessions & RBAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from sla_punk.auth_and_mail import UserRole
from sla_punk.setup_wizard import SsoProviderType


class OidcValidationError(ValueError):
    """Raised when OIDC state, nonce, audience, or token expiry validation fails."""


@dataclass(frozen=True, slots=True)
class SessionClaims:
    email: str
    role: UserRole
    exp: int
    auth_method: str = "oidc"


class SessionTokenManager:
    """Issues and verifies HMAC-SHA256 signed session tokens with constant-time MAC checks."""

    def __init__(self, master_key: str) -> None:
        self._key = hashlib.sha256(f"slapunk-session:{master_key}".encode()).digest()

    def issue_token(
        self,
        email: str,
        role: UserRole,
        ttl_sec: int = 28800,
        auth_method: str = "oidc",
    ) -> str:
        payload = {
            "email": email,
            "role": role.value,
            "exp": int(time.time()) + ttl_sec,
            "auth_method": auth_method,
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        body_b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        mac = hmac.new(self._key, body_b64.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
        return f"{body_b64}.{sig_b64}"

    def verify_token(self, token: str | None) -> SessionClaims | None:
        if not token or "." not in token:
            return None
        body_b64, _, sig_b64 = token.partition(".")
        expected_mac = hmac.new(self._key, body_b64.encode("ascii"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected_mac).rstrip(b"=").decode("ascii")
        if not hmac.compare_digest(sig_b64, expected_b64):
            return None

        try:
            padded = body_b64 + "=" * (-len(body_b64) % 4)
            data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
            exp = int(data["exp"])
            if exp < int(time.time()):
                return None
            return SessionClaims(
                email=str(data["email"]),
                role=UserRole(str(data["role"])),
                exp=exp,
                auth_method=str(data.get("auth_method", "oidc")),
            )
        except (ValueError, KeyError, json.JSONDecodeError):
            return None


def generate_pkce_pair() -> tuple[str, str]:
    """Generate RFC 7636 PKCE `code_verifier` and S256 `code_challenge`."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _provider_endpoints(provider: SsoProviderType, tenant_or_domain: str) -> tuple[str, str]:
    if provider == SsoProviderType.MICROSOFT_ENTRA_ID:
        base = f"https://login.microsoftonline.com/{tenant_or_domain}/oauth2/v2.0"
        return f"{base}/authorize", f"{base}/token"
    if provider == SsoProviderType.GOOGLE_WORKSPACE:
        return (
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://oauth2.googleapis.com/token",
        )
    okta_host = tenant_or_domain if ".okta." in tenant_or_domain else f"{tenant_or_domain}.okta.com"
    return (
        f"https://{okta_host}/oauth2/v1/authorize",
        f"https://{okta_host}/oauth2/v1/token",
    )


def build_oidc_authorization_url(
    provider: SsoProviderType,
    tenant_or_domain: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_challenge: str,
) -> str:
    """Build OIDC Authorization Code + PKCE S256 redirect URL for Google, Microsoft, or Okta."""
    auth_endpoint, _ = _provider_endpoints(provider, tenant_or_domain)
    params: dict[str, str] = {
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    if provider == SsoProviderType.GOOGLE_WORKSPACE and tenant_or_domain:
        params["hd"] = tenant_or_domain
    return f"{auth_endpoint}?{urlencode(params)}"


def _decode_jwt_payload_unverified_after_tls_token_exchange(id_token: str) -> dict[str, Any]:
    """Decode ID Token payload received directly over TLS from the IdP token endpoint (RFC 6749 / OIDC Core 3.1.3.7)."""
    parts = id_token.split(".")
    if len(parts) != 3:
        raise OidcValidationError("Malformed JWT id_token.")
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except (ValueError, json.JSONDecodeError) as exc:
        raise OidcValidationError("Unable to decode id_token payload.") from exc
    if not isinstance(payload, dict):
        raise OidcValidationError("id_token payload must be a JSON object.")
    return payload


def map_claims_to_role(
    claims: dict[str, Any],
    group_role_map: dict[str, list[str]] | None = None,
    default_role: UserRole = UserRole.HELPDESK,
) -> UserRole:
    """Map IdP `groups` or `roles` claims to `UserRole` (`neteng` > `cbo` > `helpdesk`)."""
    raw_groups = claims.get("groups") or claims.get("roles") or []
    user_groups = {str(g) for g in raw_groups} if isinstance(raw_groups, list) else set()
    mapping = group_role_map or {}

    for role_enum in (UserRole.NETENG, UserRole.CBO, UserRole.HELPDESK):
        configured = set(mapping.get(role_enum.value, []))
        if user_groups & configured:
            return role_enum
    return default_role


async def exchange_oidc_code_and_map_role(
    provider: SsoProviderType,
    tenant_or_domain: str,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
    code: str,
    code_verifier: str,
    expected_state: str,
    received_state: str,
    expected_nonce: str,
    group_role_map: dict[str, list[str]] | None = None,
    default_role: UserRole = UserRole.HELPDESK,
    transport: httpx.AsyncBaseTransport | None = None,
) -> SessionClaims:
    """Exchange OIDC code + PKCE verifier over TLS, enforce CSRF state/nonce/expiry, and map RBAC role."""
    if not hmac.compare_digest(expected_state, received_state):
        raise OidcValidationError("OIDC state mismatch (potential CSRF).")

    _, token_endpoint = _provider_endpoints(provider, tenant_or_domain)
    async with httpx.AsyncClient(transport=transport, timeout=15.0) as client:
        resp = await client.post(
            token_endpoint,
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": redirect_uri,
                "code": code,
                "code_verifier": code_verifier,
            },
        )
    if resp.status_code != 200:
        raise OidcValidationError(f"OIDC token endpoint returned HTTP {resp.status_code}.")

    token_json = resp.json()
    id_token = token_json.get("id_token")
    if not id_token or not isinstance(id_token, str):
        raise OidcValidationError("Missing id_token in OIDC token response.")

    claims = _decode_jwt_payload_unverified_after_tls_token_exchange(id_token)
    tok_nonce = str(claims.get("nonce", ""))
    if not hmac.compare_digest(expected_nonce, tok_nonce):
        raise OidcValidationError("OIDC nonce mismatch (potential replay attack).")

    aud = claims.get("aud")
    aud_ok = (aud == client_id) or (isinstance(aud, list) and client_id in aud)
    if not aud_ok:
        raise OidcValidationError("OIDC audience mismatch.")

    exp = int(claims.get("exp", 0))
    if exp < int(time.time()):
        raise OidcValidationError("OIDC id_token is expired.")

    if (
        provider == SsoProviderType.GOOGLE_WORKSPACE
        and tenant_or_domain
        and claims.get("hd")
        and claims.get("hd") != tenant_or_domain
    ):
        raise OidcValidationError("Google Workspace hosted domain (`hd`) mismatch.")

    email = str(claims.get("email") or claims.get("preferred_username") or claims.get("sub") or "sso-user")
    role = map_claims_to_role(claims, group_role_map=group_role_map, default_role=default_role)
    return SessionClaims(email=email, role=role, exp=exp, auth_method=provider.value)


def sign_vantage_report_hmac(payload: dict[str, Any], secret_key: str) -> str:
    """Compute canonical HMAC-SHA256 signature for remote multi-vantage spoke probe reports."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    mac_key = hashlib.sha256(f"slapunk-vantage-hmac:{secret_key}".encode()).digest()
    return hmac.new(mac_key, canonical, hashlib.sha256).hexdigest()


def verify_vantage_report_hmac(payload: dict[str, Any], signature: str | None, secret_key: str) -> bool:
    """Constant-time verification of `X-SLA-Punk-Signature` on incoming multi-vantage spoke telemetry."""
    if not signature or not secret_key:
        return False
    expected = sign_vantage_report_hmac(payload, secret_key)
    return hmac.compare_digest(signature.strip(), expected)
