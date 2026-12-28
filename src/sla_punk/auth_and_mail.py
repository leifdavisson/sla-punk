# SPDX-License-Identifier: AGPL-3.0-or-later
"""Break-Glass Auth, Secret Encryption & M365/Google Relays."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from enum import StrEnum

from cryptography.fernet import Fernet


class UserRole(StrEnum):
    NETENG = "neteng"
    HELPDESK = "helpdesk"
    CBO = "cbo"


def generate_master_key() -> str:
    """Generate a URL-safe base64-encoded 32-byte Fernet master key (`SLA_PUNK_MASTER_KEY`)."""
    return Fernet.generate_key().decode("ascii")


def encrypt_secret(plaintext: str, master_key: str) -> str:
    """Encrypt OIDC client secrets and M365/Google mail credentials at rest via Fernet (AES-128-CBC + HMAC-SHA256)."""
    fernet = Fernet(master_key.encode("ascii"))
    return fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str, master_key: str) -> str:
    """Decrypt and authenticate an at-rest secret using `SLA_PUNK_MASTER_KEY`."""
    fernet = Fernet(master_key.encode("ascii"))
    return fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")


def hash_break_glass_password(password: str) -> str:
    """Hash break-glass admin password using RFC 7914 memory-hard `scrypt` (`n=16384, r=8, p=1`)."""
    salt = os.urandom(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(derived).decode("ascii")
    return f"scrypt$16384$8$1${salt_b64}${dk_b64}"


def verify_break_glass_password(password: str, encoded_hash: str) -> bool:
    """Constant-time verification of break-glass local admin credentials (works completely offline)."""
    parts = encoded_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    _, n_str, r_str, p_str, salt_b64, expected_b64 = parts
    salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
    expected = base64.urlsafe_b64decode(expected_b64.encode("ascii"))
    candidate = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=int(n_str),
        r=int(r_str),
        p=int(p_str),
        dklen=len(expected),
    )
    return hmac.compare_digest(candidate, expected)


async def send_breach_notification_m365_graph(
    recipients: list[str],
    subject: str,
    body_html: str,
    attachments: list[bytes],
) -> None:
    """Send breach/deadline email via Microsoft Graph `Mail.Send` OAuth 2.0 — Phase 2.3."""
    raise NotImplementedError("Phase 2.3: Implement Entra ID OAuth2 token exchange + Graph sendMail.")


async def send_breach_notification_google_relay(
    recipients: list[str],
    subject: str,
    body_html: str,
    attachments: list[bytes],
) -> None:
    """Send breach/deadline email via Google Workspace `smtp-relay.gmail.com` — Phase 2.3."""
    raise NotImplementedError("Phase 2.3: Implement Google Workspace SMTP relay sender + SPF/TLS diagnostics.")
