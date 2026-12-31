# SPDX-License-Identifier: AGPL-3.0-or-later
"""Break-Glass Auth, Secret Encryption & M365/Google Relays."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
from enum import StrEnum
from pathlib import Path

from cryptography.fernet import Fernet


class UserRole(StrEnum):
    NETENG = "neteng"
    HELPDESK = "helpdesk"
    CBO = "cbo"


def generate_master_key() -> str:
    """Generate a URL-safe base64-encoded 32-byte Fernet master key (`SLA_PUNK_MASTER_KEY`)."""
    return Fernet.generate_key().decode("ascii")


def validate_master_key(master_key: str) -> str:
    """Validate that `master_key` is a genuine 32-byte URL-safe base64 Fernet key."""
    cleaned = master_key.strip()
    if not cleaned:
        raise ValueError(
            "Missing SLA_PUNK_MASTER_KEY. Generate one with `sla-punk init-key` and set it in `.env`."
        )
    try:
        Fernet(cleaned.encode("ascii"))
    except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
        raise ValueError(
            "Invalid SLA_PUNK_MASTER_KEY: must be a 32-byte URL-safe base64 Fernet key "
            "(generate one with `sla-punk init-key`)."
        ) from exc
    return cleaned


def resolve_or_persist_master_key(
    db_path: Path | None = None,
    env_var: str = "SLA_PUNK_MASTER_KEY",
    require_explicit: bool = False,
) -> str:
    """Resolve `SLA_PUNK_MASTER_KEY` from env, or persist/reuse a local 0600 keyfile in dev SQLite mode."""
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        return validate_master_key(env_val)
    if require_explicit:
        raise ValueError(
            f"{env_var} is required when authentication enforcement or PostgreSQL is enabled. "
            "Run `sla-punk init-key` and set it in `.env`."
        )
    if db_path is not None:
        key_file = Path(db_path).parent / ".slapunk_master.key"
        if key_file.is_file():
            try:
                return validate_master_key(key_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass
        generated = generate_master_key()
        try:
            key_file.parent.mkdir(parents=True, exist_ok=True)
            key_file.write_text(generated + "\n", encoding="utf-8")
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return generated
    return generate_master_key()


def encrypt_secret(plaintext: str, master_key: str) -> str:
    """Encrypt OIDC client secrets and M365/Google mail credentials at rest via Fernet (AES-128-CBC + HMAC-SHA256)."""
    fernet = Fernet(validate_master_key(master_key).encode("ascii"))
    return fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str, master_key: str) -> str:
    """Decrypt and authenticate an at-rest secret using `SLA_PUNK_MASTER_KEY`."""
    fernet = Fernet(validate_master_key(master_key).encode("ascii"))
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


def is_valid_break_glass_hash(encoded_hash: str) -> bool:
    """Return True if `encoded_hash` is a well-formed RFC 7914 `scrypt$n$r$p$salt$dk` string."""
    parts = encoded_hash.strip().split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    _, n_str, r_str, p_str, salt_b64, expected_b64 = parts
    try:
        n_val, r_val, p_val = int(n_str), int(r_str), int(p_str)
        if n_val < 2 or (n_val & (n_val - 1)) != 0 or r_val < 1 or p_val < 1:
            return False
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(expected_b64.encode("ascii"))
        return len(salt) >= 16 and len(expected) >= 16
    except (ValueError, UnicodeEncodeError, binascii.Error):
        return False


def validate_break_glass_hash(encoded_hash: str) -> str:
    """Validate non-empty `SLA_PUNK_BREAKGLASS_PASSWORD_HASH`, failing fast on `.env.example` placeholders."""
    cleaned = encoded_hash.strip()
    if not cleaned:
        return ""
    if not is_valid_break_glass_hash(cleaned):
        raise ValueError(
            "Invalid SLA_PUNK_BREAKGLASS_PASSWORD_HASH: must be an RFC 7914 scrypt hash "
            "(generate one with `sla-punk hash-password`)."
        )
    return cleaned


def verify_break_glass_password(password: str, encoded_hash: str) -> bool:
    """Constant-time verification of break-glass local admin credentials (works completely offline)."""
    if not is_valid_break_glass_hash(encoded_hash):
        return False
    _, n_str, r_str, p_str, salt_b64, expected_b64 = encoded_hash.strip().split("$")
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


def _parse_dotenv_value(raw_val: str) -> str:
    val = raw_val.strip()
    if not val:
        return ""
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        quote = val[0]
        inner = val[1:-1]
        if quote == '"':
            return (
                inner.replace(r"\\", "\\")
                .replace(r"\n", "\n")
                .replace(r"\r", "\r")
                .replace(r"\t", "\t")
                .replace(r"\"", '"')
            )
        return inner
    # Strip unquoted inline `#` comments (preceded by whitespace)
    for idx, ch in enumerate(val):
        if ch == "#" and (idx == 0 or val[idx - 1].isspace()):
            val = val[:idx].rstrip()
            break
    return val


def load_dotenv_file(dotenv_path: Path | None = None, override: bool = False) -> Path | None:
    """Load `.env` into `os.environ` safely across Linux/Windows (handling CRLF, `export`, quotes & `#`)."""
    candidate: Path | None = None
    if dotenv_path is not None:
        resolved = Path(dotenv_path)
        if not resolved.is_file():
            raise FileNotFoundError(f"Environment file not found: {resolved}")
        candidate = resolved
    else:
        env_override = os.environ.get("SLA_PUNK_ENV_FILE", "").strip()
        if env_override:
            p = Path(env_override)
            if not p.is_file():
                raise FileNotFoundError(f"SLA_PUNK_ENV_FILE does not exist: {p}")
            candidate = p
        else:
            cwd_env = Path.cwd() / ".env"
            if cwd_env.is_file():
                candidate = cwd_env
            elif "PYTEST_CURRENT_TEST" not in os.environ:
                repo_root = Path(__file__).resolve().parents[2]
                repo_env = repo_root / ".env"
                if (repo_root / "pyproject.toml").is_file() and repo_env.is_file():
                    candidate = repo_env

    if candidate is None:
        return None

    for raw_line in candidate.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export ") and "=" in stripped[7:]:
            stripped = stripped[7:].lstrip()
        if "=" not in stripped:
            continue
        key_part, _, val_part = stripped.partition("=")
        key = key_part.strip()
        if not key or not key.replace("_", "A").isalnum():
            continue
        parsed_val = _parse_dotenv_value(val_part)
        if override or key not in os.environ:
            os.environ[key] = parsed_val
    return candidate
