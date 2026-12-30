"""Argon2id password hashing, JWT session tokens, and CSRF token utilities."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import Any

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from jose import JWTError, jwt

from app.core.config import settings

# RFC 9106 Argon2id parameters suitable for interactive API authentication
ARGON2_MEMORY_COST = 65536  # 64 MiB
ARGON2_ITERATIONS = 2
ARGON2_LANES = 1
ARGON2_LENGTH = 32
ARGON2_SALT_LENGTH = 16


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.b64decode(encoded + padding)


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id and return a PHC-formatted string."""
    salt = secrets.token_bytes(ARGON2_SALT_LENGTH)
    kdf = Argon2id(
        salt=salt,
        length=ARGON2_LENGTH,
        iterations=ARGON2_ITERATIONS,
        lanes=ARGON2_LANES,
        memory_cost=ARGON2_MEMORY_COST,
    )
    derived = kdf.derive(password.encode("utf-8"))
    return (
        f"$argon2id$v=19$m={ARGON2_MEMORY_COST},t={ARGON2_ITERATIONS},p={ARGON2_LANES}"
        f"${_b64encode(salt)}${_b64encode(derived)}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id PHC string."""
    try:
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[1] != "argon2id" or parts[2] != "v=19":
            return False
        params = dict(item.split("=", 1) for item in parts[3].split(","))
        memory_cost = int(params["m"])
        iterations = int(params["t"])
        lanes = int(params["p"])
        salt = _b64decode(parts[4])
        expected = _b64decode(parts[5])
        kdf = Argon2id(
            salt=salt,
            length=len(expected),
            iterations=iterations,
            lanes=lanes,
            memory_cost=memory_cost,
        )
        kdf.verify(password.encode("utf-8"), expected)
        return True
    except (InvalidKey, ValueError, KeyError):
        return False


def generate_csrf_token() -> str:
    """Generate a cryptographically random URL-safe CSRF token."""
    return secrets.token_urlsafe(32)


def hash_csrf_token(token: str) -> str:
    """Hash a CSRF token with SHA-256 for server-side session storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_csrf_tokens(header_token: str, cookie_token: str, stored_hash: str) -> bool:
    """Constant-time verification of CSRF header, cookie, and stored session hash."""
    if not header_token or not cookie_token or not stored_hash:
        return False
    header_matches_cookie = hmac.compare_digest(header_token, cookie_token)
    header_matches_db = hmac.compare_digest(hash_csrf_token(header_token), stored_hash)
    return header_matches_cookie and header_matches_db


def create_session_jwt(
    *,
    user_id: str,
    tenant_id: str,
    session_id: str,
    expires_at: datetime | None = None,
) -> tuple[str, datetime]:
    """Create a short-lived signed JWT bound to a server-side session ID."""
    now = datetime.now(timezone.utc)
    exp = expires_at or (now + timedelta(minutes=settings.AUTH_SESSION_TTL_MINUTES))
    payload: dict[str, Any] = {
        "sub": user_id,
        "tid": tenant_id,
        "jti": session_id,
        "iss": settings.AUTH_JWT_ISSUER,
        "aud": settings.AUTH_JWT_AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(
        payload,
        settings.AUTH_SECRET_KEY,
        algorithm=settings.AUTH_JWT_ALGORITHM,
    )
    return token, exp


def decode_session_jwt(token: str) -> dict[str, Any] | None:
    """Validate signature, expiry, issuer, and audience of a session JWT."""
    try:
        payload = jwt.decode(
            token,
            settings.AUTH_SECRET_KEY,
            algorithms=[settings.AUTH_JWT_ALGORITHM],
            issuer=settings.AUTH_JWT_ISSUER,
            audience=settings.AUTH_JWT_AUDIENCE,
            options={"require_exp": True, "require_iat": True, "require_sub": True},
        )
        if not payload.get("jti") or not payload.get("tid"):
            return None
        return payload
    except JWTError:
        return None
