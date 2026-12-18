"""Password hashing, signed session tokens, and tamper-evident audit chain (PC-ACC-01/02)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass

GENESIS_AUDIT_HASH = "0" * 64

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_MIN_PASSWORD_LENGTH = 10
_COMMON_WEAK_PASSWORDS = frozenset(
    {
        "123456",
        "12345678",
        "1234567890",
        "password",
        "admin123",
        "dpo123",
        "reporter123",
        "qwerty123",
    }
)


def validate_password_strength(password: str) -> None:
    """Enforce baseline password complexity (length >= 10, >= 2 character classes)."""
    if len(password) < _MIN_PASSWORD_LENGTH:
        raise ValueError(f"口令长度至少需要 {_MIN_PASSWORD_LENGTH} 位。")
    lowered = password.lower()
    if any(weak in lowered for weak in _COMMON_WEAK_PASSWORDS):
        raise ValueError("口令包含常见弱口令模式，请更换为高强度口令。")
    classes = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if classes < 2:
        raise ValueError("口令须至少包含大写字母、小写字母、数字、特殊字符中的两类。")


class LoginRateLimiter:
    """In-memory sliding-window rate limiter to mitigate brute-force login attempts."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._failures[key]
        cutoff = now - self.window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        return q

    def is_blocked(self, key: str, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        return len(self._prune(key, ts)) >= self.max_attempts

    def record_failure(self, key: str, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        q = self._prune(key, ts)
        q.append(ts)

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


class AuthTokenError(ValueError):
    """Raised when a session token is malformed, forged, or expired."""


@dataclass(frozen=True, slots=True)
class TokenPayload:
    """Verified identity claims extracted from a signed session token."""

    username: str
    role: str
    display_name: str
    exp: int
    ver: int = 1


def hash_password(password: str) -> str:
    """Hash a password with a random 16-byte salt using `hashlib.scrypt`."""
    if not password:
        raise ValueError("Password must not be empty.")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored `scrypt$salt$hash` string."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    try:
        salt = bytes.fromhex(parts[1])
        expected_dk = bytes.fromhex(parts[2])
    except ValueError:
        return False

    actual_dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=len(expected_dk),
    )
    return hmac.compare_digest(actual_dk, expected_dk)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def issue_token(
    username: str,
    role: str,
    display_name: str,
    secret: str,
    ttl_hours: int = 24,
    now: int | None = None,
    ver: int = 1,
) -> str:
    """Issue an HMAC-SHA256 signed session token (`payload_b64.sig_b64`)."""
    if not secret:
        raise ValueError("Auth secret must not be empty.")
    issued_at = int(time.time()) if now is None else int(now)
    payload_dict = {
        "username": username,
        "role": role,
        "display_name": display_name,
        "exp": issued_at + max(1, ttl_hours) * 3600,
        "ver": int(ver),
    }
    payload_b64 = _b64u_encode(
        json.dumps(payload_dict, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64u_encode(sig)}"


def verify_token(token: str, secret: str, now: int | None = None) -> TokenPayload:
    """Verify HMAC signature and expiration of a session token."""
    if not token or "." not in token or not secret:
        raise AuthTokenError("Malformed or empty session token.")
    parts = token.split(".")
    if len(parts) != 2:
        raise AuthTokenError("Malformed session token structure.")

    payload_b64, sig_b64 = parts
    expected_sig = hmac.new(
        secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256
    ).digest()
    try:
        actual_sig = _b64u_decode(sig_b64)
    except Exception as exc:
        raise AuthTokenError("Invalid token signature encoding.") from exc

    if not hmac.compare_digest(actual_sig, expected_sig):
        raise AuthTokenError("Invalid session token signature.")

    try:
        claims = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
        payload = TokenPayload(
            username=str(claims["username"]),
            role=str(claims["role"]),
            display_name=str(claims["display_name"]),
            exp=int(claims["exp"]),
            ver=int(claims.get("ver", 1)),
        )
    except Exception as exc:
        raise AuthTokenError("Corrupted session token claims.") from exc

    current = int(time.time()) if now is None else int(now)
    if current > payload.exp:
        raise AuthTokenError("Session token has expired.")
    return payload


def compute_audit_hash(
    prev_hash: str,
    actor: str,
    action: str,
    target_id: str,
    details_json: str,
    created_at: str,
) -> str:
    """Compute SHA-256 link hash chaining this audit log entry to `prev_hash`."""
    record = json.dumps(
        {
            "prev_hash": prev_hash,
            "actor": actor,
            "action": action,
            "target_id": target_id,
            "details": details_json,
            "created_at": created_at,
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(record.encode("utf-8")).hexdigest()
