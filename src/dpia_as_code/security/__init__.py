"""Security primitives for DPIA-as-Code persistence (aligned with PC-ENC-02, PC-ACC-01, PC-ACC-02)."""

from dpia_as_code.security.auth import (
    GENESIS_AUDIT_HASH,
    AuthTokenError,
    TokenPayload,
    compute_audit_hash,
    hash_password,
    issue_token,
    verify_password,
    verify_token,
)
from dpia_as_code.security.crypto import (
    CipherError,
    FieldCipher,
    sha256_hex,
    sha256_json,
)

__all__ = [
    "GENESIS_AUDIT_HASH",
    "AuthTokenError",
    "CipherError",
    "FieldCipher",
    "TokenPayload",
    "compute_audit_hash",
    "hash_password",
    "issue_token",
    "sha256_hex",
    "sha256_json",
    "verify_password",
    "verify_token",
]
