"""Application-layer encryption at rest (PC-ENC-02) with AES-256-GCM + HKDF + AAD.

Supports:
- Primary v2 envelope: `v2$<kid>$<nonce_b64u>$<ciphertext_tag_b64u>` using
  RFC 5869 HKDF-SHA256 derived 256-bit keys, 96-bit CSPRNG nonces, and
  explicit Associated Authenticated Data (AAD) bound to table/record/column/system.
- Key rotation via `DPIA_PREVIOUS_ENCRYPTION_KEYS` multi-key ring.
- Seamless backward-compatible decryption of legacy v1 Fernet (`AES-128-CBC`) tokens.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from typing import Any, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_HKDF_SALT = b"dpia-as-code:field-cipher:v2"


class CipherError(ValueError):
    """Raised when ciphertext decryption, AAD binding, or authentication fails."""


def sha256_hex(data: str | bytes) -> str:
    """Return lowercase SHA-256 hex digest of raw text or bytes."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def sha256_json(data: Any) -> str:
    """Return deterministic SHA-256 hex digest of canonical JSON data."""
    canonical = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return sha256_hex(canonical)


def build_field_aad(table: str, record_id: str, column: str, system_id: str) -> bytes:
    """Build deterministic AAD binding a ciphertext to its exact DB row, column, and system."""
    return (
        f"dpia-as-code:v2|table={table}|id={record_id}|col={column}|sys={system_id}"
    ).encode()


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def _decode_master_key(key: str | bytes) -> tuple[bytes, str]:
    """Decode a 32-byte master key (URL-safe base64 or 64-char hex) and return `(raw, b64u)`."""
    raw_str = key.decode("ascii") if isinstance(key, bytes) else key
    cleaned = raw_str.strip()
    if not cleaned:
        raise ValueError("Encryption key must not be empty.")

    # Try 64-char hex first
    if len(cleaned) == 64:
        try:
            raw_bytes = bytes.fromhex(cleaned)
            if len(raw_bytes) == 32:
                return raw_bytes, base64.urlsafe_b64encode(raw_bytes).decode("ascii")
        except ValueError:
            pass

    # Standard / Fernet URL-safe base64 (32 bytes -> 44 chars)
    try:
        raw_bytes = base64.urlsafe_b64decode(cleaned.encode("ascii"))
    except Exception as exc:
        raise ValueError("Invalid encryption key encoding.") from exc
    if len(raw_bytes) != 32:
        raise ValueError("Encryption key must decode to exactly 32 bytes (256 bits).")
    return raw_bytes, base64.urlsafe_b64encode(raw_bytes).decode("ascii")


class AEADProvider(Protocol):
    """Protocol for pluggable AEAD field providers (AES-256-GCM default; SM4-GCM hook)."""

    kid: str
    algorithm_name: str

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> str: ...

    def decrypt(self, token: str, aad: bytes = b"") -> bytes: ...


class AES256GCMProvider:
    """HKDF-SHA256 + AES-256-GCM provider (NIST SP 800-38D & RFC 5869)."""

    algorithm_name = "AES-256-GCM+HKDF-SHA256"

    def __init__(self, master_key: str | bytes) -> None:
        raw_master, b64u_key = _decode_master_key(master_key)
        self.kid = hashlib.sha256(raw_master).hexdigest()[:8]
        self.legacy_fernet = Fernet(b64u_key.encode("ascii"))
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=_HKDF_SALT,
            info=f"kid={self.kid}|alg=aes-256-gcm".encode("ascii"),
        )
        dek = hkdf.derive(raw_master)
        self._aesgcm = AESGCM(dek)

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> str:
        nonce = secrets.token_bytes(12)
        ct_and_tag = self._aesgcm.encrypt(nonce, plaintext, aad or None)
        return f"v2${self.kid}${_b64u_encode(nonce)}${_b64u_encode(ct_and_tag)}"

    def decrypt(self, token: str, aad: bytes = b"") -> bytes:
        parts = token.split("$")
        if len(parts) != 4 or parts[0] != "v2":
            raise CipherError("Malformed v2 ciphertext envelope.")
        _, kid, nonce_b64, ct_b64 = parts
        if kid != self.kid:
            raise CipherError(f"Key ID mismatch: expected '{self.kid}', got '{kid}'.")
        try:
            nonce = _b64u_decode(nonce_b64)
            ct_and_tag = _b64u_decode(ct_b64)
        except Exception as exc:
            raise CipherError("Corrupted base64 encoding in v2 ciphertext.") from exc
        if len(nonce) != 12:
            raise CipherError("Invalid AES-GCM nonce length.")
        try:
            return self._aesgcm.decrypt(nonce, ct_and_tag, aad or None)
        except InvalidTag as exc:
            raise CipherError(
                "AES-256-GCM authentication failed: invalid key, corrupted ciphertext, or AAD mismatch."
            ) from exc


class FieldCipher:
    """Context-bound field cipher with AES-256-GCM primary encryption and key-ring rotation."""

    def __init__(
        self,
        key: str | bytes,
        previous_keys: tuple[str | bytes, ...] | list[str | bytes] = (),
    ) -> None:
        self._primary = AES256GCMProvider(key)
        self._providers_by_kid: dict[str, AES256GCMProvider] = {self._primary.kid: self._primary}
        self._legacy_fernets: list[Fernet] = [self._primary.legacy_fernet]

        for prev in previous_keys:
            if not prev:
                continue
            provider = AES256GCMProvider(prev)
            if provider.kid not in self._providers_by_kid:
                self._providers_by_kid[provider.kid] = provider
                self._legacy_fernets.append(provider.legacy_fernet)

    @property
    def active_kid(self) -> str:
        return self._primary.kid

    @property
    def algorithm_spec(self) -> str:
        return self._primary.algorithm_name

    def needs_rekey(self, token: str) -> bool:
        """Return True when a token is legacy v1 or encrypted under a retired `kid`."""
        if not token.startswith("v2$"):
            return True
        parts = token.split("$")
        return len(parts) != 4 or parts[1] != self._primary.kid

    def encrypt_text(self, plaintext: str, aad: bytes = b"") -> str:
        """Encrypt a UTF-8 string into a `v2` AES-256-GCM envelope bound to `aad`."""
        return self._primary.encrypt(plaintext.encode("utf-8"), aad=aad)

    def decrypt_text(self, token: str, aad: bytes = b"") -> str:
        """Decrypt and authenticate a `v2` (with AAD) or legacy `v1` Fernet token."""
        if token.startswith("v2$"):
            parts = token.split("$")
            if len(parts) != 4:
                raise CipherError("Malformed v2 ciphertext envelope.")
            kid = parts[1]
            provider = self._providers_by_kid.get(kid)
            if provider is None:
                raise CipherError(f"Unknown encryption key ID '{kid}'.")
            return provider.decrypt(token, aad=aad).decode("utf-8")

        # Legacy v1 Fernet fallback (pre-AAD historical rows)
        for fernet in self._legacy_fernets:
            try:
                return fernet.decrypt(token.encode("ascii")).decode("utf-8")
            except (InvalidToken, ValueError, UnicodeEncodeError):
                continue
        raise CipherError("Failed to decrypt ciphertext: invalid key or corrupted data.")

    def encrypt_json(self, payload: Any, aad: bytes = b"") -> str:
        """Serialize `payload` as compact JSON and encrypt it with `aad`."""
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        return self.encrypt_text(serialized, aad=aad)

    def decrypt_json(self, token: str, aad: bytes = b"") -> Any:
        """Decrypt a ciphertext token (verifying `aad`) and deserialize its JSON payload."""
        plaintext = self.decrypt_text(token, aad=aad)
        try:
            return json.loads(plaintext)
        except json.JSONDecodeError as exc:
            raise CipherError("Decrypted payload is not valid JSON.") from exc
