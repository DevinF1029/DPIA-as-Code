"""Application-layer encryption at rest (PC-ENC-02) and SHA-256 provenance helpers."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


class CipherError(ValueError):
    """Raised when ciphertext decryption or authentication fails."""


def sha256_hex(data: str | bytes) -> str:
    """Return lowercase SHA-256 hex digest of raw text or bytes."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def sha256_json(data: Any) -> str:
    """Return deterministic SHA-256 hex digest of canonical JSON data."""
    canonical = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return sha256_hex(canonical)


class FieldCipher:
    """Authenticated symmetric field cipher backed by `cryptography.fernet.Fernet`."""

    def __init__(self, key: str | bytes) -> None:
        key_bytes = key.encode("ascii") if isinstance(key, str) else key
        try:
            self._fernet = Fernet(key_bytes)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("Invalid Fernet encryption key.") from exc

    def encrypt_text(self, plaintext: str) -> str:
        """Encrypt a UTF-8 string into a URL-safe authenticated ciphertext token."""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt_text(self, token: str) -> str:
        """Decrypt and authenticate a ciphertext token back into UTF-8 text."""
        try:
            raw = self._fernet.decrypt(token.encode("ascii"))
        except (InvalidToken, ValueError, UnicodeEncodeError) as exc:
            raise CipherError("Failed to decrypt ciphertext: invalid key or corrupted data.") from exc
        return raw.decode("utf-8")

    def encrypt_json(self, payload: Any) -> str:
        """Serialize `payload` as compact JSON and encrypt it."""
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        return self.encrypt_text(serialized)

    def decrypt_json(self, token: str) -> Any:
        """Decrypt a ciphertext token and deserialize its JSON payload."""
        plaintext = self.decrypt_text(token)
        try:
            return json.loads(plaintext)
        except json.JSONDecodeError as exc:
            raise CipherError("Decrypted payload is not valid JSON.") from exc
