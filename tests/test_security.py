"""Unit tests for `dpia_as_code.security` (FieldCipher, scrypt, HMAC tokens, audit chain)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dpia_as_code.security import (
    GENESIS_AUDIT_HASH,
    AES256GCMProvider,
    AuthTokenError,
    CipherError,
    FieldCipher,
    LoginRateLimiter,
    Permission,
    Role,
    build_field_aad,
    compute_audit_hash,
    hash_password,
    issue_token,
    sha256_json,
    validate_password_strength,
    verify_password,
    verify_token,
)


class TestFieldCipher(unittest.TestCase):
    def test_encrypt_decrypt_text_and_json_roundtrip(self) -> None:
        key = Fernet.generate_key().decode("ascii")
        cipher = FieldCipher(key)

        secret_msg = "dpo@example-bank.cn 敏感审查意见"
        token = cipher.encrypt_text(secret_msg)
        self.assertNotIn("example-bank", token)
        self.assertEqual(cipher.decrypt_text(token), secret_msg)

        payload = {"system_id": "bank-ai", "nested": [1, 2, "中文"]}
        json_token = cipher.encrypt_json(payload)
        self.assertNotIn("bank-ai", json_token)
        self.assertEqual(cipher.decrypt_json(json_token), payload)

    def test_wrong_key_and_tampered_ciphertext_raise_cipher_error(self) -> None:
        c1 = FieldCipher(Fernet.generate_key())
        c2 = FieldCipher(Fernet.generate_key())
        token = c1.encrypt_text("confidential-data")

        with self.assertRaises(CipherError):
            c2.decrypt_text(token)

        tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
        with self.assertRaises(CipherError):
            c1.decrypt_text(tampered)

    def test_invalid_fernet_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            FieldCipher("not-a-valid-fernet-key")

    def test_sha256_json_is_canonical(self) -> None:
        self.assertEqual(sha256_json({"b": 2, "a": 1}), sha256_json({"a": 1, "b": 2}))

    def test_v2_aes256_gcm_format_aad_and_provider(self) -> None:
        key = Fernet.generate_key().decode("ascii")
        cipher = FieldCipher(key)
        self.assertEqual(cipher.algorithm_spec, "AES-256-GCM+HKDF-SHA256")
        aad = build_field_aad("assessments", "ASSESS-1", "encrypted_spec", "sys-a")
        token = cipher.encrypt_text("hello-gcm", aad=aad)
        self.assertTrue(token.startswith(f"v2${cipher.active_kid}$"))
        self.assertEqual(cipher.decrypt_text(token, aad=aad), "hello-gcm")
        with self.assertRaises(CipherError):
            cipher.decrypt_text(token, aad=build_field_aad("assessments", "ASSESS-2", "encrypted_spec", "sys-a"))
        # Also test direct AES256GCMProvider deterministic kid & length validation
        prov = AES256GCMProvider("ab" * 32)
        self.assertEqual(len(prov.kid), 8)
        with self.assertRaises(ValueError):
            AES256GCMProvider(b"too-short")


class TestAuthAndAuditChain(unittest.TestCase):
    def test_scrypt_password_hashing_and_verification(self) -> None:
        h1 = hash_password("BankDPO@2026")
        h2 = hash_password("BankDPO@2026")
        self.assertNotEqual(h1, h2)  # random salt per hash
        self.assertTrue(h1.startswith("scrypt$"))
        self.assertTrue(verify_password("BankDPO@2026", h1))
        self.assertFalse(verify_password("WrongPass", h1))
        self.assertFalse(verify_password("BankDPO@2026", "malformed-hash"))

    def test_hmac_token_issue_verify_tamper_and_expiry(self) -> None:
        secret = "unit-test-hmac-secret-key"
        token = issue_token(
            username="dpo",
            role="dpo",
            display_name="首席合规官",
            secret=secret,
            ttl_hours=2,
            now=1_700_000_000,
        )
        claims = verify_token(token, secret=secret, now=1_700_003_600)
        self.assertEqual(claims.username, "dpo")
        self.assertEqual(claims.role, "dpo")
        self.assertEqual(claims.display_name, "首席合规官")

        # Expired token fails
        with self.assertRaises(AuthTokenError):
            verify_token(token, secret=secret, now=1_700_010_000)

        # Wrong secret fails
        with self.assertRaises(AuthTokenError):
            verify_token(token, secret="wrong-secret", now=1_700_003_600)

        # Tampered payload fails
        payload_b64, sig_b64 = token.split(".")
        tampered_payload = ("A" if payload_b64[0] != "A" else "B") + payload_b64[1:]
        with self.assertRaises(AuthTokenError):
            verify_token(f"{tampered_payload}.{sig_b64}", secret=secret, now=1_700_003_600)

    def test_audit_hash_chain_detects_modification(self) -> None:
        h1 = compute_audit_hash(
            GENESIS_AUDIT_HASH,
            "reporter",
            "SUBMIT_ASSESSMENT",
            "ASSESS-001",
            '{"gate":"warn"}',
            "2026-12-05T10:00:00Z",
        )
        h2 = compute_audit_hash(
            h1,
            "dpo",
            "APPROVE_SIGNOFF",
            "ASSESS-001",
            '{"approved":true}',
            "2026-12-05T10:05:00Z",
        )
        h2_tampered = compute_audit_hash(
            h1,
            "dpo",
            "APPROVE_SIGNOFF",
            "ASSESS-001",
            '{"approved":false}',
            "2026-12-05T10:05:00Z",
        )
        self.assertNotEqual(h1, GENESIS_AUDIT_HASH)
        self.assertNotEqual(h2, h2_tampered)

    def test_password_strength_policy_and_rate_limiter(self) -> None:
        for weak in ("short", "1234567890", "onlylowercase", "Strongdpo123!"):
            with self.assertRaises(ValueError):
                validate_password_strength(weak)
        validate_password_strength("SecureDpo!2026")

        limiter = LoginRateLimiter(max_attempts=3, window_seconds=60)
        self.assertFalse(limiter.is_blocked("dpo", now=100.0))
        limiter.record_failure("dpo", now=100.0)
        limiter.record_failure("dpo", now=105.0)
        self.assertFalse(limiter.is_blocked("dpo", now=106.0))
        limiter.record_failure("dpo", now=110.0)
        self.assertTrue(limiter.is_blocked("dpo", now=120.0))
        # Window expires after 60s
        self.assertFalse(limiter.is_blocked("dpo", now=170.0))
        # Reset clears failures
        limiter.record_failure("dpo", now=200.0)
        limiter.reset("dpo")
        self.assertFalse(limiter.is_blocked("dpo", now=201.0))

    def test_token_version_claim_roundtrips(self) -> None:
        tok = issue_token(
            username="alice",
            role=Role.AUDITOR.value,
            display_name="Auditor",
            secret="super-secret-for-unit-test",
            ver=7,
        )
        payload = verify_token(tok, secret="super-secret-for-unit-test")
        self.assertEqual(payload.ver, 7)
        self.assertEqual(payload.role, "auditor")
        self.assertEqual(Permission.AUDIT_LOG_READ.value, "audit_log:read")


if __name__ == "__main__":
    unittest.main()
