"""Adversarial security regression suite (ATK-01 .. ATK-06) for Direction 2.

Tests cryptographic context-binding (AAD), OWASP API1 BOLA isolation,
Three-Lines-of-Defense Separation of Duties (SoD), instant token revocation,
and legacy v1 / retired-kid v2 key rotation.
"""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

import yaml
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dpia_as_code.config import AppConfig
from dpia_as_code.engines import assess_dataflow
from dpia_as_code.loader import parse_dataflow_yaml
from dpia_as_code.reporter import render_markdown_report
from dpia_as_code.security import CipherError
from dpia_as_code.storage import SqliteRepository
from dpia_as_code.web.api import create_app


class TestAdversarialSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self.tmp.name)
        self.db_path = self.tmp_dir / "adv_test.db"
        self.enc_key = Fernet.generate_key().decode("ascii")
        self.auth_secret = "adv-test-auth-secret-material-64-bytes-minimum"

        self.cfg = AppConfig(
            rules_dir=ROOT / "rules",
            examples_dir=ROOT / "examples",
            db_path=self.db_path,
            encryption_key=self.enc_key,
            auth_secret=self.auth_secret,
            host="127.0.0.1",
            port=8765,
            token_ttl_hours=24,
        )
        self.app = create_app(self.cfg)
        self.repo: SqliteRepository = self.app.state.repo
        self.site_spec = yaml.safe_load(
            (ROOT / "examples" / "static_marketing_site.yaml").read_text(encoding="utf-8")
        )
        self.kyc_spec = yaml.safe_load(
            (ROOT / "examples" / "facial_recognition_kyc.yaml").read_text(encoding="utf-8")
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _seed_two_assessments(self) -> tuple[str, str]:
        m1 = parse_dataflow_yaml(yaml.safe_dump(self.site_spec))
        r1 = assess_dataflow(m1, as_of=date(2026, 12, 1))
        id1 = self.repo.save_assessment(
            m1, r1, None, render_markdown_report(m1, r1), actor="alice"
        )

        m2 = parse_dataflow_yaml(yaml.safe_dump(self.kyc_spec))
        r2 = assess_dataflow(m2, as_of=date(2026, 12, 1))
        id2 = self.repo.save_assessment(
            m2, r2, None, render_markdown_report(m2, r2), actor="bob"
        )
        return id1, id2

    def _setup_dpo_and_roles(self) -> tuple[TestClient, str, str]:
        client = TestClient(self.app, client=("127.0.0.1", 50000))
        setup_res = client.post(
            "/api/auth/setup",
            json={
                "username": "dpo_admin",
                "display_name": "Chief DPO",
                "password": "DpoStrong#Pass2026",
            },
        )
        self.assertEqual(setup_res.status_code, 200, setup_res.text)

        for uname, role in (
            ("alice", "reporter"),
            ("bob", "reporter"),
            ("auditor1", "auditor"),
        ):
            r = client.post(
                "/api/admin/users",
                json={
                    "username": uname,
                    "display_name": uname.title(),
                    "role": role,
                    "password": f"{uname.title()}#Pass2026!",
                },
            )
            self.assertEqual(r.status_code, 201, r.text)

        client.post("/api/auth/logout")
        return client, "Alice#Pass2026!", "Bob#Pass2026!"

    # ------------------------------------------------------------------
    # ATK-01 / ATK-02 / ATK-03: Cryptographic Context-Binding (AAD)
    # ------------------------------------------------------------------

    def test_atk01_cross_row_cut_and_paste_rejected_by_aad(self) -> None:
        id_a, id_b = self._seed_two_assessments()
        conn = sqlite3.connect(self.db_path)
        try:
            row_b = conn.execute(
                "SELECT encrypted_spec FROM assessments WHERE id = ?", (id_b,)
            ).fetchone()
            self.assertIsNotNone(row_b)
            # Transplant row B's valid ciphertext into row A
            conn.execute(
                "UPDATE assessments SET encrypted_spec = ? WHERE id = ?",
                (row_b[0], id_a),
            )
            conn.commit()
        finally:
            conn.close()

        with self.assertRaises(CipherError):
            self.repo.get_assessment(id_a)

    def test_atk02_cross_column_swap_rejected_by_aad(self) -> None:
        id_a, _ = self._seed_two_assessments()
        conn = sqlite3.connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT encrypted_report FROM assessments WHERE id = ?", (id_a,)
            ).fetchone()
            conn.execute(
                "UPDATE assessments SET encrypted_spec = ? WHERE id = ?",
                (row[0], id_a),
            )
            conn.commit()
        finally:
            conn.close()

        with self.assertRaises(CipherError):
            self.repo.get_assessment(id_a)

    def test_atk03_unencrypted_context_tamper_rejected_by_aad(self) -> None:
        id_a, _ = self._seed_two_assessments()
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                "UPDATE assessments SET system_id = 'tampered-sys-id' WHERE id = ?",
                (id_a,),
            )
            conn.commit()
        finally:
            conn.close()

        with self.assertRaises(CipherError):
            self.repo.get_assessment(id_a)

    # ------------------------------------------------------------------
    # ATK-04 / ATK-05: OWASP API1 BOLA, 3LoD SoD & Audit Integrity
    # ------------------------------------------------------------------

    def test_atk04_horizontal_bola_blocked_and_logged(self) -> None:
        dpo_client, alice_pw, bob_pw = self._setup_dpo_and_roles()

        alice = TestClient(self.app, client=("127.0.0.1", 50001))
        self.assertEqual(
            alice.post(
                "/api/auth/login", json={"username": "alice", "password": alice_pw}
            ).status_code,
            200,
        )
        create_res = alice.post(
            "/api/assessments",
            json={"spec": self.site_spec, "as_of": "2026-12-01"},
        )
        self.assertEqual(create_res.status_code, 201, create_res.text)
        alice_id = create_res.json()["id"]

        # Bob must not list, read, or see Alice's assessment or org-wide audit logs
        bob = TestClient(self.app, client=("127.0.0.1", 50002))
        self.assertEqual(
            bob.post(
                "/api/auth/login", json={"username": "bob", "password": bob_pw}
            ).status_code,
            200,
        )
        self.assertEqual(bob.get(f"/api/assessments/{alice_id}").status_code, 403)
        self.assertEqual(bob.get("/api/assessments").json()["items"], [])
        bob_dash = bob.get("/api/dashboard")
        self.assertEqual(bob_dash.status_code, 200)
        self.assertEqual(bob_dash.json()["total_assessments"], 0)
        self.assertEqual(bob_dash.json()["recent_audit_logs"], [])

        # DPO sees AUTHZ_DENIED in intact hash chain
        self.assertEqual(
            dpo_client.post(
                "/api/auth/login",
                json={"username": "dpo_admin", "password": "DpoStrong#Pass2026"},
            ).status_code,
            200,
        )
        dpo_dash = dpo_client.get("/api/dashboard").json()
        self.assertTrue(dpo_dash["audit_chain"]["valid"])
        denied = [
            entry
            for entry in dpo_dash["recent_audit_logs"]
            if entry["action"] == "AUTHZ_DENIED" and entry["actor"] == "bob"
        ]
        self.assertGreaterEqual(len(denied), 1)
        self.assertEqual(denied[0]["target_id"], alice_id)

    def test_atk05_vertical_sod_and_auditor_readonly(self) -> None:
        _, alice_pw, _ = self._setup_dpo_and_roles()

        alice = TestClient(self.app, client=("127.0.0.1", 50001))
        alice.post("/api/auth/login", json={"username": "alice", "password": alice_pw})
        create_res = alice.post(
            "/api/assessments",
            json={"spec": self.kyc_spec, "as_of": "2026-12-01"},
        )
        self.assertEqual(create_res.status_code, 201)
        assess_id = create_res.json()["id"]

        rems = self.repo.list_remediations()
        self.assertGreaterEqual(len(rems), 1)
        rem_id = rems[0].id

        # 1LoD reporter can progress remediation, but CANNOT close it (SoD)
        self.assertEqual(
            alice.patch(
                f"/api/remediations/{rem_id}",
                json={"status": "In Progress", "evidence": "Working on MFA"},
            ).status_code,
            200,
        )
        self.assertEqual(
            alice.patch(
                f"/api/remediations/{rem_id}",
                json={"status": "Closed", "evidence": "Self-approved"},
            ).status_code,
            403,
        )

        # 3LoD auditor can inspect everything read-only, CANNOT mutate anything
        auditor = TestClient(self.app, client=("127.0.0.1", 50003))
        self.assertEqual(
            auditor.post(
                "/api/auth/login",
                json={"username": "auditor1", "password": "Auditor1#Pass2026!"},
            ).status_code,
            200,
        )
        self.assertEqual(auditor.get(f"/api/assessments/{assess_id}").status_code, 200)
        auditor_dash = auditor.get("/api/dashboard")
        self.assertEqual(auditor_dash.status_code, 200)
        self.assertGreaterEqual(len(auditor_dash.json()["recent_audit_logs"]), 1)
        self.assertEqual(
            auditor.post(
                "/api/assessments", json={"spec": self.site_spec}
            ).status_code,
            403,
        )
        self.assertEqual(
            auditor.patch(
                f"/api/remediations/{rem_id}",
                json={"status": "In Progress"},
            ).status_code,
            403,
        )
        self.assertEqual(auditor.get("/api/admin/users").status_code, 403)

        # 2LoD DPO must provide evidence to Close a remediation
        dpo = TestClient(self.app, client=("127.0.0.1", 50004))
        dpo.post(
            "/api/auth/login",
            json={"username": "dpo_admin", "password": "DpoStrong#Pass2026"},
        )
        self.assertEqual(
            dpo.patch(
                f"/api/remediations/{rem_id}",
                json={"status": "Closed", "evidence": "   "},
            ).status_code,
            422,
        )
        self.assertEqual(
            dpo.patch(
                f"/api/remediations/{rem_id}",
                json={"status": "Closed", "evidence": "SEC-PR-102"},
            ).status_code,
            200,
        )

    # ------------------------------------------------------------------
    # ATK-06: Instant Token Revocation & Multi-Key Rotation
    # ------------------------------------------------------------------

    def test_atk06_instant_token_revocation_on_pw_change_and_deactivation(self) -> None:
        dpo, alice_pw, _ = self._setup_dpo_and_roles()

        # Login Alice on Session 1 and Session 2
        alice_s1 = TestClient(self.app, client=("127.0.0.1", 50005))
        self.assertEqual(
            alice_s1.post(
                "/api/auth/login", json={"username": "alice", "password": alice_pw}
            ).status_code,
            200,
        )
        alice_s2 = TestClient(self.app, client=("127.0.0.1", 50006))
        self.assertEqual(
            alice_s2.post(
                "/api/auth/login", json={"username": "alice", "password": alice_pw}
            ).status_code,
            200,
        )

        # Session 1 changes password -> bumps token_version, invalidating Session 2
        cp_res = alice_s1.post(
            "/api/auth/change-password",
            json={"old_password": alice_pw, "new_password": "AliceNew#Pass2026!"},
        )
        self.assertEqual(cp_res.status_code, 200)
        self.assertEqual(alice_s1.get("/api/dashboard").status_code, 200)
        self.assertEqual(alice_s2.get("/api/dashboard").status_code, 401)
        self.assertFalse(alice_s2.get("/api/auth/me").json()["authenticated"])

        # DPO cannot self-deactivate, but CAN deactivate Alice -> revokes Session 1 immediately
        dpo.post(
            "/api/auth/login",
            json={"username": "dpo_admin", "password": "DpoStrong#Pass2026"},
        )
        self.assertEqual(
            dpo.patch(
                "/api/admin/users/dpo_admin", json={"is_active": False}
            ).status_code,
            422,
        )
        self.assertEqual(
            dpo.patch("/api/admin/users/alice", json={"is_active": False}).status_code,
            200,
        )
        self.assertEqual(alice_s1.get("/api/dashboard").status_code, 401)
        self.assertEqual(
            alice_s1.post(
                "/api/auth/login",
                json={"username": "alice", "password": "AliceNew#Pass2026!"},
            ).status_code,
            401,
        )

    def test_atk06b_legacy_v1_and_retired_v2_key_rotation(self) -> None:
        v1_key = Fernet.generate_key().decode("ascii")
        v2_old_key = Fernet.generate_key().decode("ascii")
        v2_new_key = Fernet.generate_key().decode("ascii")

        # Save one row using legacy v1 Fernet directly and one using retired v2 key
        m1 = parse_dataflow_yaml(yaml.safe_dump(self.site_spec))
        r1 = assess_dataflow(m1, as_of=date(2026, 12, 1))
        legacy_db = self.tmp_dir / "rotate_test.db"

        repo_v2_old = SqliteRepository(legacy_db, encryption_key=v2_old_key)
        id_v1 = repo_v2_old.save_assessment(
            m1, r1, None, render_markdown_report(m1, r1), actor="legacy"
        )
        id_v2_old = repo_v2_old.save_assessment(
            m1, r1, None, render_markdown_report(m1, r1), actor="old_v2"
        )
        # Overwrite row id_v1's encrypted columns with genuine v1 Fernet tokens
        f_v1 = Fernet(v1_key.encode("ascii"))
        conn = sqlite3.connect(legacy_db)
        try:
            row = conn.execute(
                "SELECT system_id FROM assessments WHERE id = ?", (id_v1,)
            ).fetchone()
            self.assertIsNotNone(row)
            conn.execute(
                "UPDATE assessments SET encrypted_spec = ?, encrypted_review = ?, "
                "encrypted_report = ?, encrypted_markdown = ? WHERE id = ?",
                (
                    f_v1.encrypt(m1.model_dump_json().encode("utf-8")).decode("ascii"),
                    f_v1.encrypt(b"{}").decode("ascii"),
                    f_v1.encrypt(r1.model_dump_json().encode("utf-8")).decode("ascii"),
                    f_v1.encrypt(b"# Legacy v1 Markdown").decode("ascii"),
                    id_v1,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        # Open with active new v2 key + previous keys
        repo_new = SqliteRepository(
            legacy_db,
            encryption_key=v2_new_key,
            previous_encryption_keys=(v2_old_key, v1_key),
        )
        self.assertEqual(repo_new.get_assessment(id_v1).markdown, "# Legacy v1 Markdown")
        self.assertEqual(repo_new.get_assessment(id_v2_old).system_id, m1.metadata.system_id)

        dry = repo_new.rotate_encryption_keys(actor="test:dry", dry_run=True)
        self.assertEqual(dry.reencrypted_rows, 2)
        self.assertTrue(dry.dry_run)

        rotated = repo_new.rotate_encryption_keys(actor="test:rotate", dry_run=False)
        self.assertEqual(rotated.reencrypted_rows, 2)
        self.assertEqual(rotated.skipped_rows, 0)

        # Verify subsequent run needs 0 rekeys and works WITHOUT previous_keys
        repo_clean = SqliteRepository(legacy_db, encryption_key=v2_new_key)
        self.assertEqual(repo_clean.get_assessment(id_v1).markdown, "# Legacy v1 Markdown")
        self.assertEqual(repo_clean.get_assessment(id_v2_old).system_id, m1.metadata.system_id)
        second = repo_clean.rotate_encryption_keys(dry_run=True)
        self.assertEqual(second.reencrypted_rows, 0)
        self.assertEqual(second.skipped_rows, 2)
        self.assertTrue(repo_clean.verify_audit_chain().valid)


if __name__ == "__main__":
    unittest.main()
