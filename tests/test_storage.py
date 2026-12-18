"""Unit tests for `SqliteRepository` (encrypted storage, remediations, dashboard, audit chain)."""

from __future__ import annotations

import copy
import sqlite3
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

import yaml
from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dpia_as_code.engines import assess_dataflow
from dpia_as_code.loader import load_dataflow, parse_dataflow_yaml
from dpia_as_code.models import HumanReviewSheet
from dpia_as_code.reporter import render_markdown_report
from dpia_as_code.storage import SqliteRepository


class TestSqliteRepository(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "dpia_test.db"
        self.key = Fernet.generate_key().decode("ascii")
        self.repo = SqliteRepository(self.db_path, encryption_key=self.key)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_zero_hardcoded_users_then_create_and_authenticate(self) -> None:
        self.assertEqual(self.repo.user_count(), 0)
        with self.assertRaises(ValueError):
            self.repo.create_user(username="dpo", password="weak123", display_name="DPO", role="dpo")

        dpo_pw = "StrongDpoPass!2026"
        rep_pw = "StrongRepPass!2026"
        created_dpo = self.repo.create_user(
            username="dpo", password=dpo_pw, display_name="数据保护官 / 首席合规官", role="dpo"
        )
        created_rep = self.repo.create_user(
            username="reporter", password=rep_pw, display_name="业务/研发填报人", role="reporter"
        )
        self.assertEqual(created_dpo.role, "dpo")
        self.assertEqual(created_rep.role, "reporter")
        self.assertEqual(self.repo.user_count(), 2)

        dpo = self.repo.authenticate_user("dpo", dpo_pw)
        self.assertIsNotNone(dpo)
        assert dpo is not None
        self.assertEqual(dpo.role, "dpo")

        reporter = self.repo.authenticate_user("reporter", rep_pw)
        self.assertIsNotNone(reporter)
        self.assertIsNone(self.repo.authenticate_user("dpo", "wrong-password"))

        # Confirm password is stored as scrypt hash, never plaintext
        conn = sqlite3.connect(self.db_path)
        try:
            raw_pw = conn.execute(
                "SELECT password_hash FROM users WHERE username = 'dpo'"
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertTrue(raw_pw.startswith("scrypt$"))
        self.assertNotIn(dpo_pw, raw_pw)

    def test_save_assessment_encrypts_at_rest_and_roundtrips(self) -> None:
        model = load_dataflow(ROOT / "examples" / "banking_retail_credit_ai.yaml")
        report = assess_dataflow(model)
        review = HumanReviewSheet(
            assessment_id="DPIA-TEST-001",
            business_owner="零售金融部 / 王明",
            lawful_basis_rationale="高度机密合法性论证文本XYZ",
        )
        md = render_markdown_report(model, report, review=review)

        record_id = self.repo.save_assessment(
            model=model,
            report=report,
            review=review,
            markdown=md,
            actor="dpo",
            rules_sha256="abc123",
        )
        self.assertTrue(record_id.startswith("ASSESS-"))

        # Verify raw database columns are encrypted ciphertext (no plaintext leakage)
        conn = sqlite3.connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT encrypted_spec, encrypted_review, encrypted_report, encrypted_markdown "
                "FROM assessments WHERE id = ?",
                (record_id,),
            ).fetchone()
        finally:
            conn.close()
        for col in row:
            self.assertNotIn("bank-retail-ai-credit", col)
            self.assertNotIn("高度机密合法性论证文本XYZ", col)

        # Verify repository decrypts accurately
        detail = self.repo.get_assessment(record_id)
        self.assertIsNotNone(detail)
        assert detail is not None
        self.assertEqual(detail.system_id, "bank-retail-ai-credit")
        self.assertEqual(detail.review["lawful_basis_rationale"], "高度机密合法性论证文本XYZ")
        self.assertIn("DPIA-TEST-001", detail.markdown)

    def test_remediation_update_dashboard_and_audit_tamper_detection(self) -> None:
        raw = (ROOT / "examples" / "static_marketing_site.yaml").read_text(encoding="utf-8")
        payload = yaml.safe_load(raw)
        payload["metadata"]["estimated_subjects"] = 200000
        payload["stores"][0]["retention_days"] = None
        payload["mitigations"] = [payload["mitigations"][0]]
        payload["metadata"]["risk_waivers"] = [
            {
                "waiver_id": "waiver_near_expiry",
                "target_findings": ["LIND-NC-inquiry_db"],
                "risk_level": "high",
                "business_justification": "Legacy DB archival migration scheduled for sprint.",
                "compensating_controls": ["Monthly purge review"],
                "remediation_ticket": "PRIV-201",
                "owner": "web-infra",
                "approved_by": "dpo@acme-example.eu",
                "approved_at": "2026-10-01",
                "expires_at": "2026-12-10",
            }
        ]
        model = parse_dataflow_yaml(yaml.safe_dump(copy.deepcopy(payload)))
        report = assess_dataflow(model, as_of=date(2026, 12, 1))
        md = render_markdown_report(model, report)

        self.repo.save_assessment(model, report, None, md, actor="reporter")

        rems = self.repo.list_remediations()
        self.assertGreaterEqual(len(rems), 1)
        updated = self.repo.update_remediation_status(
            rems[0].id, status="Closed", actor="dpo", evidence="PR#88"
        )
        self.assertIsNotNone(updated)
        assert updated is not None
        self.assertEqual(updated.status, "Closed")
        self.assertEqual(updated.evidence, "PR#88")

        dashboard = self.repo.get_dashboard_summary(as_of=date(2026, 12, 5))
        self.assertEqual(dashboard.total_assessments, 1)
        self.assertEqual(dashboard.unique_systems, 1)
        self.assertEqual(dashboard.remediation_counts["Closed"], 1)
        self.assertEqual(len(dashboard.expiring_waivers), 1)
        self.assertEqual(dashboard.expiring_waivers[0].days_remaining, 5)
        self.assertTrue(dashboard.audit_chain.valid)

        # Simulate malicious SQL tampering of audit_logs row #1
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                "UPDATE audit_logs SET details_json = '{\"tampered\":true}' WHERE id = 1"
            )
            conn.commit()
        finally:
            conn.close()

        broken = self.repo.verify_audit_chain()
        self.assertFalse(broken.valid)
        self.assertEqual(broken.broken_at_id, 1)

    def test_pre_rbac_schema_migration_adds_active_and_token_version(self) -> None:
        pre_db = Path(self.tmp_dir.name) / "legacy_pre_rbac.db"
        conn = sqlite3.connect(pre_db)
        try:
            conn.executescript(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

        migrated = SqliteRepository(pre_db, encryption_key=self.key)
        u = migrated.create_user("aud_legacy", "Legacy#StrongPass1", "Auditor", role="auditor")
        self.assertTrue(u.is_active)
        self.assertEqual(u.token_version, 1)


if __name__ == "__main__":
    unittest.main()
