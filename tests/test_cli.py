"""Unit tests for the `dpia` CLI and Chinese Markdown/JSON/PR-comment renderers."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

from click.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dpia_as_code.cli import main


class TestCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.runner = CliRunner()
        self.kyc_path = str(ROOT / "examples" / "facial_recognition_kyc.yaml")
        self.site_path = str(ROOT / "examples" / "static_marketing_site.yaml")

    def test_validate_command(self) -> None:
        res = self.runner.invoke(main, ["validate", self.kyc_path])
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("[OK]", res.output)

    def test_assess_markdown_pass_on_static_site(self) -> None:
        res = self.runner.invoke(main, ["assess", self.site_path, "--format", "md"])
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("综合隐私、数据安全与 AI 影响评估报告", res.output)
        self.assertIn("PASS（自动放行）", res.output)
        self.assertIn("## 五、 专项影响评估", res.output)
        self.assertIn("N/A", res.output)
        self.assertIn("```mermaid", res.output)

    def test_assess_markdown_block_on_kyc(self) -> None:
        res = self.runner.invoke(main, ["assess", self.kyc_path, "--format", "md"])
        self.assertEqual(res.exit_code, 1)
        self.assertIn("BLOCK（阻断合并）", res.output)
        self.assertIn("RL-03", res.output)
        self.assertIn("RL-05", res.output)
        self.assertIn("## 五、 专项影响评估", res.output)
        self.assertIn("## 六、 LINDDUN", res.output)

    def test_assess_pr_comment_and_json_formats(self) -> None:
        pr_res = self.runner.invoke(
            main, ["assess", self.kyc_path, "--format", "pr-comment", "--no-fail"]
        )
        self.assertEqual(pr_res.exit_code, 0, pr_res.output)
        self.assertIn("DPIA-as-Code 隐私与合规门禁摘要", pr_res.output)

        json_res = self.runner.invoke(
            main, ["assess", self.site_path, "--format", "json"]
        )
        self.assertEqual(json_res.exit_code, 0, json_res.output)
        parsed = json.loads(json_res.output)
        self.assertEqual(parsed["system_id"], "corp-marketing-site")
        self.assertEqual(parsed["gate"]["status"], "pass")

    def test_serve_blocks_non_loopback_bind_before_initial_user_setup(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp_dir:
            res = self.runner.invoke(
                main,
                ["serve", "--host", "0.0.0.0", "--port", "8000"],
                env={"DPIA_DATA_DIR": tmp_dir},
            )
            self.assertEqual(res.exit_code, 2)
            self.assertIn("SECURITY BLOCK", res.output)

    def test_diff_command_outputs_markdown_and_regression_exit_code(self) -> None:
        ok_res = self.runner.invoke(
            main, ["diff", self.site_path, self.site_path, "--fail-on-regression"]
        )
        self.assertEqual(ok_res.exit_code, 0, ok_res.output)
        self.assertIn("语义 Diff 报告", ok_res.output)

        reg_res = self.runner.invoke(
            main,
            ["diff", self.site_path, self.kyc_path, "--format", "pr-comment", "--fail-on-regression"],
        )
        self.assertEqual(reg_res.exit_code, 1)
        self.assertIn("语义风险 Diff", reg_res.output)

        json_res = self.runner.invoke(
            main, ["diff", self.site_path, self.kyc_path, "--format", "json"]
        )
        self.assertEqual(json_res.exit_code, 0, json_res.output)
        parsed = json.loads(json_res.output)
        self.assertTrue(parsed["has_regression"])

    def test_drift_command_detects_demo_openapi_drift_and_fails_on_flag(self) -> None:
        demo_dir = str(ROOT / "examples" / "drift_demo")
        res = self.runner.invoke(
            main,
            [
                "drift",
                self.site_path,
                "--scan-path",
                demo_dir,
                "--format",
                "md",
                "--fail-on-drift",
            ],
        )
        self.assertEqual(res.exit_code, 1)
        self.assertIn("DRIFT DETECTED", res.output)
        self.assertIn("face_embedding", res.output)

        json_res = self.runner.invoke(
            main,
            ["drift", self.site_path, "--scan-path", demo_dir, "--format", "json"],
        )
        self.assertEqual(json_res.exit_code, 0, json_res.output)
        parsed = json.loads(json_res.output)
        self.assertTrue(parsed["has_drift"])
        self.assertEqual(set(parsed["undeclared_categories"]), {"biometric", "government_id"})

    def test_create_user_auditor_and_rotate_keys_cli(self) -> None:
        import os
        import tempfile

        from cryptography.fernet import Fernet

        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = Path(tmpdir) / "cli_rbac.db"
            k_old = Fernet.generate_key().decode("ascii")
            k_new = Fernet.generate_key().decode("ascii")
            env = {
                **os.environ,
                "DPIA_DB_PATH": str(db_file),
                "DPIA_ENCRYPTION_KEY": k_old,
                "DPIA_TEST_AUD_PW": "AuditorCli#2026!",
            }
            res_user = self.runner.invoke(
                main,
                [
                    "create-user",
                    "--username",
                    "aud_cli",
                    "--role",
                    "auditor",
                    "--password-env",
                    "DPIA_TEST_AUD_PW",
                ],
                env=env,
            )
            self.assertEqual(res_user.exit_code, 0, res_user.output)
            self.assertIn("role=auditor", res_user.output)

            env_rot = {
                **env,
                "DPIA_ENCRYPTION_KEY": k_new,
                "DPIA_PREVIOUS_ENCRYPTION_KEYS": k_old,
            }
            res_rot = self.runner.invoke(main, ["rotate-keys", "--dry-run"], env=env_rot)
            self.assertEqual(res_rot.exit_code, 0, res_rot.output)
            self.assertIn("[DRY-RUN]", res_rot.output)
            self.assertIn("AES-256-GCM+HKDF-SHA256", res_rot.output)


if __name__ == "__main__":
    unittest.main()
