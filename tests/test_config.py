"""Unit tests for centralized resource paths (`paths.py`) and config (`config.py`)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dpia_as_code.config import load_config  # noqa: E402
from dpia_as_code.paths import (  # noqa: E402
    get_examples_dir,
    get_repo_root,
    get_rules_dir,
    get_web_static_dir,
)


class TestPathsAndConfig(unittest.TestCase):
    def test_default_resource_paths_exist(self) -> None:
        self.assertEqual(get_repo_root(), ROOT)
        self.assertTrue(get_rules_dir().is_dir())
        self.assertTrue(get_examples_dir().is_dir())
        self.assertTrue((get_web_static_dir() / "index.html").is_file())

    def test_load_config_from_env_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "custom.db"
            cfg = load_config(
                env={
                    "DPIA_HOST": "0.0.0.0",
                    "DPIA_PORT": "9090",
                    "DPIA_DB_PATH": str(db_file),
                    "DPIA_ENCRYPTION_KEY": "test-fernet-key-override",
                    "DPIA_AUTH_SECRET": "test-auth-secret-override",
                    "DPIA_TOKEN_TTL_HOURS": "48",
                }
            )
            self.assertEqual(cfg.host, "0.0.0.0")
            self.assertEqual(cfg.port, 9090)
            self.assertEqual(cfg.db_path, db_file)
            self.assertEqual(cfg.encryption_key, "test-fernet-key-override")
            self.assertEqual(cfg.auth_secret, "test-auth-secret-override")
            self.assertEqual(cfg.token_ttl_hours, 48)
            # Explicit secrets must not write .local_secrets.json
            self.assertFalse((Path(tmp) / ".local_secrets.json").exists())

    def test_auto_generated_local_secrets_persist_across_reloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {"DPIA_DATA_DIR": tmp}
            cfg1 = load_config(env=env)
            secrets_file = Path(tmp) / ".local_secrets.json"
            self.assertTrue(secrets_file.is_file())
            self.assertEqual(cfg1.db_path, Path(tmp) / "dpia.db")
            self.assertEqual(len(cfg1.encryption_key), 44)

            cfg2 = load_config(env=env)
            self.assertEqual(cfg1.encryption_key, cfg2.encryption_key)
            self.assertEqual(cfg1.auth_secret, cfg2.auth_secret)

    def test_invalid_port_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValidationError):
                load_config(env={"DPIA_DATA_DIR": tmp, "DPIA_PORT": "70000"})


if __name__ == "__main__":
    unittest.main()
