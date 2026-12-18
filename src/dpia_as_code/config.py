"""Centralized runtime configuration for DPIA-as-Code CLI and Web Workbench.

Reads configuration from environment variables (`DPIA_*`) with safe local defaults.
If `DPIA_ENCRYPTION_KEY` or `DPIA_AUTH_SECRET` are not explicitly provided, stable
random keys are generated once and stored in `data/.local_secrets.json` (git-ignored)
so encrypted database records remain readable across local restarts.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
from collections.abc import Mapping
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from dpia_as_code.paths import get_data_dir, get_examples_dir, get_rules_dir


def _generate_fernet_key() -> str:
    """Generate a URL-safe base64-encoded 32-byte key compatible with Fernet."""
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


def _load_or_create_local_secrets(secrets_path: Path) -> dict[str, str]:
    """Load persisted local dev secrets, creating any missing keys once."""
    existing: dict[str, str] = {}
    if secrets_path.is_file():
        try:
            loaded = json.loads(secrets_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = {
                    str(k): str(v) for k, v in loaded.items() if isinstance(v, str) and v
                }
        except (OSError, json.JSONDecodeError):
            existing = {}

    updated = False
    if "encryption_key" not in existing:
        existing["encryption_key"] = _generate_fernet_key()
        updated = True
    if "auth_secret" not in existing:
        existing["auth_secret"] = secrets.token_urlsafe(32)
        updated = True

    if updated:
        secrets_path.parent.mkdir(parents=True, exist_ok=True)
        secrets_path.write_text(
            json.dumps(existing, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return existing


class AppConfig(BaseModel):
    """Application settings resolved from environment variables and defaults."""

    model_config = ConfigDict(frozen=True)

    host: str = Field(default="127.0.0.1", description="Web server bind host (DPIA_HOST).")
    port: int = Field(default=8000, ge=1, le=65535, description="Web server port (DPIA_PORT).")
    rules_dir: Path = Field(description="Policy-as-Code rules directory (DPIA_RULES_DIR).")
    examples_dir: Path = Field(description="Example specifications directory (DPIA_EXAMPLES_DIR).")
    db_path: Path = Field(description="SQLite database file path (DPIA_DB_PATH).")
    encryption_key: str = Field(
        description="Primary 32-byte key for AES-256-GCM field encryption (DPIA_ENCRYPTION_KEY)."
    )
    previous_encryption_keys: tuple[str, ...] = Field(
        default=(),
        description="Optional retired encryption keys for zero-downtime key rotation (DPIA_PREVIOUS_ENCRYPTION_KEYS).",
    )
    auth_secret: str = Field(description="HMAC secret for session tokens (DPIA_AUTH_SECRET).")
    token_ttl_hours: int = Field(
        default=24, ge=1, description="Session token lifetime in hours (DPIA_TOKEN_TTL_HOURS)."
    )


def load_config(env: Mapping[str, str] | None = None) -> AppConfig:
    """Resolve `AppConfig` from `env` (defaults to `os.environ`)."""
    source = os.environ if env is None else env

    host = source.get("DPIA_HOST", "").strip() or "127.0.0.1"
    raw_port = source.get("DPIA_PORT", "").strip()
    port = int(raw_port) if raw_port else 8000

    raw_ttl = source.get("DPIA_TOKEN_TTL_HOURS", "").strip()
    token_ttl_hours = int(raw_ttl) if raw_ttl else 24

    raw_rules = source.get("DPIA_RULES_DIR", "").strip()
    rules_dir = get_rules_dir(raw_rules if raw_rules else None)

    raw_examples = source.get("DPIA_EXAMPLES_DIR", "").strip()
    examples_dir = get_examples_dir(raw_examples if raw_examples else None)

    raw_data_dir = source.get("DPIA_DATA_DIR", "").strip()
    data_dir = get_data_dir(raw_data_dir if raw_data_dir else None)

    raw_db = source.get("DPIA_DB_PATH", "").strip()
    db_path = Path(raw_db) if raw_db else (data_dir / "dpia.db")

    encryption_key = source.get("DPIA_ENCRYPTION_KEY", "").strip()
    raw_prev_keys = source.get("DPIA_PREVIOUS_ENCRYPTION_KEYS", "").strip()
    previous_encryption_keys = tuple(
        k.strip() for k in raw_prev_keys.split(",") if k.strip()
    )
    auth_secret = source.get("DPIA_AUTH_SECRET", "").strip()

    if not encryption_key or not auth_secret:
        local_secrets = _load_or_create_local_secrets(db_path.parent / ".local_secrets.json")
        if not encryption_key:
            encryption_key = local_secrets["encryption_key"]
        if not auth_secret:
            auth_secret = local_secrets["auth_secret"]

    return AppConfig(
        host=host,
        port=port,
        rules_dir=rules_dir,
        examples_dir=examples_dir,
        db_path=db_path,
        encryption_key=encryption_key,
        previous_encryption_keys=previous_encryption_keys,
        auth_secret=auth_secret,
        token_ttl_hours=token_ttl_hours,
    )
