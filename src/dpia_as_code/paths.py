"""Centralized filesystem resource path resolution for DPIA-as-Code.

Supports three runtime layouts seamlessly:
1. Source checkout (editable / repo root)
2. Environment variable overrides (`DPIA_RULES_DIR`, `DPIA_EXAMPLES_DIR`, `DPIA_DATA_DIR`)
3. Frozen/bundled executable (`sys._MEIPASS`)
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def get_package_dir() -> Path:
    """Return the `src/dpia_as_code` package directory."""
    return Path(__file__).resolve().parent


def get_repo_root() -> Path:
    """Resolve the repository or bundle root containing `rules/` and `examples/`."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)

    current = Path(__file__).resolve().parent
    for parent in current.parents:
        if (parent / "rules").is_dir() or (parent / "pyproject.toml").is_file():
            return parent

    return Path.cwd()


def get_rules_dir(override: str | Path | None = None) -> Path:
    """Resolve the Policy-as-Code `rules/` directory."""
    if override is not None:
        return Path(override)
    env_val = os.environ.get("DPIA_RULES_DIR", "").strip()
    if env_val:
        return Path(env_val)
    return get_repo_root() / "rules"


def get_examples_dir(override: str | Path | None = None) -> Path:
    """Resolve the reference `examples/` directory."""
    if override is not None:
        return Path(override)
    env_val = os.environ.get("DPIA_EXAMPLES_DIR", "").strip()
    if env_val:
        return Path(env_val)
    return get_repo_root() / "examples"


def get_data_dir(override: str | Path | None = None) -> Path:
    """Resolve the local persistence directory (for SQLite DB and local dev secrets)."""
    if override is not None:
        return Path(override)
    env_val = os.environ.get("DPIA_DATA_DIR", "").strip()
    if env_val:
        return Path(env_val)
    return get_repo_root() / "data"


def get_web_static_dir() -> Path:
    """Return the static assets directory for the Web Workbench."""
    return get_package_dir() / "web" / "static"
