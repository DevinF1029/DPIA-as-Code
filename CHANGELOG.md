# Changelog

All notable changes to **DPIA-as-Code** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **Semantic Risk Diff Engine (`dpia diff`)**: Added `models/diff.py`, `engines/diff_engine.py` (`diff_dataflows`), `reporter.py` Diff templates (`md`/`pr-comment`/`json`), and `dpia diff --fail-on-regression` CLI to surface structural changes, new red lines, newly triggered assessments, and per-finding LINDDUN score deltas between base and head specs.
- **Policy-Architecture Drift Guard (`dpia drift`)**: Added `rules/drift_signatures.yaml`, `models/drift.py`, `engines/drift_detector.py` (`detect_drift`), `examples/drift_demo/openapi_kyc_v2.yaml`, and `dpia drift --fail-on-drift` CLI scanning OpenAPI/JSON Schema properties, Python AST model fields, and PR changed code paths against `dataflow.yaml`.
- **Smart PR Auto-Discovery CI Gate**: Upgraded `.github/workflows/dpia-gate.yml` to automatically discover changed `*dataflow*.yaml` / `examples/*.yaml` files in PRs, run baseline `dpia diff`, execute `dpia drift`, and post an aggregated idempotent PR summary comment.
- **Unified Runtime Config & Path Resolution**: Added `src/dpia_as_code/paths.py` (`get_repo_root`, `get_rules_dir`, `get_examples_dir`, `get_data_dir`, `get_web_static_dir`) and `src/dpia_as_code/config.py` (`AppConfig`, `load_config`) supporting `DPIA_*` environment overrides (`DPIA_HOST`, `DPIA_PORT`, `DPIA_DB_PATH`, `DPIA_ENCRYPTION_KEY`, `DPIA_AUTH_SECRET`, `DPIA_TOKEN_TTL_HOURS`) and git-ignored local dev secret bootstrapping (`data/.local_secrets.json`).
- **Dual Security Modules (`src/dpia_as_code/security/`)**:
  - `crypto.py`: Application-layer authenticated encryption at rest (`FieldCipher` backed by `cryptography.fernet.Fernet`) and canonical JSON SHA-256 provenance digests (`sha256_json`).
  - `auth.py`: Salted `hashlib.scrypt` password hashing, stateless HMAC-SHA256 signed session tokens, and append-only SHA-256 hash-chain computation (`compute_audit_hash`).
- **Encrypted SQLite Persistence & Governance Repository (`src/dpia_as_code/storage/sqlite_repo.py`)**:
  - Added 4-table schema (`users`, `assessments`, `remediations`, `audit_logs`) separating indexed query columns from Fernet-encrypted specification/review/report/Markdown blobs.
  - Added full-chain tamper detection (`verify_audit_chain()`) and enterprise aggregation (`get_dashboard_summary()`).
- **Web Auth, Archive & Governance Dashboard (`src/dpia_as_code/web/`)**:
  - Added `/api/auth/login`, `/api/auth/logout`, `/api/auth/me`, `/api/assessments*`, `/api/remediations/{id}`, and `/api/dashboard` (`HttpOnly` cookie + `Bearer` token support).
  - Updated SPA (`index.html`, `app.js`) with Login Modal, encrypted snapshot archiving (`保存评估存档`), archive reload, remediation status updates, expiring waiver alerts, and audit hash-chain status display.
- **Technical Architecture Documentation & Expanded Test Suite**:
  - Added [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) detailing engineering topology, security primitives, SQLite schema, API contracts, and production evolution paths.
  - Expanded test coverage to **54 automated tests** (`tests/test_config.py`, `tests/test_security.py`, `tests/test_storage.py`, `tests/test_web.py`).

---

## [0.1.0] - 2026-11-22

### Added
- **Four-Layer GRC-as-Code Architecture**:
  - Layer 1 (`governance/`): Governance policy, multi-jurisdiction regulatory traceability matrix (GDPR / EU AI Act / China CSL, DSL, PIPL, NDSR), integrated assessment methodology (LINDDUN × CNIL × GB/T 39335), 25-control catalog (`PC-xxx-xx`), SOP, and audit templates.
  - Layer 2 (`rules/`): Machine-readable Policy-as-Code packs for statutory red lines (`RL-01`..`RL-05`), multi-jurisdiction thresholds & cross-jurisdiction conflicts, LINDDUN mapping & maturity reduction parameters, and the 25-control catalog.
  - Layer 3 (`schemas/` & `models/`): Strict Pydantic v2 models and exported JSON Schema (Draft 2020-12) covering `AISystemDeclaration`, `RiskWaiver`, CIIO / important data classifications, and optional financial sector hooks (`industry_sector`, `financial_data_level`, `Jurisdiction.CN_FIN_NFRA`).
  - Layer 4 (`engines/`): DFD Mermaid & RoPA generator, threshold & red-line engine, LINDDUN scorer with anti-greenwashing maturity reduction (`planned = 0`, `implemented = -1`, `verified = -2`), and CI/CD merge gate with waiver expiry enforcement.
- **CLI & CI/CD Integration**:
  - `dpia validate`, `dpia assess` (`md` / `pr-comment` / `json`), and `dpia serve` commands.
  - GitHub Actions workflow (`.github/workflows/dpia-gate.yml`) for unit tests, schema verification, audit artifact upload, idempotent PR risk summary comments, and `BLOCK` merge gating.
- **Interactive Web Compliance Workbench**:
  - FastAPI backend (`src/dpia_as_code/web/api.py`) and zero-build Alpine.js + Tailwind + Mermaid frontend (`src/dpia_as_code/web/static/`).
  - 5-step guided wizard, What-if control maturity simulation, interactive dynamic DPIA assessment sheet (with conditional FRIA & Important Data sections), remediation CSV export, Markdown/PDF report export, and bidirectional `dataflow.yaml` import/export.
- **Examples & Sample Reports**:
  - `static_marketing_site.yaml` (`PASS`), `facial_recognition_kyc.yaml` (`BLOCK`), and `banking_retail_credit_ai.yaml` (`WARN`), along with generated Chinese audit reports in `examples/sample_reports/`.
