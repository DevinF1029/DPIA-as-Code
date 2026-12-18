# Changelog

All notable changes to **DPIA-as-Code** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.2.0] - 2026-12-18

### Added
- **HKDF-SHA256 + AES-256-GCM + Context-Bound AAD Encryption & Key Rotation (`security/crypto.py`, `dpia rotate-keys`)**:
  - Added `AEADProvider` protocol, `AES256GCMProvider` (RFC 5869 HKDF-SHA256 key derivation, 96-bit CSPRNG nonce, 8-hex-char `kid`, `v2$<kid>$<nonce_b64u>$<ct_b64u>`), and `build_field_aad("assessments", record_id, column, system_id)` to defeat cross-row cut-and-paste, cross-column swap, and unencrypted context tampering.
  - Added `DPIA_PREVIOUS_ENCRYPTION_KEYS` config support, transparent decryption of legacy `v1` Fernet tokens & retired `kid` ciphertexts, and `dpia rotate-keys [--dry-run]` CLI / `SqliteRepository.rotate_encryption_keys()`.
  - Added `scripts/benchmark_crypto.py` micro-benchmark showing sub-millisecond median latency (`11.2 / 14.6 us` @ 1 KB, `478.7 / 662.4 us` @ 100 KB) and smaller envelope size than `v1` Fernet.
- **Three-Lines-of-Defense RBAC, Separation of Duties (SoD) & Instant Token Revocation (`security/rbac.py`, `web/api.py`, `web/static/`)**:
  - Enforced least-privilege matrix for `reporter` (1LoD: own-assessment scope preventing OWASP API1 BOLA, no remediation closure, no org-wide audit disclosure), `dpo` (2LoD: full access, evidence-required remediation `Closed` gate, `/api/admin/users` lifecycle control), and `auditor` (3LoD: global read-only + strict `403` on writes; provisioned via `dpia create-user --role auditor` or DPO UI).
  - Added server-side `is_active` and `token_version` checks on every authenticated request, `POST /api/auth/change-password`, `AUTHZ_DENIED` audit chain logging, idempotent SQLite schema migration, and role-aware Workbench UI controls.
- **Adversarial Security Regression Suite (`tests/test_security_adversarial.py`)**:
  - Added `ATK-01`..`ATK-06b` tests covering ciphertext cut-and-paste, column swap, context tampering, BOLA, SoD, read-only auditor enforcement, instant token revocation, and legacy `v1`/`v2` key rotation (**76 total automated tests**).
- **Semantic Risk Diff Engine (`dpia diff`)**: Added `models/diff.py`, `engines/diff_engine.py` (`diff_dataflows`), `reporter.py` Diff templates (`md`/`pr-comment`/`json`), and `dpia diff --fail-on-regression` CLI to surface structural changes, new red lines, newly triggered assessments, and per-finding LINDDUN score deltas between base and head specs.
- **Policy-Architecture Drift Guard (`dpia drift`)**: Added `rules/drift_signatures.yaml`, `models/drift.py`, `engines/drift_detector.py` (`detect_drift`), `examples/drift_demo/openapi_kyc_v2.yaml`, and `dpia drift --fail-on-drift` CLI scanning OpenAPI/JSON Schema properties, Python AST model fields, and PR changed code paths against `dataflow.yaml`.
- **Smart PR Auto-Discovery CI Gate**: Upgraded `.github/workflows/dpia-gate.yml` to automatically discover changed `*dataflow*.yaml` / `examples/*.yaml` files in PRs, run baseline `dpia diff`, execute `dpia drift`, and post an aggregated idempotent PR summary comment.
- **Unified Runtime Config & Path Resolution**: Added `src/dpia_as_code/paths.py` (`get_repo_root`, `get_rules_dir`, `get_examples_dir`, `get_data_dir`, `get_web_static_dir`) and `src/dpia_as_code/config.py` (`AppConfig`, `load_config`) supporting `DPIA_*` environment overrides (`DPIA_HOST`, `DPIA_PORT`, `DPIA_DB_PATH`, `DPIA_ENCRYPTION_KEY`, `DPIA_AUTH_SECRET`, `DPIA_TOKEN_TTL_HOURS`) and git-ignored local dev secret bootstrapping (`data/.local_secrets.json`).
- **Dual Security Modules (`src/dpia_as_code/security/`)**:
  - `crypto.py`: Upgraded from initial `v1` Fernet to `v2` HKDF-SHA256 + AES-256-GCM + AAD authenticated field encryption with canonical JSON SHA-256 provenance digests (`sha256_json`).
  - `auth.py`: Salted `hashlib.scrypt` password hashing, stateless HMAC-SHA256 signed session tokens with `token_version`, loopback-only `/api/auth/setup`, `dpia serve` non-loopback protection before setup, and append-only SHA-256 hash-chain computation (`compute_audit_hash`).
- **Encrypted SQLite Persistence & Governance Repository (`src/dpia_as_code/storage/sqlite_repo.py`)**:
  - Added 4-table schema (`users`, `assessments`, `remediations`, `audit_logs`) separating indexed query columns from encrypted specification/review/report/Markdown blobs.
  - Added full-chain tamper detection (`verify_audit_chain()`) and enterprise aggregation (`get_dashboard_summary()`).
- **Web Auth, Archive & Governance Dashboard (`src/dpia_as_code/web/`)**:
  - Added `/api/auth/setup`, `/api/auth/login`, `/api/auth/logout`, `/api/auth/me`, `/api/auth/change-password`, `/api/admin/users*`, `/api/assessments*`, `/api/remediations/{id}`, and `/api/dashboard` (`HttpOnly; SameSite=Strict` cookie + `Bearer` token support).
  - Updated SPA (`index.html`, `app.js`) with Login/Setup Modal, Change Password modal, DPO user management panel, role-aware remediation/audit controls, encrypted snapshot archiving (`保存评估存档`), archive reload, expiring waiver alerts, and audit hash-chain status display.
- **Technical Architecture Documentation & Expanded Test Suite**:
  - Added [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) detailing engineering topology, threat models (`A1`–`A4`), security primitives, SQLite schema, API contracts, crypto benchmarks, and production evolution paths.
  - Expanded test coverage from 37 to **76 automated unit & adversarial tests** across `tests/test_config.py`, `tests/test_diff.py`, `tests/test_drift.py`, `tests/test_security.py`, `tests/test_security_adversarial.py`, `tests/test_storage.py`, `tests/test_cli.py`, and `tests/test_web.py`.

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
