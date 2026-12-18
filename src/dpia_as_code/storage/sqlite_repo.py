"""SQLite persistence implementation with encrypted payloads and tamper-evident audit logs.

Tables:
1. `users`: Authenticated accounts (`reporter`, `dpo`) with scrypt password hashes.
2. `assessments`: Archived DPIA/PIA/FRIA snapshots with Fernet-encrypted payloads and SHA-256 provenance.
3. `remediations`: Cross-system remediation action items extracted from assessments.
4. `audit_logs`: Append-only hash-chained audit trail (`prev_hash` -> `entry_hash`).
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from dpia_as_code.models import AssessmentReport, DataFlowModel, HumanReviewSheet
from dpia_as_code.reporter import build_default_remediations
from dpia_as_code.security import (
    GENESIS_AUDIT_HASH,
    FieldCipher,
    build_field_aad,
    compute_audit_hash,
    hash_password,
    parse_role,
    sha256_json,
    validate_password_strength,
    verify_password,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    token_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY,
    assessment_code TEXT NOT NULL,
    system_id TEXT NOT NULL,
    system_name TEXT NOT NULL,
    industry_sector TEXT NOT NULL,
    gate_status TEXT NOT NULL,
    inherent_level TEXT NOT NULL,
    inherent_score INTEGER NOT NULL,
    residual_level TEXT NOT NULL,
    residual_score INTEGER NOT NULL,
    total_findings INTEGER NOT NULL,
    dpia_required INTEGER NOT NULL,
    fria_required INTEGER NOT NULL,
    important_data_required INTEGER NOT NULL,
    financial_required INTEGER NOT NULL,
    spec_sha256 TEXT NOT NULL,
    rules_sha256 TEXT NOT NULL,
    waivers_summary_json TEXT NOT NULL,
    encrypted_spec TEXT NOT NULL,
    encrypted_review TEXT NOT NULL,
    encrypted_report TEXT NOT NULL,
    encrypted_markdown TEXT NOT NULL,
    submitted_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_assessments_system_created
    ON assessments(system_id, created_at DESC);

CREATE TABLE IF NOT EXISTS remediations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    system_id TEXT NOT NULL,
    system_name TEXT NOT NULL,
    rem_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    control_id TEXT NOT NULL,
    action TEXT NOT NULL,
    owner TEXT NOT NULL,
    due_date TEXT NOT NULL,
    evidence TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_remediations_status
    ON remediations(status, due_date);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


# ----------------------------------------------------------------------
# Repository DTO models
# ----------------------------------------------------------------------


class UserRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: int
    username: str
    display_name: str
    role: str
    is_active: bool = True
    token_version: int = 1
    created_at: str = ""


class KeyRotationResult(BaseModel):
    total_rows: int
    reencrypted_rows: int
    skipped_rows: int
    active_kid: str
    algorithm: str
    dry_run: bool = False


class AssessmentSummary(BaseModel):
    id: str
    assessment_code: str
    system_id: str
    system_name: str
    industry_sector: str
    gate_status: Literal["pass", "warn", "block"]
    inherent_level: str
    inherent_score: int
    residual_level: str
    residual_score: int
    total_findings: int
    dpia_required: bool
    fria_required: bool
    important_data_required: bool
    financial_required: bool
    spec_sha256: str
    rules_sha256: str
    submitted_by: str
    created_at: str


class AssessmentDetail(AssessmentSummary):
    spec: dict[str, Any]
    review: dict[str, Any]
    report: dict[str, Any]
    markdown: str


class RemediationRecord(BaseModel):
    id: int
    assessment_id: str
    system_id: str
    system_name: str
    rem_id: str
    finding_id: str
    control_id: str
    action: str
    owner: str
    due_date: str
    evidence: str
    status: Literal["Open", "In Progress", "Closed"]
    updated_by: str
    updated_at: str


class AuditLogRecord(BaseModel):
    id: int
    actor: str
    action: str
    target_id: str
    details_json: str
    prev_hash: str
    entry_hash: str
    created_at: str


class AuditChainResult(BaseModel):
    valid: bool
    total_entries: int
    broken_at_id: int | None = None
    reason: str


class ExpiringWaiverAlert(BaseModel):
    assessment_id: str
    system_id: str
    system_name: str
    waiver_id: str
    risk_level: str
    expires_at: str
    days_remaining: int
    expired: bool


class DashboardSummary(BaseModel):
    total_assessments: int
    unique_systems: int
    gate_counts: dict[Literal["pass", "warn", "block"], int] = Field(
        default_factory=lambda: {"pass": 0, "warn": 0, "block": 0}
    )
    remediation_counts: dict[Literal["Open", "In Progress", "Closed"], int] = Field(
        default_factory=lambda: {"Open": 0, "In Progress": 0, "Closed": 0}
    )
    expiring_waivers: list[ExpiringWaiverAlert] = Field(default_factory=list)
    recent_assessments: list[AssessmentSummary] = Field(default_factory=list)
    open_remediations: list[RemediationRecord] = Field(default_factory=list)
    recent_audit_logs: list[AuditLogRecord] = Field(default_factory=list)
    audit_chain: AuditChainResult
    cipher_algorithm: str = "AES-256-GCM+HKDF-SHA256+AAD"
    active_kid: str = ""


# ----------------------------------------------------------------------
# SQLite Repository
# ----------------------------------------------------------------------


class SqliteRepository:
    """Thread-safe SQLite repository with application-layer AES-256-GCM+AAD field encryption."""

    def __init__(
        self,
        db_path: str | Path,
        encryption_key: str,
        previous_encryption_keys: tuple[str, ...] | list[str] = (),
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._cipher = FieldCipher(encryption_key, previous_keys=previous_encryption_keys)
        self._init_schema()

    @property
    def active_kid(self) -> str:
        return self._cipher.active_kid

    @property
    def cipher_algorithm(self) -> str:
        return self._cipher.algorithm_spec

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)
            # Idempotent migration for pre-RBAC databases
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(users)").fetchall()
            }
            if "is_active" not in cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1"
                )
            if "token_version" not in cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1"
                )

    @staticmethod
    def _assessment_aad(record_id: str, column: str, system_id: str) -> bytes:
        return build_field_aad("assessments", record_id, column, system_id)

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            id=int(row["id"]),
            username=row["username"],
            display_name=row["display_name"],
            role=row["role"],
            is_active=bool(row["is_active"]),
            token_version=int(row["token_version"]),
            created_at=row["created_at"],
        )

    def user_count(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def _append_audit_in_tx(
        conn: sqlite3.Connection,
        actor: str,
        action: str,
        target_id: str,
        details: dict[str, Any],
        created_at: str,
    ) -> str:
        last_row = conn.execute(
            "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = last_row["entry_hash"] if last_row else GENESIS_AUDIT_HASH
        details_json = json.dumps(details, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        entry_hash = compute_audit_hash(
            prev_hash=prev_hash,
            actor=actor,
            action=action,
            target_id=target_id,
            details_json=details_json,
            created_at=created_at,
        )
        conn.execute(
            "INSERT INTO audit_logs (actor, action, target_id, details_json, prev_hash, entry_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (actor, action, target_id, details_json, prev_hash, entry_hash, created_at),
        )
        return entry_hash

    def append_security_audit(
        self,
        actor: str,
        action: str,
        target_id: str,
        details: dict[str, Any],
    ) -> str:
        """Append a standalone security event to the SHA-256 hash-chained audit log."""
        now = self._utc_now()
        with self._connect() as conn:
            return self._append_audit_in_tx(
                conn,
                actor=actor,
                action=action,
                target_id=target_id,
                details=details,
                created_at=now,
            )

    # ------------------------------------------------------------------
    # Users & Authentication
    # ------------------------------------------------------------------

    def authenticate_user(self, username: str, password: str) -> UserRecord | None:
        """Verify username, active status, and scrypt password hash."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, display_name, role, password_hash, is_active, token_version, created_at "
                "FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if not row or not bool(row["is_active"]):
            return None
        if not verify_password(password, row["password_hash"]):
            return None
        return self._row_to_user(row)

    def get_user_by_username(self, username: str) -> UserRecord | None:
        """Fetch live user state (including `is_active` and `token_version`)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, display_name, role, is_active, token_version, created_at "
                "FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        return self._row_to_user(row) if row else None

    def list_users(self) -> list[UserRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, username, display_name, role, is_active, token_version, created_at "
                "FROM users ORDER BY id ASC"
            ).fetchall()
        return [self._row_to_user(r) for r in rows]

    def set_user_active(
        self, username: str, is_active: bool, actor: str
    ) -> UserRecord | None:
        """Enable or disable a user and bump `token_version` to revoke active sessions."""
        now = self._utc_now()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT id, username, is_active FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if existing is None:
                return None
            conn.execute(
                "UPDATE users SET is_active = ?, token_version = token_version + 1 WHERE username = ?",
                (1 if is_active else 0, username),
            )
            self._append_audit_in_tx(
                conn,
                actor=actor,
                action="ACTIVATE_USER" if is_active else "DEACTIVATE_USER",
                target_id=username,
                details={"is_active": is_active},
                created_at=now,
            )
            updated = conn.execute(
                "SELECT id, username, display_name, role, is_active, token_version, created_at "
                "FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        return self._row_to_user(updated)

    def change_password(
        self,
        username: str,
        old_password: str | None,
        new_password: str,
        actor: str,
        *,
        require_old: bool = True,
    ) -> UserRecord | None:
        """Update password after policy check and bump `token_version` to revoke prior tokens."""
        validate_password_strength(new_password)
        now = self._utc_now()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if row is None:
                return None
            if require_old and (
                not old_password or not verify_password(old_password, row["password_hash"])
            ):
                raise ValueError("当前密码不正确。")
            new_hash = hash_password(new_password)
            conn.execute(
                "UPDATE users SET password_hash = ?, token_version = token_version + 1 WHERE username = ?",
                (new_hash, username),
            )
            self._append_audit_in_tx(
                conn,
                actor=actor,
                action="CHANGE_PASSWORD",
                target_id=username,
                details={"self_service": actor == username},
                created_at=now,
            )
            updated = conn.execute(
                "SELECT id, username, display_name, role, is_active, token_version, created_at "
                "FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        return self._row_to_user(updated)

    def create_user(
        self,
        username: str,
        password: str,
        display_name: str,
        role: str = "reporter",
        actor: str = "system",
    ) -> UserRecord:
        """Register a new user with password-policy enforcement and scrypt hashing."""
        clean_user = username.strip()
        if not clean_user:
            raise ValueError("用户名不能为空。")
        normalized_role = parse_role(role).value
        validate_password_strength(password)
        clean_name = display_name.strip() or clean_user
        now = self._utc_now()
        pw_hash = hash_password(password)
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?", (clean_user,)
            ).fetchone()
            if existing is not None:
                raise ValueError(f"用户 '{clean_user}' 已存在。")
            cur = conn.execute(
                "INSERT INTO users (username, display_name, role, password_hash, is_active, token_version, created_at) "
                "VALUES (?, ?, ?, ?, 1, 1, ?)",
                (clean_user, clean_name, normalized_role, pw_hash, now),
            )
            self._append_audit_in_tx(
                conn,
                actor=actor,
                action="CREATE_USER",
                target_id=clean_user,
                details={"role": normalized_role},
                created_at=now,
            )
            user_id = int(cur.lastrowid)
        return UserRecord(
            id=user_id,
            username=clean_user,
            display_name=clean_name,
            role=normalized_role,
            is_active=True,
            token_version=1,
            created_at=now,
        )

    # ------------------------------------------------------------------
    # Assessments & Remediations
    # ------------------------------------------------------------------

    def save_assessment(
        self,
        model: DataFlowModel,
        report: AssessmentReport,
        review: HumanReviewSheet | None,
        markdown: str,
        actor: str,
        rules_sha256: str = "",
    ) -> str:
        """Encrypt and persist an assessment snapshot, its remediations, and an audit entry."""
        now = self._utc_now()
        record_id = f"ASSESS-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
        sheet = review or HumanReviewSheet()
        assessment_code = (
            sheet.assessment_id
            or f"DPIA-{datetime.now(UTC).strftime('%Y%m%d')}-{model.metadata.system_id[:14].upper()}"
        )

        spec_dict = model.model_dump(mode="json", exclude_none=True)
        review_dict = sheet.model_dump(mode="json")
        report_dict = report.model_dump(mode="json")
        spec_sha = sha256_json(spec_dict)

        waivers_summary = [
            {
                "waiver_id": w.waiver_id,
                "risk_level": w.risk_level.value,
                "expires_at": w.expires_at.isoformat(),
            }
            for w in model.metadata.risk_waivers
        ]

        sys_id = model.metadata.system_id
        encrypted_spec = self._cipher.encrypt_json(
            spec_dict, aad=self._assessment_aad(record_id, "encrypted_spec", sys_id)
        )
        encrypted_review = self._cipher.encrypt_json(
            review_dict, aad=self._assessment_aad(record_id, "encrypted_review", sys_id)
        )
        encrypted_report = self._cipher.encrypt_json(
            report_dict, aad=self._assessment_aad(record_id, "encrypted_report", sys_id)
        )
        encrypted_markdown = self._cipher.encrypt_text(
            markdown, aad=self._assessment_aad(record_id, "encrypted_markdown", sys_id)
        )

        remediations = (
            sheet.remediations if sheet.remediations else build_default_remediations(report)
        )

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO assessments (
                    id, assessment_code, system_id, system_name, industry_sector,
                    gate_status, inherent_level, inherent_score, residual_level, residual_score,
                    total_findings, dpia_required, fria_required, important_data_required,
                    financial_required, spec_sha256, rules_sha256, waivers_summary_json,
                    encrypted_spec, encrypted_review, encrypted_report, encrypted_markdown,
                    submitted_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    assessment_code,
                    model.metadata.system_id,
                    model.metadata.name,
                    model.metadata.industry_sector.value,
                    report.gate.status,
                    report.risk_summary.overall_inherent_level.value,
                    report.risk_summary.max_inherent_score,
                    report.risk_summary.overall_residual_level.value,
                    report.risk_summary.max_residual_score,
                    report.risk_summary.total_findings,
                    int(report.threshold.dpia_required),
                    int(report.threshold.fria_required),
                    int(report.threshold.important_data_assessment_required),
                    int(report.threshold.financial_assessment_required),
                    spec_sha,
                    rules_sha256,
                    json.dumps(waivers_summary, ensure_ascii=False),
                    encrypted_spec,
                    encrypted_review,
                    encrypted_report,
                    encrypted_markdown,
                    actor,
                    now,
                ),
            )

            for item in remediations:
                conn.execute(
                    """
                    INSERT INTO remediations (
                        assessment_id, system_id, system_name, rem_id, finding_id,
                        control_id, action, owner, due_date, evidence, status,
                        updated_by, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record_id,
                        model.metadata.system_id,
                        model.metadata.name,
                        item.rem_id,
                        item.finding_id,
                        item.control_id,
                        item.action,
                        item.owner,
                        item.due_date,
                        item.evidence,
                        item.status,
                        actor,
                        now,
                    ),
                )

            self._append_audit_in_tx(
                conn,
                actor=actor,
                action="SUBMIT_ASSESSMENT",
                target_id=record_id,
                details={
                    "system_id": model.metadata.system_id,
                    "gate_status": report.gate.status,
                    "residual_score": report.risk_summary.max_residual_score,
                    "spec_sha256": spec_sha,
                },
                created_at=now,
            )

        return record_id

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> AssessmentSummary:
        return AssessmentSummary(
            id=row["id"],
            assessment_code=row["assessment_code"],
            system_id=row["system_id"],
            system_name=row["system_name"],
            industry_sector=row["industry_sector"],
            gate_status=row["gate_status"],
            inherent_level=row["inherent_level"],
            inherent_score=row["inherent_score"],
            residual_level=row["residual_level"],
            residual_score=row["residual_score"],
            total_findings=row["total_findings"],
            dpia_required=bool(row["dpia_required"]),
            fria_required=bool(row["fria_required"]),
            important_data_required=bool(row["important_data_required"]),
            financial_required=bool(row["financial_required"]),
            spec_sha256=row["spec_sha256"],
            rules_sha256=row["rules_sha256"],
            submitted_by=row["submitted_by"],
            created_at=row["created_at"],
        )

    def list_assessments(
        self,
        limit: int = 50,
        system_id: str | None = None,
        submitted_by: str | None = None,
    ) -> list[AssessmentSummary]:
        clauses: list[str] = []
        params: list[Any] = []
        if system_id:
            clauses.append("system_id = ?")
            params.append(system_id)
        if submitted_by:
            clauses.append("submitted_by = ?")
            params.append(submitted_by)
        where_sql = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM assessments {where_sql}ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_summary(r) for r in rows]

    def get_assessment(self, assessment_id: str) -> AssessmentDetail | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM assessments WHERE id = ?", (assessment_id,)
            ).fetchone()
        if not row:
            return None
        summary = self._row_to_summary(row)
        record_id = str(row["id"])
        sys_id = str(row["system_id"])
        return AssessmentDetail(
            **summary.model_dump(),
            spec=self._cipher.decrypt_json(
                row["encrypted_spec"],
                aad=self._assessment_aad(record_id, "encrypted_spec", sys_id),
            ),
            review=self._cipher.decrypt_json(
                row["encrypted_review"],
                aad=self._assessment_aad(record_id, "encrypted_review", sys_id),
            ),
            report=self._cipher.decrypt_json(
                row["encrypted_report"],
                aad=self._assessment_aad(record_id, "encrypted_report", sys_id),
            ),
            markdown=self._cipher.decrypt_text(
                row["encrypted_markdown"],
                aad=self._assessment_aad(record_id, "encrypted_markdown", sys_id),
            ),
        )

    def rotate_encryption_keys(
        self, actor: str = "cli", dry_run: bool = False
    ) -> KeyRotationResult:
        """Re-encrypt legacy v1 or retired-kid v2 assessment ciphertexts to the active key + AAD."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, system_id, encrypted_spec, encrypted_review, encrypted_report, encrypted_markdown "
                "FROM assessments ORDER BY created_at ASC"
            ).fetchall()
            reencrypted = 0
            skipped = 0
            for row in rows:
                cols = (
                    "encrypted_spec",
                    "encrypted_review",
                    "encrypted_report",
                    "encrypted_markdown",
                )
                if not any(self._cipher.needs_rekey(row[c]) for c in cols):
                    skipped += 1
                    continue
                record_id = str(row["id"])
                sys_id = str(row["system_id"])
                spec_pt = self._cipher.decrypt_text(
                    row["encrypted_spec"],
                    aad=self._assessment_aad(record_id, "encrypted_spec", sys_id),
                )
                review_pt = self._cipher.decrypt_text(
                    row["encrypted_review"],
                    aad=self._assessment_aad(record_id, "encrypted_review", sys_id),
                )
                report_pt = self._cipher.decrypt_text(
                    row["encrypted_report"],
                    aad=self._assessment_aad(record_id, "encrypted_report", sys_id),
                )
                md_pt = self._cipher.decrypt_text(
                    row["encrypted_markdown"],
                    aad=self._assessment_aad(record_id, "encrypted_markdown", sys_id),
                )
                if not dry_run:
                    conn.execute(
                        "UPDATE assessments SET encrypted_spec = ?, encrypted_review = ?, "
                        "encrypted_report = ?, encrypted_markdown = ? WHERE id = ?",
                        (
                            self._cipher.encrypt_text(
                                spec_pt,
                                aad=self._assessment_aad(record_id, "encrypted_spec", sys_id),
                            ),
                            self._cipher.encrypt_text(
                                review_pt,
                                aad=self._assessment_aad(record_id, "encrypted_review", sys_id),
                            ),
                            self._cipher.encrypt_text(
                                report_pt,
                                aad=self._assessment_aad(record_id, "encrypted_report", sys_id),
                            ),
                            self._cipher.encrypt_text(
                                md_pt,
                                aad=self._assessment_aad(record_id, "encrypted_markdown", sys_id),
                            ),
                            record_id,
                        ),
                    )
                reencrypted += 1
            if reencrypted > 0 and not dry_run:
                self._append_audit_in_tx(
                    conn,
                    actor=actor,
                    action="ROTATE_ENCRYPTION_KEYS",
                    target_id=self.active_kid,
                    details={
                        "total_rows": len(rows),
                        "reencrypted_rows": reencrypted,
                        "skipped_rows": skipped,
                        "algorithm": self.cipher_algorithm,
                    },
                    created_at=self._utc_now(),
                )
        return KeyRotationResult(
            total_rows=len(rows),
            reencrypted_rows=reencrypted,
            skipped_rows=skipped,
            active_kid=self.active_kid,
            algorithm=self.cipher_algorithm,
            dry_run=dry_run,
        )

    @staticmethod
    def _row_to_remediation(row: sqlite3.Row) -> RemediationRecord:
        return RemediationRecord(
            id=row["id"],
            assessment_id=row["assessment_id"],
            system_id=row["system_id"],
            system_name=row["system_name"],
            rem_id=row["rem_id"],
            finding_id=row["finding_id"],
            control_id=row["control_id"],
            action=row["action"],
            owner=row["owner"],
            due_date=row["due_date"],
            evidence=row["evidence"],
            status=row["status"],
            updated_by=row["updated_by"],
            updated_at=row["updated_at"],
        )

    def list_remediations(
        self, status: str | None = None, limit: int = 100
    ) -> list[RemediationRecord]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM remediations WHERE status = ? ORDER BY due_date ASC, id DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM remediations ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_remediation(r) for r in rows]

    def get_remediation_context(
        self, remediation_db_id: int
    ) -> tuple[RemediationRecord, str] | None:
        """Fetch a remediation record along with the submitting owner of its parent assessment."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT r.*, a.submitted_by AS assessment_submitted_by "
                "FROM remediations r JOIN assessments a ON r.assessment_id = a.id "
                "WHERE r.id = ?",
                (remediation_db_id,),
            ).fetchone()
        if not row:
            return None
        return self._row_to_remediation(row), str(row["assessment_submitted_by"])

    def update_remediation_status(
        self,
        remediation_db_id: int,
        status: Literal["Open", "In Progress", "Closed"],
        actor: str,
        evidence: str | None = None,
    ) -> RemediationRecord | None:
        now = self._utc_now()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM remediations WHERE id = ?", (remediation_db_id,)
            ).fetchone()
            if not existing:
                return None

            new_evidence = existing["evidence"] if evidence is None else evidence
            conn.execute(
                "UPDATE remediations SET status = ?, evidence = ?, updated_by = ?, updated_at = ? WHERE id = ?",
                (status, new_evidence, actor, now, remediation_db_id),
            )
            self._append_audit_in_tx(
                conn,
                actor=actor,
                action="UPDATE_REMEDIATION",
                target_id=f"{existing['assessment_id']}:{existing['rem_id']}",
                details={
                    "old_status": existing["status"],
                    "new_status": status,
                    "evidence": new_evidence,
                },
                created_at=now,
            )
            updated = conn.execute(
                "SELECT * FROM remediations WHERE id = ?", (remediation_db_id,)
            ).fetchone()
        return self._row_to_remediation(updated)

    # ------------------------------------------------------------------
    # Audit Logs & Governance Dashboard
    # ------------------------------------------------------------------

    def list_audit_logs(self, limit: int = 50) -> list[AuditLogRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            AuditLogRecord(
                id=r["id"],
                actor=r["actor"],
                action=r["action"],
                target_id=r["target_id"],
                details_json=r["details_json"],
                prev_hash=r["prev_hash"],
                entry_hash=r["entry_hash"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def verify_audit_chain(self) -> AuditChainResult:
        """Walk the entire `audit_logs` table and verify SHA-256 hash-chain integrity."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()

        expected_prev = GENESIS_AUDIT_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return AuditChainResult(
                    valid=False,
                    total_entries=len(rows),
                    broken_at_id=row["id"],
                    reason=f"Audit entry #{row['id']} prev_hash mismatch.",
                )
            recomputed = compute_audit_hash(
                prev_hash=row["prev_hash"],
                actor=row["actor"],
                action=row["action"],
                target_id=row["target_id"],
                details_json=row["details_json"],
                created_at=row["created_at"],
            )
            if row["entry_hash"] != recomputed:
                return AuditChainResult(
                    valid=False,
                    total_entries=len(rows),
                    broken_at_id=row["id"],
                    reason=f"Audit entry #{row['id']} content hash tampered.",
                )
            expected_prev = row["entry_hash"]

        return AuditChainResult(
            valid=True,
            total_entries=len(rows),
            broken_at_id=None,
            reason="所有审计日志哈希链校验完整无篡改。" if rows else "暂无审计日志记录。",
        )

    def get_dashboard_summary(
        self,
        as_of: date | None = None,
        *,
        submitted_by: str | None = None,
        include_audit_logs: bool = True,
    ) -> DashboardSummary:
        """Aggregate DPIA governance metrics from SQLite, scoped by caller role when needed."""
        ref_date = as_of or date.today()
        with self._connect() as conn:
            if submitted_by:
                all_rows = conn.execute(
                    "SELECT * FROM assessments WHERE submitted_by = ? ORDER BY created_at DESC",
                    (submitted_by,),
                ).fetchall()
                rem_rows = conn.execute(
                    "SELECT r.* FROM remediations r "
                    "JOIN assessments a ON r.assessment_id = a.id "
                    "WHERE a.submitted_by = ? ORDER BY r.id DESC",
                    (submitted_by,),
                ).fetchall()
            else:
                all_rows = conn.execute(
                    "SELECT * FROM assessments ORDER BY created_at DESC"
                ).fetchall()
                rem_rows = conn.execute(
                    "SELECT * FROM remediations ORDER BY id DESC"
                ).fetchall()

        gate_counts: dict[Literal["pass", "warn", "block"], int] = {
            "pass": 0,
            "warn": 0,
            "block": 0,
        }
        seen_systems: set[str] = set()
        expiring_waivers: list[ExpiringWaiverAlert] = []

        for row in all_rows:
            status = row["gate_status"]
            if status in gate_counts:
                gate_counts[status] += 1
            # Evaluate expiring waivers against the latest snapshot of each system
            if row["system_id"] not in seen_systems:
                seen_systems.add(row["system_id"])
                try:
                    waivers = json.loads(row["waivers_summary_json"] or "[]")
                except json.JSONDecodeError:
                    waivers = []
                for w in waivers:
                    exp_str = w.get("expires_at", "")
                    if not exp_str:
                        continue
                    exp_date = date.fromisoformat(exp_str)
                    days_rem = (exp_date - ref_date).days
                    if days_rem <= 15:
                        expiring_waivers.append(
                            ExpiringWaiverAlert(
                                assessment_id=row["id"],
                                system_id=row["system_id"],
                                system_name=row["system_name"],
                                waiver_id=str(w.get("waiver_id", "")),
                                risk_level=str(w.get("risk_level", "")),
                                expires_at=exp_str,
                                days_remaining=days_rem,
                                expired=days_rem < 0,
                            )
                        )

        rem_counts: dict[Literal["Open", "In Progress", "Closed"], int] = {
            "Open": 0,
            "In Progress": 0,
            "Closed": 0,
        }
        open_rems: list[RemediationRecord] = []
        for r in rem_rows:
            st = r["status"]
            if st in rem_counts:
                rem_counts[st] += 1
            if st != "Closed" and len(open_rems) < 30:
                open_rems.append(self._row_to_remediation(r))

        return DashboardSummary(
            total_assessments=len(all_rows),
            unique_systems=len(seen_systems),
            gate_counts=gate_counts,
            remediation_counts=rem_counts,
            expiring_waivers=sorted(expiring_waivers, key=lambda x: x.days_remaining),
            recent_assessments=[self._row_to_summary(r) for r in all_rows[:20]],
            open_remediations=open_rems,
            recent_audit_logs=self.list_audit_logs(limit=20) if include_audit_logs else [],
            audit_chain=self.verify_audit_chain(),
            cipher_algorithm=self.cipher_algorithm,
            active_kid=self.active_kid,
        )
