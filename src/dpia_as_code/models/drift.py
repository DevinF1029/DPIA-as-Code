"""Output contract models for Policy-Architecture Drift Detection (`dpia drift`)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from dpia_as_code.models.enums import DataCategory


class DriftFinding(BaseModel):
    """A single policy-architecture drift finding discovered in code, schemas, or paths."""

    model_config = ConfigDict(extra="forbid")

    drift_type: Literal["undeclared_data_category", "path_drift"]
    severity: Literal["high", "warn"]
    file_path: str
    line_number: int | None = None
    symbol_or_schema: str
    matched_field: str = ""
    inferred_category: DataCategory | None = None
    message: str


class DriftReport(BaseModel):
    """Aggregated Policy-Architecture Drift report produced by `detect_drift()`."""

    model_config = ConfigDict(extra="forbid")

    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    system_id: str
    system_name: str
    declared_categories: list[DataCategory] = Field(default_factory=list)
    undeclared_categories: list[DataCategory] = Field(default_factory=list)
    findings: list[DriftFinding] = Field(default_factory=list)
    path_drift_warnings: list[str] = Field(default_factory=list)
    scanned_files_count: int = 0
    has_drift: bool = False
    has_any_alert: bool = False
