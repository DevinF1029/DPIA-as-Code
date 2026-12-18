"""Output contract models for semantic architecture & risk Diff (`dpia diff`)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from dpia_as_code.models.assessment import RedLineViolation
from dpia_as_code.models.enums import LINDDUNCategory, RiskLevel


class ArchitectureDelta(BaseModel):
    """Structural changes detected between base and head `DataFlowModel` declarations."""

    model_config = ConfigDict(extra="forbid")

    added_assets: list[str] = Field(default_factory=list)
    removed_assets: list[str] = Field(default_factory=list)
    upgraded_assets: list[str] = Field(default_factory=list)
    added_entities: list[str] = Field(default_factory=list)
    removed_entities: list[str] = Field(default_factory=list)
    added_processes: list[str] = Field(default_factory=list)
    removed_processes: list[str] = Field(default_factory=list)
    added_flows: list[str] = Field(default_factory=list)
    removed_flows: list[str] = Field(default_factory=list)
    new_cross_border_flows: list[str] = Field(default_factory=list)
    weakened_flows: list[str] = Field(default_factory=list)
    weakened_stores: list[str] = Field(default_factory=list)
    mitigation_changes: list[str] = Field(default_factory=list)


class FindingDelta(BaseModel):
    """Per-finding residual risk change between base and head assessments."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    element_id: str
    element_name: str
    category: LINDDUNCategory
    change_type: Literal["added", "removed", "escalated", "mitigated", "unchanged"]
    base_residual_score: int | None = None
    head_residual_score: int | None = None
    score_delta: int = 0
    base_residual_level: RiskLevel | None = None
    head_residual_level: RiskLevel | None = None


class ThresholdDelta(BaseModel):
    """Mandatory assessment trigger delta across jurisdictions."""

    model_config = ConfigDict(extra="forbid")

    dpia_changed: tuple[bool, bool] = (False, False)
    fria_changed: tuple[bool, bool] = (False, False)
    important_data_changed: tuple[bool, bool] = (False, False)
    financial_changed: tuple[bool, bool] = (False, False)
    newly_triggered_rules: list[str] = Field(default_factory=list)
    resolved_rules: list[str] = Field(default_factory=list)


class DiffReport(BaseModel):
    """Complete semantic diff report produced by `diff_dataflows()`."""

    model_config = ConfigDict(extra="forbid")

    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    base_system_id: str
    head_system_id: str
    base_system_name: str
    head_system_name: str
    base_gate_status: Literal["pass", "warn", "block"]
    head_gate_status: Literal["pass", "warn", "block"]
    base_max_residual: int
    head_max_residual: int
    max_residual_delta: int
    new_red_lines: list[RedLineViolation] = Field(default_factory=list)
    resolved_red_lines: list[RedLineViolation] = Field(default_factory=list)
    architecture_delta: ArchitectureDelta
    threshold_delta: ThresholdDelta
    finding_deltas: list[FindingDelta] = Field(default_factory=list)
    has_regression: bool = False
    regression_reasons: list[str] = Field(default_factory=list)
