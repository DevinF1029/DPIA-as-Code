"""Semantic architecture & privacy risk diff engine (`dpia diff`)."""

from __future__ import annotations

from datetime import date

from dpia_as_code.engines.pipeline import assess_dataflow
from dpia_as_code.models import (
    ArchitectureDelta,
    AssessmentReport,
    DataClassification,
    DataFlowModel,
    DiffReport,
    FinancialDataLevel,
    FindingDelta,
    MitigationStatus,
    ProcessingOperation,
    RiskLevel,
    ThresholdDelta,
    TransferMechanism,
)
from dpia_as_code.rules_loader import RulePackBundle, load_rule_bundle

_GATE_RANK: dict[str, int] = {"pass": 0, "warn": 1, "block": 2}
_CLASS_RANK: dict[DataClassification, int] = {
    DataClassification.GENERAL: 0,
    DataClassification.IMPORTANT: 1,
    DataClassification.CORE: 2,
}
_FIN_RANK: dict[FinancialDataLevel, int] = {
    FinancialDataLevel.L1: 1,
    FinancialDataLevel.L2: 2,
    FinancialDataLevel.L3: 3,
    FinancialDataLevel.L4: 4,
    FinancialDataLevel.L5: 5,
}
_MATURITY_RANK: dict[MitigationStatus, int] = {
    MitigationStatus.PLANNED: 0,
    MitigationStatus.IMPLEMENTED: 1,
    MitigationStatus.VERIFIED: 2,
}
_SENSITIVE_OPS: frozenset[ProcessingOperation] = frozenset(
    {
        ProcessingOperation.PROFILING,
        ProcessingOperation.SCORING,
        ProcessingOperation.AUTOMATED_DECISION_MAKING,
        ProcessingOperation.BIOMETRIC_IDENTIFICATION,
        ProcessingOperation.SYSTEMATIC_MONITORING,
        ProcessingOperation.AI_TRAINING,
    }
)


def _compute_architecture_delta(
    base: DataFlowModel,
    head: DataFlowModel,
) -> ArchitectureDelta:
    base_assets = base.data_asset_map()
    head_assets = head.data_asset_map()

    upgraded_assets: list[str] = []
    for aid in sorted(set(base_assets) & set(head_assets)):
        ba, ha = base_assets[aid], head_assets[aid]
        changes: list[str] = []
        new_cats = sorted(c.value for c in (set(ha.categories) - set(ba.categories)))
        if new_cats:
            changes.append(f"新增类别 {new_cats}")
        if _CLASS_RANK[ha.data_classification] > _CLASS_RANK[ba.data_classification]:
            changes.append(
                f"分类分级 {ba.data_classification.value}->{ha.data_classification.value}"
            )
        if ha.financial_data_level and (
            ba.financial_data_level is None
            or _FIN_RANK[ha.financial_data_level] > _FIN_RANK[ba.financial_data_level]
        ):
            prev = ba.financial_data_level.value if ba.financial_data_level else "未定级"
            changes.append(f"金融分级 {prev}->{ha.financial_data_level.value}")
        if changes:
            upgraded_assets.append(f"{aid}（{'；'.join(changes)}）")

    base_entities = {e.id: e for e in base.entities}
    head_entities = {e.id: e for e in head.entities}
    added_entities = [
        f"{eid}{' [第三方]' if head_entities[eid].is_third_party else ''}"
        for eid in sorted(set(head_entities) - set(base_entities))
    ]
    removed_entities = sorted(set(base_entities) - set(head_entities))

    base_procs = {p.id: p for p in base.processes}
    head_procs = {p.id: p for p in head.processes}
    added_processes: list[str] = []
    for pid in sorted(set(head_procs) - set(base_procs)):
        hi_ops = sorted(op.value for op in head_procs[pid].operations if op in _SENSITIVE_OPS)
        suffix = f" [含 {', '.join(hi_ops)}]" if hi_ops else ""
        added_processes.append(f"{pid}{suffix}")
    removed_processes = sorted(set(base_procs) - set(head_procs))

    base_flows = {f.id: f for f in base.flows}
    head_flows = {f.id: f for f in head.flows}
    base_cb_ids = {f.id for f in base.get_cross_border_flows()}
    head_cb_ids = {f.id for f in head.get_cross_border_flows()}
    new_cross_border_flows = sorted(head_cb_ids - base_cb_ids)

    weakened_flows: list[str] = []
    for fid in sorted(set(base_flows) & set(head_flows)):
        bf, hf = base_flows[fid], head_flows[fid]
        w_reasons: list[str] = []
        if bf.encrypted_in_transit and not hf.encrypted_in_transit:
            w_reasons.append("关闭传输加密")
        if (
            fid in head_cb_ids
            and bf.transfer_mechanism != TransferMechanism.NONE
            and hf.transfer_mechanism == TransferMechanism.NONE
        ):
            w_reasons.append(f"跨境机制 {bf.transfer_mechanism.value}->none")
        if w_reasons:
            weakened_flows.append(f"{fid}（{'；'.join(w_reasons)}）")

    base_stores = {s.id: s for s in base.stores}
    head_stores = {s.id: s for s in head.stores}
    weakened_stores: list[str] = []
    for sid in sorted(set(base_stores) & set(head_stores)):
        bs, hs = base_stores[sid], head_stores[sid]
        s_reasons: list[str] = []
        if bs.encrypted_at_rest and not hs.encrypted_at_rest:
            s_reasons.append("关闭静态加密")
        if bs.access_control and not hs.access_control:
            s_reasons.append("移除访问控制")
        if bs.retention_days is not None and hs.retention_days is None:
            s_reasons.append("取消留存期限上限")
        if s_reasons:
            weakened_stores.append(f"{sid}（{'；'.join(s_reasons)}）")

    base_mits = {m.id: m for m in base.mitigations}
    head_mits = {m.id: m for m in head.mitigations}
    mitigation_changes: list[str] = []
    for mid in sorted(set(head_mits) - set(base_mits)):
        m = head_mits[mid]
        mitigation_changes.append(f"+ {mid} ({m.status.value})")
    for mid in sorted(set(base_mits) - set(head_mits)):
        m = base_mits[mid]
        mitigation_changes.append(f"- {mid} ({m.status.value})")
    for mid in sorted(set(base_mits) & set(head_mits)):
        bm, hm = base_mits[mid], head_mits[mid]
        if bm.status != hm.status:
            arrow = "↓" if _MATURITY_RANK[hm.status] < _MATURITY_RANK[bm.status] else "↑"
            mitigation_changes.append(f"{arrow} {mid}: {bm.status.value}->{hm.status.value}")

    return ArchitectureDelta(
        added_assets=sorted(set(head_assets) - set(base_assets)),
        removed_assets=sorted(set(base_assets) - set(head_assets)),
        upgraded_assets=upgraded_assets,
        added_entities=added_entities,
        removed_entities=removed_entities,
        added_processes=added_processes,
        removed_processes=removed_processes,
        added_flows=sorted(set(head_flows) - set(base_flows)),
        removed_flows=sorted(set(base_flows) - set(head_flows)),
        new_cross_border_flows=new_cross_border_flows,
        weakened_flows=weakened_flows,
        weakened_stores=weakened_stores,
        mitigation_changes=mitigation_changes,
    )


def _compute_threshold_delta(
    base_report: AssessmentReport,
    head_report: AssessmentReport,
) -> ThresholdDelta:
    base_rules = {
        f"{res.jurisdiction.value}:{c.rule_id}"
        for res in base_report.threshold.results
        for c in res.triggered_criteria
    }
    head_rules = {
        f"{res.jurisdiction.value}:{c.rule_id}"
        for res in head_report.threshold.results
        for c in res.triggered_criteria
    }
    bt, ht = base_report.threshold, head_report.threshold
    return ThresholdDelta(
        dpia_changed=(bt.dpia_required, ht.dpia_required),
        fria_changed=(bt.fria_required, ht.fria_required),
        important_data_changed=(
            bt.important_data_assessment_required,
            ht.important_data_assessment_required,
        ),
        financial_changed=(
            bt.financial_assessment_required,
            ht.financial_assessment_required,
        ),
        newly_triggered_rules=sorted(head_rules - base_rules),
        resolved_rules=sorted(base_rules - head_rules),
    )


def _compute_finding_deltas(
    base_report: AssessmentReport,
    head_report: AssessmentReport,
) -> list[FindingDelta]:
    base_map = {f.finding_id: f for f in base_report.findings}
    head_map = {f.finding_id: f for f in head_report.findings}
    deltas: list[FindingDelta] = []

    for fid in sorted(set(base_map) | set(head_map)):
        bf = base_map.get(fid)
        hf = head_map.get(fid)
        if bf is None and hf is not None:
            deltas.append(
                FindingDelta(
                    finding_id=fid,
                    element_id=hf.element_id,
                    element_name=hf.element_name,
                    category=hf.category,
                    change_type="added",
                    head_residual_score=hf.residual_risk.score,
                    score_delta=hf.residual_risk.score,
                    head_residual_level=hf.residual_risk.level,
                )
            )
        elif bf is not None and hf is None:
            deltas.append(
                FindingDelta(
                    finding_id=fid,
                    element_id=bf.element_id,
                    element_name=bf.element_name,
                    category=bf.category,
                    change_type="removed",
                    base_residual_score=bf.residual_risk.score,
                    score_delta=-bf.residual_risk.score,
                    base_residual_level=bf.residual_risk.level,
                )
            )
        elif bf is not None and hf is not None:
            diff_score = hf.residual_risk.score - bf.residual_risk.score
            if diff_score > 0:
                ctype = "escalated"
            elif diff_score < 0:
                ctype = "mitigated"
            else:
                ctype = "unchanged"
            deltas.append(
                FindingDelta(
                    finding_id=fid,
                    element_id=hf.element_id,
                    element_name=hf.element_name,
                    category=hf.category,
                    change_type=ctype,
                    base_residual_score=bf.residual_risk.score,
                    head_residual_score=hf.residual_risk.score,
                    score_delta=diff_score,
                    base_residual_level=bf.residual_risk.level,
                    head_residual_level=hf.residual_risk.level,
                )
            )
    return deltas


def diff_dataflows(
    base_model: DataFlowModel,
    head_model: DataFlowModel,
    rule_bundle: RulePackBundle | None = None,
    as_of: date | None = None,
) -> DiffReport:
    """Assess base and head `DataFlowModel` under identical rules/date and compute semantic delta."""
    bundle = rule_bundle or load_rule_bundle()
    ref_date = as_of or date.today()
    base_report = assess_dataflow(base_model, rule_bundle=bundle, as_of=ref_date)
    head_report = assess_dataflow(head_model, rule_bundle=bundle, as_of=ref_date)

    base_rl_ids = {r.red_line_id: r for r in base_report.gate.red_line_violations}
    head_rl_ids = {r.red_line_id: r for r in head_report.gate.red_line_violations}
    new_red_lines = [
        head_rl_ids[rid] for rid in sorted(set(head_rl_ids) - set(base_rl_ids), key=str)
    ]
    resolved_red_lines = [
        base_rl_ids[rid] for rid in sorted(set(base_rl_ids) - set(head_rl_ids), key=str)
    ]

    arch_delta = _compute_architecture_delta(base_model, head_model)
    thresh_delta = _compute_threshold_delta(base_report, head_report)
    finding_deltas = _compute_finding_deltas(base_report, head_report)

    regression_reasons: list[str] = []
    if new_red_lines:
        ids = ", ".join(r.red_line_id.value for r in new_red_lines)
        regression_reasons.append(f"新增法定红线阻断：{ids}")

    if _GATE_RANK[head_report.gate.status] > _GATE_RANK[base_report.gate.status]:
        regression_reasons.append(
            f"门禁结论恶化：{base_report.gate.status.upper()} -> {head_report.gate.status.upper()}"
        )

    high_levels = {RiskLevel.HIGH, RiskLevel.CRITICAL}
    escalated_high = [
        d
        for d in finding_deltas
        if d.head_residual_level in high_levels
        and (d.change_type == "added" or (d.change_type == "escalated" and d.score_delta > 0))
    ]
    if escalated_high:
        summary = ", ".join(
            f"{d.finding_id}({d.head_residual_level.value}:{d.head_residual_score})"
            for d in escalated_high
            if d.head_residual_level is not None
        )
        regression_reasons.append(f"新增或升级 High/Critical 残余风险：{summary}")

    newly_triggered_assessments: list[str] = []
    if thresh_delta.dpia_changed == (False, True):
        newly_triggered_assessments.append("DPIA/PIA")
    if thresh_delta.fria_changed == (False, True):
        newly_triggered_assessments.append("EU AI Act FRIA")
    if thresh_delta.important_data_changed == (False, True):
        newly_triggered_assessments.append("重要数据风险评估")
    if thresh_delta.financial_changed == (False, True):
        newly_triggered_assessments.append("银保专项评估")
    if newly_triggered_assessments and head_report.gate.status != "pass":
        regression_reasons.append(
            f"新触发强制评估（{', '.join(newly_triggered_assessments)}）且门禁未通过 ({head_report.gate.status.upper()})"
        )

    return DiffReport(
        base_system_id=base_model.metadata.system_id,
        head_system_id=head_model.metadata.system_id,
        base_system_name=base_model.metadata.name,
        head_system_name=head_model.metadata.name,
        base_gate_status=base_report.gate.status,
        head_gate_status=head_report.gate.status,
        base_max_residual=base_report.risk_summary.max_residual_score,
        head_max_residual=head_report.risk_summary.max_residual_score,
        max_residual_delta=(
            head_report.risk_summary.max_residual_score
            - base_report.risk_summary.max_residual_score
        ),
        new_red_lines=new_red_lines,
        resolved_red_lines=resolved_red_lines,
        architecture_delta=arch_delta,
        threshold_delta=thresh_delta,
        finding_deltas=finding_deltas,
        has_regression=bool(regression_reasons),
        regression_reasons=regression_reasons,
    )
