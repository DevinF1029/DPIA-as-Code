"""Statutory Red-Line evaluator and Multi-Jurisdiction Threshold Engine.

Reads all rule definitions from `rules/red_lines.yaml` and `rules/thresholds.yaml`
so regulatory metadata stays decoupled from Python evaluation logic.
"""

from __future__ import annotations

from dpia_as_code.models import (
    AIAnnexIIIPoint,
    AIDeployerType,
    AIRiskTier,
    DataFlowModel,
    FinancialDataLevel,
    IndustrySector,
    Jurisdiction,
    JurisdictionThresholdResult,
    LawfulBasis,
    ProcessingOperation,
    ProcessingScale,
    RedLineViolation,
    ThresholdAssessment,
    TransferMechanism,
    TriggeredCriterion,
)
from dpia_as_code.rules_loader import RulePackBundle


def _evaluate_red_line_condition(
    condition_key: str,
    model: DataFlowModel,
) -> tuple[bool, str, list[str]]:
    """Evaluate a statutory zero-tolerance red-line condition against `DataFlowModel`."""
    assets = model.data_asset_map()

    if condition_key == "ai_prohibited_practice":
        ai = model.metadata.ai_system
        if ai and (ai.prohibited_practices or ai.risk_tier == AIRiskTier.PROHIBITED):
            practices = [p.value for p in ai.prohibited_practices] or ["risk_tier=prohibited"]
            return (
                True,
                f"系统声明了 EU AI Act Art. 5 禁止类 AI 实践：{', '.join(practices)}。",
                ["metadata.ai_system"],
            )
        return False, "", []

    if condition_key == "missing_lawful_basis_or_sensitive_prerequisite":
        bad_procs = [p.id for p in model.processes if p.lawful_basis == LawfulBasis.UNSPECIFIED]
        # Check PIPL sensitive data or minors under 14 without separate_consent
        pipl_active = Jurisdiction.PIPL in model.metadata.jurisdictions
        missing_sep_consent: list[str] = []
        if pipl_active:
            for proc in model.processes:
                # Find assets processed by this node
                proc_asset_ids = {
                    aid
                    for f in model.flows
                    if f.source == proc.id or f.target == proc.id
                    for aid in f.data
                }
                has_pipl_sensitive = any(
                    assets[aid].is_sensitive_for(Jurisdiction.PIPL) for aid in proc_asset_ids
                )
                if has_pipl_sensitive and proc.lawful_basis in (
                    LawfulBasis.CONSENT,
                    LawfulBasis.LEGITIMATE_INTERESTS,
                    LawfulBasis.UNSPECIFIED,
                ):
                    missing_sep_consent.append(proc.id)

        evidence = sorted(set(bad_procs + missing_sep_consent))
        if evidence:
            reasons: list[str] = []
            if bad_procs:
                reasons.append(f"处理节点 {bad_procs} 未声明合法性基础（unspecified）")
            if missing_sep_consent:
                reasons.append(
                    f"处理节点 {missing_sep_consent} 涉及 PIPL 敏感个人信息但未取得单独同意（separate_consent）或法定非同意基础"
                )
            return True, "；".join(reasons) + "。", evidence
        return False, "", []

    if condition_key == "unlawful_cross_border_transfer":
        bad_flows: list[str] = []
        details: list[str] = []
        for flow in model.get_cross_border_flows():
            flow_assets = [assets[aid] for aid in flow.data]
            has_imp_or_core = any(a.is_important_or_core for a in flow_assets)
            if flow.transfer_mechanism == TransferMechanism.NONE:
                bad_flows.append(flow.id)
                details.append(f"跨境流 '{flow.id}' 未配置任何法定跨境机制（transfer_mechanism=none）")
            elif (
                (model.metadata.is_ciio or has_imp_or_core)
                and flow.transfer_mechanism != TransferMechanism.PIPL_SECURITY_ASSESSMENT
            ):
                bad_flows.append(flow.id)
                details.append(
                    f"CIIO 或重要/核心数据跨境流 '{flow.id}' 必须通过网信办安全评估（pipl_security_assessment），当前为 '{flow.transfer_mechanism.value}'"
                )
        if bad_flows:
            return True, "；".join(details) + "。", sorted(set(bad_flows))
        return False, "", []

    if condition_key == "unprotected_high_sensitivity_data":
        exposed: list[str] = []
        details = []
        for flow in model.flows:
            has_high_sens = any(
                assets[aid].is_sensitive_any or assets[aid].is_important_or_core
                for aid in flow.data
            )
            if has_high_sens and not flow.encrypted_in_transit:
                exposed.append(flow.id)
                details.append(f"高敏/重要数据流 '{flow.id}' 未启用传输加密")
        for store in model.stores:
            has_high_sens = any(
                assets[aid].is_sensitive_any or assets[aid].is_important_or_core
                for aid in store.data
            )
            if has_high_sens and (not store.encrypted_at_rest and not store.access_control):
                exposed.append(store.id)
                details.append(f"高敏/重要数据存储 '{store.id}' 同时缺失静态加密与访问控制")
        if exposed:
            return True, "；".join(details) + "。", sorted(set(exposed))
        return False, "", []

    if condition_key == "high_impact_adm_without_human_oversight":
        bad_procs = [
            p.id
            for p in model.processes
            if ProcessingOperation.AUTOMATED_DECISION_MAKING in p.operations
            and p.prevents_rights_or_service
            and not p.human_review_available
        ]
        if bad_procs:
            return (
                True,
                f"处理节点 {bad_procs} 执行涉重大权益/拒绝服务的纯自动化决策，但未提供人工复核与申诉机制（human_review_available=false）。",
                bad_procs,
            )
        return False, "", []

    return False, "", []


def evaluate_red_lines(model: DataFlowModel, bundle: RulePackBundle) -> list[RedLineViolation]:
    """Evaluate all zero-tolerance statutory red lines (RL-01..RL-05)."""
    violations: list[RedLineViolation] = []
    active_jurisdictions = set(model.metadata.jurisdictions)

    for rl in bundle.red_lines.red_lines:
        # RL-01 applies whenever EU_AI_ACT is in jurisdictions OR prohibited_practices is explicitly set
        if rl.condition_key != "ai_prohibited_practice" and not (
            active_jurisdictions & set(rl.jurisdictions)
        ):
            continue
        hit, reason, evidence = _evaluate_red_line_condition(rl.condition_key, model)
        if hit:
            violations.append(
                RedLineViolation(
                    red_line_id=rl.id,
                    rule_id=rl.rule_id,
                    title=rl.title,
                    legal_reference="; ".join(rl.legal_references),
                    reason=reason,
                    evidence_elements=evidence,
                )
            )
    return violations


def _detect_high_risk_ai(model: DataFlowModel) -> tuple[bool, list[str]]:
    """Return whether EU AI Act Art. 6 / Annex III high-risk AI obligations apply."""
    ai = model.metadata.ai_system
    if ai and ai.risk_tier == AIRiskTier.HIGH_RISK:
        return True, ["metadata.ai_system"]
    hits = [
        p.id
        for p in model.processes
        if ProcessingOperation.BIOMETRIC_IDENTIFICATION in p.operations
        or (
            ProcessingOperation.SCORING in p.operations
            and p.prevents_rights_or_service
        )
    ]
    return bool(hits), hits


def _resolve_effective_annex_iii_point(model: DataFlowModel) -> AIAnnexIIIPoint | None:
    """Resolve explicit Annex III point, or infer 5(b)/5(c) for CN/EU financial scoring."""
    ai = model.metadata.ai_system
    if ai and ai.annex_iii_point is not None:
        return None if ai.annex_iii_point == AIAnnexIIIPoint.NONE else ai.annex_iii_point

    has_scoring_or_adm = any(
        ProcessingOperation.SCORING in p.operations
        or ProcessingOperation.AUTOMATED_DECISION_MAKING in p.operations
        for p in model.processes
    )
    if has_scoring_or_adm and model.metadata.industry_sector in (
        IndustrySector.BANKING,
        IndustrySector.FINTECH,
    ):
        return AIAnnexIIIPoint.CREDITWORTHINESS_5B
    if has_scoring_or_adm and model.metadata.industry_sector == IndustrySector.INSURANCE:
        return AIAnnexIIIPoint.INSURANCE_LIFE_HEALTH_5C
    return None


def _evaluate_threshold_condition(
    condition_key: str,
    model: DataFlowModel,
) -> tuple[bool, str, list[str]]:
    """Evaluate a single statutory DPIA/PIA/FRIA/Important-Data trigger criterion."""
    assets = model.data_asset_map()

    if condition_key == "process_has_profiling_or_scoring":
        hits = [
            p.id
            for p in model.processes
            if ProcessingOperation.PROFILING in p.operations
            or ProcessingOperation.SCORING in p.operations
        ]
        return (
            bool(hits),
            f"处理节点 {hits} 执行用户画像（profiling）或信用/风险打分（scoring）。",
            hits,
        )

    if condition_key == "process_high_impact_adm":
        hits = [
            p.id
            for p in model.processes
            if ProcessingOperation.AUTOMATED_DECISION_MAKING in p.operations
            and p.prevents_rights_or_service
        ]
        return (
            bool(hits),
            f"处理节点 {hits} 执行具有法律或重大影响的自动化决策。",
            hits,
        )

    if condition_key == "process_has_systematic_monitoring":
        hits = [
            p.id
            for p in model.processes
            if ProcessingOperation.SYSTEMATIC_MONITORING in p.operations
        ]
        return (bool(hits), f"处理节点 {hits} 执行系统性监控。", hits)

    if condition_key == "asset_sensitive_gdpr":
        hits = [a.id for a in model.data_assets if a.is_sensitive_for(Jurisdiction.GDPR)]
        return (
            bool(hits),
            f"数据资产 {hits} 属于 GDPR Art. 9/10 特殊类别或高度敏感个人数据。",
            hits,
        )

    if condition_key == "scale_is_large":
        if model.metadata.scale == ProcessingScale.LARGE:
            cnt = model.metadata.estimated_subjects
            suffix = f"（预估主体数：{cnt:,}）" if cnt is not None else ""
            return (True, f"系统处理规模为大规模（large）{suffix}。", ["metadata.scale"])
        return False, "", []

    if condition_key == "process_has_dataset_matching":
        hits = [
            p.id
            for p in model.processes
            if ProcessingOperation.DATASET_MATCHING in p.operations
        ]
        return (bool(hits), f"处理节点 {hits} 执行跨数据集匹配或融合。", hits)

    if condition_key == "subjects_include_vulnerable":
        if model.metadata.has_vulnerable_subjects:
            return (
                True,
                f"涉及弱势数据主体：{[s.value for s in model.metadata.data_subjects]}。",
                ["metadata.data_subjects"],
            )
        return False, "", []

    if condition_key == "process_uses_innovative_tech":
        hits = [
            p.id
            for p in model.processes
            if p.innovative_technology
            or ProcessingOperation.AI_TRAINING in p.operations
            or ProcessingOperation.BIOMETRIC_IDENTIFICATION in p.operations
        ]
        return (
            bool(hits),
            f"处理节点 {hits} 应用了创新技术（如生物识别、AI 训练或新兴算法）。",
            hits,
        )

    if condition_key == "process_prevents_rights_or_service":
        hits = [p.id for p in model.processes if p.prevents_rights_or_service]
        return (
            bool(hits),
            f"处理节点 {hits} 的结果可导致拒绝服务、合同或重大个人权益受限。",
            hits,
        )

    if condition_key == "asset_sensitive_pipl":
        hits = [a.id for a in model.data_assets if a.is_sensitive_for(Jurisdiction.PIPL)]
        return (
            bool(hits),
            f"数据资产 {hits} 属于中国 PIPL 第 28 条定义的敏感个人信息。",
            hits,
        )

    if condition_key == "process_has_adm_or_profiling":
        hits = [
            p.id
            for p in model.processes
            if ProcessingOperation.AUTOMATED_DECISION_MAKING in p.operations
            or ProcessingOperation.PROFILING in p.operations
        ]
        return (
            bool(hits),
            f"处理节点 {hits} 利用个人信息开展自动化决策或画像。",
            hits,
        )

    if condition_key == "has_third_party_or_public_disclosure":
        tp_flows = [f.id for f in model.get_third_party_flows()]
        pub_procs = [
            p.id
            for p in model.processes
            if ProcessingOperation.PUBLIC_DISCLOSURE in p.operations
        ]
        hits = tp_flows + pub_procs
        return (
            bool(hits),
            f"存在委托处理、向第三方提供或公开个人信息的情形（{hits}）。",
            hits,
        )

    if condition_key == "has_cross_border_personal_flow":
        hits = [
            f.id
            for f in model.get_cross_border_flows()
            if any(assets[aid].is_personal_data for aid in f.data)
        ]
        return (
            bool(hits),
            f"存在向境外提供个人信息的跨境数据流：{hits}。",
            hits,
        )

    if condition_key == "ai_prohibited_practice":
        return _evaluate_red_line_condition("ai_prohibited_practice", model)

    if condition_key == "ai_high_risk_or_biometric_credit":
        is_hrai, hits = _detect_high_risk_ai(model)
        if not is_hrai:
            return False, "", []
        if hits == ["metadata.ai_system"]:
            return (
                True,
                "系统声明为 EU AI Act 高风险 AI（high_risk），适用高风险 AI 合规要求（Art. 6/9/14；是否触发 Art. 27 FRIA 另依部署主体与 Annex III 场景判定）。",
                hits,
            )
        return (
            True,
            f"处理节点 {hits} 涉及远程生物识别或影响服务准入的信用/风险打分（对应 EU AI Act Annex III 高风险场景）。",
            hits,
        )

    if condition_key == "ai_fria_deployer_scope":
        is_hrai, hits = _detect_high_risk_ai(model)
        if not is_hrai:
            return False, "", []
        ai = model.metadata.ai_system
        deployer_type = ai.deployer_type if ai else AIDeployerType.PRIVATE_GENERAL
        annex_point = _resolve_effective_annex_iii_point(model)

        # EU AI Act Art. 27(1) explicitly excludes Annex III point 2 (critical infrastructure)
        if annex_point == AIAnnexIIIPoint.CRITICAL_INFRA_2:
            return False, "", []

        if deployer_type in (
            AIDeployerType.PUBLIC_BODY,
            AIDeployerType.PRIVATE_PUBLIC_SERVICE,
        ):
            return (
                True,
                f"部署主体属于 {deployer_type.value} 且部署 Annex III 高风险 AI，依 EU AI Act Art. 27(1) 强制开展 FRIA。",
                sorted(set(hits + ["metadata.ai_system.deployer_type"])),
            )

        if annex_point in (
            AIAnnexIIIPoint.CREDITWORTHINESS_5B,
            AIAnnexIIIPoint.INSURANCE_LIFE_HEALTH_5C,
        ):
            return (
                True,
                f"高风险 AI 属于 Annex III {annex_point.value}（信用评估或人寿/健康险定价），依 EU AI Act Art. 27(1) 私营部署者亦须强制开展 FRIA。",
                sorted(set(hits + ["metadata.ai_system.annex_iii_point"])),
            )

        return False, "", []

    if condition_key == "ai_missing_transparency_notice":
        ai = model.metadata.ai_system
        if ai and ai.is_ai_system and not ai.transparency_notice:
            return (
                True,
                "系统已声明为 AI 系统，但未开启 AI 交互/生成透明告知（transparency_notice=false）。",
                ["metadata.ai_system"],
            )
        return False, "", []

    if condition_key == "has_important_or_core_data":
        hits = [a.id for a in model.data_assets if a.is_important_or_core]
        return (
            bool(hits),
            f"数据资产 {hits} 属于中国 DSL 第 21/30 条及《网络数据安全管理条例》第 31、33 条规范的重要数据或核心数据，须开展重要数据风险评估并按年度报送。",
            hits,
        )

    if condition_key == "is_ciio_with_cross_border_or_change":
        if model.metadata.is_ciio:
            cb = [f.id for f in model.get_cross_border_flows()]
            evidence = cb if cb else ["metadata.is_ciio"]
            return (
                True,
                "运营者属于关键信息基础设施运营者（CIIO），须履行境内存储、年度测评及出境安全评估义务。",
                evidence,
            )
        return False, "", []

    if condition_key == "subjects_exceed_10m":
        cnt = model.metadata.estimated_subjects
        if cnt is not None and cnt >= 10_000_000:
            return (
                True,
                f"预估受影响自然人达 {cnt:,} 人（≥ 1000 万），触发《网络数据安全管理条例》第 28 条参照重要数据处理者保护义务。",
                ["metadata.estimated_subjects"],
            )
        return False, "", []

    if condition_key == "fin_has_l4_or_l5_data":
        hits = [
            a.id
            for a in model.data_assets
            if a.financial_data_level in (FinancialDataLevel.L4, FinancialDataLevel.L5)
        ]
        return (
            bool(hits),
            f"数据资产 {hits} 定级为 JR/T 0197 高敏/极敏金融或核保数据（L4/L5），触发金规〔2024〕24号强化安全保护与合规审查。",
            hits,
        )

    if condition_key == "fin_has_external_sensitive_sharing":
        entities_by_id = {e.id: e for e in model.entities}
        high_levels = {FinancialDataLevel.L3, FinancialDataLevel.L4, FinancialDataLevel.L5}
        hits = []
        for flow in model.flows:
            src_ent = entities_by_id.get(flow.source)
            dst_ent = entities_by_id.get(flow.target)
            touches_tp = (src_ent is not None and src_ent.is_third_party) or (
                dst_ent is not None and dst_ent.is_third_party
            )
            if touches_tp and any(
                assets[aid].is_sensitive_any
                or assets[aid].is_important_or_core
                or assets[aid].financial_data_level in high_levels
                for aid in flow.data
            ):
                hits.append(flow.id)
        return (
            bool(hits),
            f"存在与外部机构（征信、合作医院、保险中介或科技外包商）交互敏感/L3+ 数据的流向：{hits}，须落实事前安全尽调与接口脱敏。",
            hits,
        )

    if condition_key == "fin_has_automated_scoring_or_underwriting":
        hits = [
            p.id
            for p in model.processes
            if ProcessingOperation.SCORING in p.operations
            or ProcessingOperation.AUTOMATED_DECISION_MAKING in p.operations
        ]
        return (
            bool(hits),
            f"处理节点 {hits} 涉及授信评分、智能核保或理赔自动化决策，须满足金规〔2024〕24号模型可解释性、人工复核与熔断要求。",
            hits,
        )

    if condition_key == "fin_has_cross_border_flow":
        high_levels = {FinancialDataLevel.L3, FinancialDataLevel.L4, FinancialDataLevel.L5}
        hits = [
            f.id
            for f in model.get_cross_border_flows()
            if any(
                assets[aid].is_personal_data
                or assets[aid].is_important_or_core
                or assets[aid].financial_data_level in high_levels
                for aid in f.data
            )
        ]
        return (
            bool(hits),
            f"银保机构存在涉个人金融或 L3+ 数据跨境流：{hits}，须严格履行安全评估与金融监管报备。",
            hits,
        )

    return False, "", []


def _evaluate_cross_jurisdiction_conflicts(
    model: DataFlowModel,
    bundle: RulePackBundle,
) -> list[str]:
    """Detect legal conflicts when multiple jurisdictions apply concurrently."""
    conflicts: list[str] = []
    active = set(model.metadata.jurisdictions)

    for rule in bundle.thresholds.cross_jurisdiction_conflicts:
        if not set(rule.jurisdictions).issubset(active):
            continue
        if rule.condition_key == "pipl_uses_legitimate_interests":
            bad = [
                p.id
                for p in model.processes
                if p.lawful_basis == LawfulBasis.LEGITIMATE_INTERESTS
            ]
            if bad:
                conflicts.append(
                    f"[{rule.conflict_id}] 处理节点 {bad} 使用了 `legitimate_interests`（合法利益），"
                    "该基础在 GDPR 下有效但在中国 PIPL 第 13 条下不存在，请为中国业务切换法定基础。"
                )
        elif rule.condition_key == "pipl_only_sensitive_category_present":
            pipl_only = [
                a.id
                for a in model.data_assets
                if a.is_sensitive_for(Jurisdiction.PIPL)
                and not a.is_sensitive_for(Jurisdiction.GDPR)
            ]
            if pipl_only:
                conflicts.append(
                    f"[{rule.conflict_id}] 资产 {pipl_only} 在 GDPR Art. 9 中非特殊类别，"
                    "但在中国 PIPL 第 28 条下属于敏感个人信息（须单独同意并触发强制 PIA）。"
                )
    return conflicts


def _evaluate_sector_warnings(
    model: DataFlowModel,
    bundle: RulePackBundle,
    active_jurisdictions: set[Jurisdiction],
) -> list[str]:
    """Evaluate non-blocking sector compliance warnings (e.g., missing JR/T 0197 L1-L5 grading)."""
    warnings: list[str] = []
    for jur, s_pack in bundle.sector_packs.items():
        if jur not in active_jurisdictions:
            continue
        for rule in s_pack.sector_warnings:
            if rule.condition_key == "fin_missing_jrt0197_level":
                ungraded = [
                    a.id
                    for a in model.data_assets
                    if (a.is_sensitive_any or a.is_important_or_core)
                    and a.financial_data_level is None
                ]
                if ungraded:
                    warnings.append(
                        f"[{rule.warning_id}] 银保/金科高敏或重要数据资产 {ungraded} 未标注 JR/T 0197 金融数据分级（L1-L5），"
                        "请按《银行保险机构数据安全管理办法》补齐定级标签。"
                    )
    return warnings


def evaluate_thresholds(model: DataFlowModel, bundle: RulePackBundle) -> ThresholdAssessment:
    """Evaluate all applicable regulatory frameworks and return `ThresholdAssessment`."""
    results: list[JurisdictionThresholdResult] = []
    any_dpia_required = False
    fria_required = False
    important_data_required = False
    financial_required = False

    # Evaluate declared jurisdictions; also auto-evaluate EU_AI_ACT, CN_DSL_NDSR,
    # and pluggable sector packs (e.g., CN_FIN_NFRA for China banking/insurance/fintech).
    jurisdictions_to_check: list[Jurisdiction] = list(model.metadata.jurisdictions)
    if (
        model.metadata.ai_system is not None
        and Jurisdiction.EU_AI_ACT not in jurisdictions_to_check
    ):
        jurisdictions_to_check.append(Jurisdiction.EU_AI_ACT)
    if (
        (
            model.metadata.is_ciio
            or model.has_important_or_core_data
            or (model.metadata.estimated_subjects or 0) >= 10_000_000
        )
        and Jurisdiction.CN_DSL_NDSR not in jurisdictions_to_check
    ):
        jurisdictions_to_check.append(Jurisdiction.CN_DSL_NDSR)

    home_root = model.metadata.home_region.split("-", maxsplit=1)[0]
    for jur, s_pack in bundle.sector_packs.items():
        if (
            jur not in jurisdictions_to_check
            and model.metadata.industry_sector in s_pack.applicable_sectors
            and home_root in s_pack.auto_activate_regions
        ):
            jurisdictions_to_check.append(jur)

    for jurisdiction in jurisdictions_to_check:
        j_pack = bundle.thresholds.jurisdiction_rules.get(jurisdiction)
        if j_pack is None:
            continue

        triggered: list[TriggeredCriterion] = []
        for criterion in j_pack.criteria:
            hit, reason, evidence = _evaluate_threshold_condition(criterion.condition_key, model)
            if hit:
                triggered.append(
                    TriggeredCriterion(
                        rule_id=criterion.rule_id,
                        jurisdiction=jurisdiction,
                        title=criterion.title,
                        legal_reference=criterion.legal_reference,
                        reason=reason,
                        evidence_elements=evidence,
                    )
                )

        required = len(triggered) >= j_pack.dpia_trigger_min_criteria
        if jurisdiction in (Jurisdiction.GDPR, Jurisdiction.PIPL) and required:
            any_dpia_required = True
        if jurisdiction == Jurisdiction.EU_AI_ACT:
            ai_decl = model.metadata.ai_system
            if ai_decl and ai_decl.fria_required_override is not None:
                fria_required = ai_decl.fria_required_override
            elif any(c.rule_id == "AIA-ART27-FRIA" for c in triggered):
                fria_required = True
            if any(c.rule_id in ("AIA-ART06-HRAI", "AIA-ART27-FRIA") for c in triggered):
                any_dpia_required = True
        if jurisdiction == Jurisdiction.CN_DSL_NDSR and required:
            important_data_required = True
            any_dpia_required = True
        if jurisdiction == Jurisdiction.CN_FIN_NFRA and required:
            financial_required = True
            any_dpia_required = True

        summary = (
            f"命中 {len(triggered)} 项标准（阈值 ≥ {j_pack.dpia_trigger_min_criteria}），强制触发合规影响评估。"
            if required
            else f"命中 {len(triggered)} 项标准（低于强制阈值 {j_pack.dpia_trigger_min_criteria}），无需强制评估。"
        )
        results.append(
            JurisdictionThresholdResult(
                jurisdiction=jurisdiction,
                dpia_required=required,
                summary=summary,
                triggered_criteria=triggered,
            )
        )

    conflicts = _evaluate_cross_jurisdiction_conflicts(model, bundle)
    sector_warnings = _evaluate_sector_warnings(model, bundle, set(jurisdictions_to_check))
    return ThresholdAssessment(
        dpia_required=any_dpia_required,
        fria_required=fria_required,
        important_data_assessment_required=important_data_required,
        financial_assessment_required=financial_required,
        jurisdiction_conflicts=conflicts,
        sector_warnings=sector_warnings,
        results=results,
    )
