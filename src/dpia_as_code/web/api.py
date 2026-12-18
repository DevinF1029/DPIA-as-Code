"""FastAPI backend for the DPIA-as-Code Governance Workbench (interactive web UI).

The web layer is intentionally thin: it only exposes the existing, fully-tested
engines (`assess_dataflow`, renderers, rule bundle) over a small REST API so that
non-programmers (Business Owners, Legal, DPO, Auditors) can build `dataflow.yaml`
visually, run what-if simulations, and export audit reports.
"""

from __future__ import annotations

import ipaddress
from datetime import date
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, ValidationError

from dpia_as_code import __version__
from dpia_as_code.config import AppConfig, load_config
from dpia_as_code.engines import assess_dataflow
from dpia_as_code.models import (
    AIAnnexIIIPoint,
    AIDeployerType,
    AIRiskTier,
    DataCategory,
    DataClassification,
    DataFlowModel,
    DataSubjectCategory,
    EntityRole,
    FinancialDataLevel,
    HumanReviewSheet,
    IdentifiabilityLevel,
    IndustrySector,
    Jurisdiction,
    LawfulBasis,
    LINDDUNCategory,
    MitigationStatus,
    PETType,
    ProcessingOperation,
    ProhibitedAIPractice,
    RiskLevel,
    TransferMechanism,
)
from dpia_as_code.paths import get_examples_dir, get_web_static_dir
from dpia_as_code.reporter import (
    build_default_remediations,
    build_default_signoffs,
    render_markdown_report,
    render_pr_comment,
)
from dpia_as_code.rules_loader import RulePackBundle, load_rule_bundle
from dpia_as_code.security import (
    AuthorizationError,
    AuthTokenError,
    LoginRateLimiter,
    Permission,
    TokenPayload,
    can_access_assessment,
    has_permission,
    issue_token,
    permissions_for_role,
    require_permission,
    sha256_json,
    validate_remediation_transition,
    verify_token,
)
from dpia_as_code.storage import SqliteRepository

STATIC_DIR = get_web_static_dir()
EXAMPLES_DIR = get_examples_dir()
_SESSION_COOKIE = "dpia_session"

# ----------------------------------------------------------------------
# Chinese display labels for non-programmer friendly dropdowns
# ----------------------------------------------------------------------

_LABELS: dict[str, dict[str, str]] = {
    "Jurisdiction": {
        "GDPR": "欧盟 GDPR",
        "PIPL": "中国 个人信息保护法",
        "EU_AI_ACT": "欧盟 人工智能法案",
        "CN_DSL_NDSR": "中国 数安法/网数条例/关保",
        "CN_FIN_NFRA": "中国 银保数据安全新规（金规24号）",
    },
    "IndustrySector": {
        "general": "通用行业",
        "banking": "商业银行",
        "insurance": "保险业",
        "fintech": "金融科技",
        "healthcare": "医疗健康",
        "other": "其他",
    },
    "DataClassification": {"general": "一般数据", "important": "重要数据", "core": "核心数据"},
    "FinancialDataLevel": {
        "L1": "L1 公开",
        "L2": "L2 内部",
        "L3": "L3 敏感",
        "L4": "L4 高敏",
        "L5": "L5 极敏",
    },
    "AIRiskTier": {
        "none": "非 AI 系统",
        "minimal": "最小风险",
        "limited": "有限风险（透明义务）",
        "high_risk": "高风险（Annex III / Art. 6）",
        "prohibited": "禁止类（红线）",
    },
    "AIDeployerType": {
        "private_general": "一般私营企业/机构",
        "public_body": "公法机构 / 政府部门（触发 FRIA）",
        "private_public_service": "提供公共服务的私营实体（触发 FRIA）",
    },
    "AIAnnexIIIPoint": {
        "none": "未列入 Annex III",
        "1_biometrics": "1. 生物识别与分类",
        "2_critical_infrastructure": "2. 关键基础设施（Art. 27 豁免 FRIA）",
        "3_education_vocational": "3. 教育与职业培训",
        "4_employment_hr": "4. 雇佣、招聘与人事考核",
        "5a_essential_public_services_benefits": "5(a). 基本公共服务与救济资格",
        "5b_credit_scoring": "5(b). 自然人信用评估/打分（触发 FRIA）",
        "5c_life_health_insurance": "5(c). 人寿与健康险定价/核保（触发 FRIA）",
        "5d_emergency_services": "5(d). 紧急救援调度",
        "6_law_enforcement": "6. 执法领域",
        "7_migration_asylum_border": "7. 移民、庇护与边境管理",
        "8_justice_democracy": "8. 司法与民主程序",
    },
    "ProhibitedAIPractice": {
        "social_scoring": "社会信用评分",
        "untargeted_facial_scraping": "无差别抓取人脸建库",
        "workplace_education_emotion_recognition": "职场/教育情绪识别",
        "subliminal_manipulation": "潜意识操纵",
        "biometric_sensitive_inference": "生物特征推断敏感属性",
        "realtime_remote_biometric_public": "公共场所实时远程生物识别",
    },
    "DataCategory": {
        "non_personal": "非个人数据",
        "basic_identity": "基本身份信息",
        "contact_info": "联系方式",
        "device_identifier": "设备标识符",
        "online_behavior": "上网行为/偏好",
        "employment_info": "雇佣/人事信息",
        "government_id": "身份证件号码",
        "biometric": "生物识别",
        "health_medical": "医疗健康",
        "genetic": "基因数据",
        "financial_account": "金融账户/征信",
        "precise_location": "精准位置/行踪轨迹",
        "religious_political": "宗教/政治观点",
        "sexual_orientation": "性取向",
        "criminal_record": "犯罪记录",
        "minor_under_14": "不满 14 周岁未成年人",
        "minor_under_16": "不满 16 周岁未成年人",
    },
    "IdentifiabilityLevel": {
        "directly_identifiable": "可直接识别",
        "pseudonymized": "假名化",
        "aggregated": "聚合统计",
        "anonymized": "匿名化",
    },
    "DataSubjectCategory": {
        "customers": "客户",
        "website_visitors": "网站访客",
        "employees": "员工",
        "minors": "未成年人",
        "patients": "患者",
        "elderly": "老年人",
        "vulnerable_groups": "其他弱势群体",
        "business_contacts": "商务联系人",
    },
    "LawfulBasis": {
        "consent": "同意",
        "separate_consent": "单独同意（PIPL）",
        "contract": "订立/履行合同所必需",
        "legal_obligation": "法定义务",
        "vital_interests": "重大利益/紧急情况",
        "public_task": "公共职责",
        "legitimate_interests": "合法利益（仅 GDPR）",
        "hr_management": "人力资源管理（PIPL）",
        "publicly_available": "已合法公开信息（PIPL）",
        "unspecified": "未声明（红线）",
    },
    "EntityRole": {
        "data_subject": "数据主体（用户）",
        "internal_user": "内部用户/操作员",
        "processor": "受托处理者",
        "third_party_controller": "第三方独立处理者",
        "joint_controller": "共同处理者",
        "public_authority": "公共机关/监管",
    },
    "ProcessingOperation": {
        "collection": "收集",
        "storage": "存储",
        "profiling": "用户画像",
        "scoring": "打分/评分",
        "automated_decision_making": "自动化决策",
        "systematic_monitoring": "系统性监控",
        "dataset_matching": "数据集匹配融合",
        "ai_training": "AI 模型训练",
        "biometric_identification": "生物识别核验",
        "public_disclosure": "公开披露",
        "analytics": "统计分析",
        "archival": "归档",
        "deletion": "删除",
    },
    "PETType": {
        "encryption_in_transit": "传输加密",
        "encryption_at_rest": "静态加密",
        "pseudonymization": "假名化",
        "anonymization": "匿名化",
        "differential_privacy": "差分隐私",
        "data_minimization": "数据最小化",
        "access_control_rbac": "访问控制 RBAC",
        "purpose_limitation": "目的限定",
        "consent_management": "同意管理",
        "privacy_notice_transparency": "透明告知",
        "human_in_the_loop": "人工复核",
        "retention_enforcement": "留存期限清理",
        "federated_learning": "联邦学习",
        "zero_knowledge_proof": "零知识证明",
        "data_masking": "脱敏掩码",
        "audit_logging": "审计日志",
        "dpa_contract": "数据处理协议 DPA",
        "scc_transfer_mechanism": "欧盟 SCC",
        "pipl_security_assessment": "出境安全评估",
        "pipl_standard_contract": "出境标准合同",
        "security_audit": "安全/合规审计",
        "other": "其他",
    },
    "MitigationStatus": {
        "planned": "计划中（不降分）",
        "implemented": "已落地（降 1 档）",
        "verified": "已验证（完全折减）",
    },
    "TransferMechanism": {
        "none": "未配置（红线）",
        "adequacy_decision": "欧盟充分性认定",
        "scc": "欧盟标准合同 SCC",
        "bcr": "约束性公司规则 BCR",
        "pipl_security_assessment": "网信办出境安全评估",
        "pipl_standard_contract": "个人信息出境标准合同",
        "pipl_certification": "个人信息保护认证",
        "pipl_exemption": "跨境新规法定豁免",
        "explicit_consent_derogation": "明确同意例外（GDPR）",
    },
    "LINDDUNCategory": {
        "linkability": "可链接性 L",
        "identifiability": "可识别性 I",
        "non_repudiation": "不可否认性 N",
        "detectability": "可探测性 D",
        "disclosure": "信息泄露 D",
        "unawareness": "不知情/不可干预 U",
        "non_compliance": "不合规 N",
    },
    "RiskLevel": {"low": "低", "medium": "中", "high": "高", "critical": "极高"},
}

_CONTROL_NAMES_ZH: dict[str, str] = {
    "PC-GOV-01": "合法性基础与目的限定",
    "PC-GOV-02": "同意与敏感信息单独同意管理",
    "PC-GOV-03": "隐私与 AI 交互透明告知",
    "PC-GOV-04": "处理活动记录与 3 年合规归档",
    "PC-GOV-05": "独立审计与监管事前咨询升级",
    "PC-GOV-06": "重要数据/CIIO/超千万人年度评估与报送",
    "PC-DAT-01": "源头数据最小化采集",
    "PC-DAT-02": "数据分类分级与重要数据打标",
    "PC-DAT-03": "留存期限硬性自动清理",
    "PC-DAT-04": "前端/日志动态脱敏与掩码",
    "PC-ENC-01": "传输层强加密（TLS/mTLS）",
    "PC-ENC-02": "静态存储加密与密钥分离（AES/SM4）",
    "PC-ENC-03": "强假名化与映射表隔离",
    "PC-ENC-04": "不可逆匿名化",
    "PC-ENC-05": "差分隐私",
    "PC-ENC-06": "联邦学习 / 零知识证明",
    "PC-ACC-01": "最小权限与角色访问控制",
    "PC-ACC-02": "篡改可检测访问审计日志（≥6 个月）",
    "PC-AI-01": "人工监督、申诉与一键中止",
    "PC-AI-02": "个性化关闭与算法可解释性",
    "PC-AI-03": "高风险 AI 风险管理与红队测试",
    "PC-AI-04": "训练数据合法性与偏差审计",
    "PC-XBD-01": "欧盟跨境传输机制与 TIA",
    "PC-XBD-02": "中国数据出境法定路径",
    "PC-XBD-03": "第三方 DPA 与供应商尽调",
}

_ENUMS: dict[str, type[StrEnum]] = {
    "Jurisdiction": Jurisdiction,
    "IndustrySector": IndustrySector,
    "DataClassification": DataClassification,
    "FinancialDataLevel": FinancialDataLevel,
    "AIRiskTier": AIRiskTier,
    "AIDeployerType": AIDeployerType,
    "AIAnnexIIIPoint": AIAnnexIIIPoint,
    "ProhibitedAIPractice": ProhibitedAIPractice,
    "DataCategory": DataCategory,
    "IdentifiabilityLevel": IdentifiabilityLevel,
    "DataSubjectCategory": DataSubjectCategory,
    "LawfulBasis": LawfulBasis,
    "EntityRole": EntityRole,
    "ProcessingOperation": ProcessingOperation,
    "PETType": PETType,
    "MitigationStatus": MitigationStatus,
    "TransferMechanism": TransferMechanism,
    "LINDDUNCategory": LINDDUNCategory,
    "RiskLevel": RiskLevel,
}


# ----------------------------------------------------------------------
# Request models
# ----------------------------------------------------------------------


class SpecRequest(BaseModel):
    spec: dict[str, Any]
    as_of: date | None = None
    review: HumanReviewSheet | None = None


class YamlRequest(BaseModel):
    yaml_text: str


class LoginRequest(BaseModel):
    username: str
    password: str


class SetupRequest(BaseModel):
    username: str = "dpo"
    display_name: str = "数据保护官 (DPO)"
    password: str


class RemediationUpdateRequest(BaseModel):
    status: Literal["Open", "In Progress", "Closed"]
    evidence: str | None = None


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str


class AdminCreateUserRequest(BaseModel):
    username: str
    display_name: str = ""
    role: Literal["reporter", "dpo", "auditor"] = "reporter"
    password: str


class AdminUpdateUserRequest(BaseModel):
    is_active: bool


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


@lru_cache(maxsize=4)
def _bundle_for(rules_dir: Path) -> RulePackBundle:
    return load_rule_bundle(rules_dir)


def _is_loopback_client(host: str | None) -> bool:
    """Return True only when the direct TCP peer is a local loopback address."""
    if not host:
        return False
    cleaned = host.strip().lower()
    if cleaned == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return ip.is_loopback or (
        isinstance(ip, ipaddress.IPv6Address)
        and ip.ipv4_mapped is not None
        and ip.ipv4_mapped.is_loopback
    )


def _format_errors(exc: ValidationError) -> list[str]:
    errors: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"]) if err["loc"] else "<root>"
        msg = str(err["msg"]).removeprefix("Value error, ")
        errors.append(f"{loc}: {msg}")
    return errors


def _validate_spec(spec: dict[str, Any]) -> DataFlowModel:
    try:
        return DataFlowModel.model_validate(spec)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"message": "架构声明校验未通过", "errors": _format_errors(exc)},
        ) from exc


def _spec_to_ui_json(model: DataFlowModel) -> dict[str, Any]:
    return model.model_dump(mode="json", exclude_none=True)


def _list_examples(examples_dir: Path = EXAMPLES_DIR) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    if not examples_dir.is_dir():
        return items
    for path in sorted(examples_dir.glob("*.yaml")):
        try:
            payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            title = payload.get("metadata", {}).get("name", path.stem)
        except yaml.YAMLError:
            title = path.stem
        items.append({"id": path.stem, "title": title})
    return items


# ----------------------------------------------------------------------
# Application factory
# ----------------------------------------------------------------------


def create_app(config: AppConfig | None = None) -> FastAPI:
    cfg = config or load_config()
    static_dir = get_web_static_dir()
    examples_dir = cfg.examples_dir
    repo = SqliteRepository(
        cfg.db_path,
        encryption_key=cfg.encryption_key,
        previous_encryption_keys=cfg.previous_encryption_keys,
    )
    rate_limiter = LoginRateLimiter(max_attempts=5, window_seconds=300)

    app = FastAPI(
        title="DPIA-as-Code Governance Workbench",
        description="可视化隐私、数据安全与 AI 合规影响评估工作台 API",
        version=__version__,
    )
    app.state.config = cfg
    app.state.repo = repo

    def _current_user(request: Request) -> TokenPayload | None:
        token = request.cookies.get(_SESSION_COOKIE)
        if not token:
            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                token = auth_header.removeprefix("Bearer ").strip()
        if not token:
            return None
        try:
            payload = verify_token(token, secret=cfg.auth_secret)
        except AuthTokenError:
            return None
        live_user = repo.get_user_by_username(payload.username)
        if live_user is None or not live_user.is_active:
            return None
        if live_user.token_version != payload.ver:
            return None
        return TokenPayload(
            username=live_user.username,
            role=live_user.role,
            display_name=live_user.display_name,
            exp=payload.exp,
            ver=live_user.token_version,
        )

    def _require_user(request: Request) -> TokenPayload:
        user = _current_user(request)
        if user is None:
            raise HTTPException(
                status_code=401,
                detail={"message": "请先登录后再访问评估档案与治理看板"},
            )
        return user

    def _deny_with_audit(
        actor: str,
        target_id: str,
        reason: str,
        extra: dict[str, Any] | None = None,
    ) -> HTTPException:
        repo.append_security_audit(
            actor=actor,
            action="AUTHZ_DENIED",
            target_id=target_id,
            details={"reason": reason, **(extra or {})},
        )
        return HTTPException(status_code=403, detail={"message": reason})

    def _require_perm(
        request: Request,
        perm: Permission,
        target_id: str = "",
    ) -> TokenPayload:
        user = _require_user(request)
        try:
            require_permission(user.role, perm)
        except AuthorizationError as exc:
            raise _deny_with_audit(
                actor=user.username,
                target_id=target_id or str(request.url.path),
                reason=str(exc),
                extra={"role": user.role, "permission": perm.value},
            ) from exc
        return user

    @app.exception_handler(HTTPException)
    async def _http_exc_handler(_request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, dict) else {"message": str(exc.detail)}
        return JSONResponse(status_code=exc.status_code, content=detail)

    @app.get("/", include_in_schema=False)
    async def index() -> HTMLResponse:
        return HTMLResponse((static_dir / "index.html").read_text(encoding="utf-8"))

    @app.get("/static/{filename}", include_in_schema=False)
    async def static_asset(filename: str) -> Response:
        path = (static_dir / filename).resolve()
        if not path.is_file() or path.parent != static_dir.resolve():
            raise HTTPException(status_code=404, detail={"message": f"静态资源 '{filename}' 不存在"})
        media = "application/javascript; charset=utf-8" if filename.endswith(".js") else "text/css; charset=utf-8"
        return Response(content=path.read_bytes(), media_type=media)

    @app.get("/api/meta")
    async def meta() -> dict[str, Any]:
        """Enum options (with Chinese labels), control catalog, and example list."""
        bundle = _bundle_for(cfg.rules_dir)
        enums = {
            name: [
                {"value": item.value, "label": _LABELS.get(name, {}).get(item.value, item.value)}
                for item in enum_cls
            ]
            for name, enum_cls in _ENUMS.items()
        }
        controls = [
            {
                "id": c.id,
                "domain": c.domain,
                "name": c.name,
                "name_zh": _CONTROL_NAMES_ZH.get(c.id, c.name),
                "pet_types": [p.value for p in c.pet_types],
                "mitigates_threats": [t.value for t in c.mitigates_threats],
                "reduces_dimensions": list(c.reduces_dimensions),
                "regulations": list(c.regulations),
                "audit_evidence": c.audit_evidence,
            }
            for c in bundle.control_catalog.controls
        ]
        red_lines = [
            {"id": r.id.value, "title": r.title, "legal_references": r.legal_references}
            for r in bundle.red_lines.red_lines
        ]
        return {
            "enums": enums,
            "controls": controls,
            "red_lines": red_lines,
            "examples": _list_examples(examples_dir),
        }

    @app.get("/api/examples/{example_id}")
    async def get_example(example_id: str) -> dict[str, Any]:
        path = examples_dir / f"{example_id}.yaml"
        if not path.is_file() or path.resolve().parent != examples_dir.resolve():
            raise HTTPException(status_code=404, detail={"message": f"示例 '{example_id}' 不存在"})
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))
        return {"spec": _spec_to_ui_json(_validate_spec(payload))}

    @app.post("/api/parse-yaml")
    async def parse_yaml(req: YamlRequest) -> dict[str, Any]:
        try:
            payload = yaml.safe_load(req.yaml_text)
        except yaml.YAMLError as exc:
            raise HTTPException(
                status_code=422, detail={"message": "YAML 语法错误", "errors": [str(exc)]}
            ) from exc
        if not isinstance(payload, dict):
            raise HTTPException(
                status_code=422,
                detail={"message": "YAML 根节点必须是映射对象", "errors": ["Root must be a mapping."]},
            )
        return {"spec": _spec_to_ui_json(_validate_spec(payload))}

    @app.post("/api/assess")
    async def assess(req: SpecRequest) -> dict[str, Any]:
        model = _validate_spec(req.spec)
        report = assess_dataflow(model, rule_bundle=_bundle_for(cfg.rules_dir), as_of=req.as_of)
        return {
            "report": report.model_dump(mode="json"),
            "markdown": render_markdown_report(model, report, review=req.review),
            "pr_comment": render_pr_comment(model, report),
            "topology_warnings": model.topology_warnings(),
            "default_remediations": [
                item.model_dump(mode="json") for item in build_default_remediations(report)
            ],
            "default_signoffs": [
                item.model_dump(mode="json") for item in build_default_signoffs(model)
            ],
        }

    @app.post("/api/export-yaml")
    async def export_yaml(req: SpecRequest) -> dict[str, Any]:
        model = _validate_spec(req.spec)
        body = yaml.safe_dump(req.spec, allow_unicode=True, sort_keys=False, width=100)
        header = (
            "# yaml-language-server: $schema=../schemas/dataflow.schema.json\n"
            "# Generated by DPIA-as-Code Governance Workbench\n"
        )
        return {"yaml_text": header + body, "filename": f"{model.metadata.system_id}.dataflow.yaml"}

    # ------------------------------------------------------------------
    # Authentication, Persistence & Governance Dashboard Endpoints
    # ------------------------------------------------------------------

    @app.post("/api/auth/setup")
    async def auth_setup(req: SetupRequest, request: Request) -> JSONResponse:
        client_host = request.client.host if request.client else None
        if not _is_loopback_client(client_host):
            raise HTTPException(
                status_code=403,
                detail={
                    "message": "首次安全初始化仅允许从本机回环地址（127.0.0.1 / ::1）发起，"
                    "请先在本机完成初始化或使用 dpia create-user 创建账号"
                },
            )
        if repo.user_count() > 0:
            raise HTTPException(
                status_code=403,
                detail={"message": "系统已完成初始化，请直接登录或使用 dpia create-user 创建账号"},
            )
        try:
            user = repo.create_user(
                username=req.username,
                display_name=req.display_name,
                role="dpo",
                password=req.password,
                actor="web:first-run-setup",
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc

        token = issue_token(
            username=user.username,
            role=user.role,
            display_name=user.display_name,
            secret=cfg.auth_secret,
            ttl_hours=cfg.token_ttl_hours,
            ver=user.token_version,
        )
        user_payload = {
            **user.model_dump(),
            "permissions": sorted(p.value for p in permissions_for_role(user.role)),
        }
        resp = JSONResponse(content={"user": user_payload, "needs_setup": False})
        resp.set_cookie(
            key=_SESSION_COOKIE,
            value=token,
            httponly=True,
            samesite="strict",
            path="/",
            max_age=cfg.token_ttl_hours * 3600,
        )
        return resp

    @app.post("/api/auth/login")
    async def auth_login(req: LoginRequest) -> JSONResponse:
        if repo.user_count() == 0:
            raise HTTPException(
                status_code=409,
                detail={"message": "系统尚未初始化，请先创建初始 DPO 账号"},
            )
        clean_username = req.username.strip()
        if rate_limiter.is_blocked(clean_username):
            raise HTTPException(
                status_code=429,
                detail={"message": "连续登录失败次数过多，请 5 分钟后再试"},
            )
        user = repo.authenticate_user(clean_username, req.password)
        if user is None:
            rate_limiter.record_failure(clean_username)
            raise HTTPException(status_code=401, detail={"message": "用户名或密码错误"})
        rate_limiter.reset(clean_username)
        token = issue_token(
            username=user.username,
            role=user.role,
            display_name=user.display_name,
            secret=cfg.auth_secret,
            ttl_hours=cfg.token_ttl_hours,
            ver=user.token_version,
        )
        user_payload = {
            **user.model_dump(),
            "permissions": sorted(p.value for p in permissions_for_role(user.role)),
        }
        resp = JSONResponse(content={"user": user_payload, "needs_setup": False})
        resp.set_cookie(
            key=_SESSION_COOKIE,
            value=token,
            httponly=True,
            samesite="strict",
            path="/",
            max_age=cfg.token_ttl_hours * 3600,
        )
        return resp

    @app.post("/api/auth/logout")
    async def auth_logout() -> JSONResponse:
        resp = JSONResponse(content={"ok": True})
        resp.delete_cookie(key=_SESSION_COOKIE, path="/")
        return resp

    @app.get("/api/auth/me")
    async def auth_me(request: Request) -> dict[str, Any]:
        needs_setup = repo.user_count() == 0
        user = _current_user(request)
        if user is None:
            return {"authenticated": False, "user": None, "needs_setup": needs_setup}
        return {
            "authenticated": True,
            "needs_setup": needs_setup,
            "user": {
                "username": user.username,
                "role": user.role,
                "display_name": user.display_name,
                "permissions": sorted(p.value for p in permissions_for_role(user.role)),
            },
        }

    @app.post("/api/auth/change-password")
    async def auth_change_password(
        req: ChangePasswordRequest, request: Request
    ) -> JSONResponse:
        user = _require_user(request)
        try:
            updated = repo.change_password(
                username=user.username,
                old_password=req.old_password,
                new_password=req.new_password,
                actor=user.username,
                require_old=True,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc
        if updated is None:
            raise HTTPException(status_code=404, detail={"message": "用户不存在"})
        new_token = issue_token(
            username=updated.username,
            role=updated.role,
            display_name=updated.display_name,
            secret=cfg.auth_secret,
            ttl_hours=cfg.token_ttl_hours,
            ver=updated.token_version,
        )
        resp = JSONResponse(
            content={"ok": True, "token_version": updated.token_version}
        )
        resp.set_cookie(
            key=_SESSION_COOKIE,
            value=new_token,
            httponly=True,
            samesite="strict",
            path="/",
            max_age=cfg.token_ttl_hours * 3600,
        )
        return resp

    @app.get("/api/admin/users")
    async def admin_list_users(request: Request) -> dict[str, Any]:
        _require_perm(request, Permission.USER_MANAGE, "admin:users")
        return {
            "users": [u.model_dump(mode="json") for u in repo.list_users()],
        }

    @app.post("/api/admin/users", status_code=201)
    async def admin_create_user(
        req: AdminCreateUserRequest, request: Request
    ) -> dict[str, Any]:
        actor = _require_perm(
            request, Permission.USER_MANAGE, f"admin:users:{req.username}"
        )
        try:
            created = repo.create_user(
                username=req.username,
                password=req.password,
                display_name=req.display_name or req.username,
                role=req.role,
                actor=actor.username,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc
        return {"user": created.model_dump(mode="json")}

    @app.patch("/api/admin/users/{username}")
    async def admin_update_user(
        username: str, req: AdminUpdateUserRequest, request: Request
    ) -> dict[str, Any]:
        actor = _require_perm(
            request, Permission.USER_MANAGE, f"admin:users:{username}"
        )
        if username == actor.username and not req.is_active:
            raise HTTPException(
                status_code=422,
                detail={"message": "安全保护：不可停用当前登录的 DPO 账号"},
            )
        updated = repo.set_user_active(
            username=username, is_active=req.is_active, actor=actor.username
        )
        if updated is None:
            raise HTTPException(
                status_code=404, detail={"message": f"用户 '{username}' 不存在"}
            )
        return {"user": updated.model_dump(mode="json")}

    @app.post("/api/assessments", status_code=201)
    async def create_assessment(req: SpecRequest, request: Request) -> dict[str, Any]:
        user = _require_perm(request, Permission.ASSESSMENT_CREATE, "assessments")
        model = _validate_spec(req.spec)
        bundle = _bundle_for(cfg.rules_dir)
        report = assess_dataflow(model, rule_bundle=bundle, as_of=req.as_of)
        markdown = render_markdown_report(model, report, review=req.review)
        rules_sha = sha256_json(bundle.model_dump(mode="json"))
        record_id = repo.save_assessment(
            model=model,
            report=report,
            review=req.review,
            markdown=markdown,
            actor=user.username,
            rules_sha256=rules_sha,
        )
        return {
            "id": record_id,
            "gate_status": report.gate.status,
            "rules_sha256": rules_sha,
        }

    @app.get("/api/assessments")
    async def list_assessments(
        request: Request,
        limit: int = 50,
        system_id: str | None = None,
    ) -> dict[str, Any]:
        user = _require_user(request)
        if has_permission(user.role, Permission.ASSESSMENT_READ_ALL):
            scoped_owner: str | None = None
        elif has_permission(user.role, Permission.ASSESSMENT_READ_OWN):
            scoped_owner = user.username
        else:
            raise _deny_with_audit(
                user.username,
                "assessments",
                f"角色 '{user.role}' 无权查看评估档案",
            )
        items = repo.list_assessments(
            limit=max(1, min(200, limit)),
            system_id=system_id,
            submitted_by=scoped_owner,
        )
        return {"items": [item.model_dump(mode="json") for item in items]}

    @app.get("/api/assessments/{assessment_id}")
    async def get_assessment(assessment_id: str, request: Request) -> dict[str, Any]:
        user = _require_user(request)
        detail = repo.get_assessment(assessment_id)
        if detail is None:
            raise HTTPException(
                status_code=404, detail={"message": f"评估档案 '{assessment_id}' 不存在"}
            )
        if not can_access_assessment(user.role, user.username, detail.submitted_by):
            raise _deny_with_audit(
                actor=user.username,
                target_id=assessment_id,
                reason=f"越权访问拒绝（OWASP API1 BOLA）：角色 '{user.role}' 仅可读取本人提交的评估档案",
                extra={"owner": detail.submitted_by},
            )
        return {"assessment": detail.model_dump(mode="json")}

    @app.patch("/api/remediations/{remediation_id}")
    async def update_remediation(
        remediation_id: int,
        req: RemediationUpdateRequest,
        request: Request,
    ) -> dict[str, Any]:
        user = _require_user(request)
        ctx = repo.get_remediation_context(remediation_id)
        if ctx is None:
            raise HTTPException(
                status_code=404, detail={"message": f"整改记录 #{remediation_id} 不存在"}
            )
        existing_rem, owner_username = ctx
        try:
            validate_remediation_transition(
                role=user.role,
                actor_username=user.username,
                submitted_by=owner_username,
                new_status=req.status,
                evidence=req.evidence,
            )
        except AuthorizationError as exc:
            raise _deny_with_audit(
                actor=user.username,
                target_id=f"{existing_rem.assessment_id}:{existing_rem.rem_id}",
                reason=str(exc),
                extra={"role": user.role, "requested_status": req.status},
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc

        updated = repo.update_remediation_status(
            remediation_db_id=remediation_id,
            status=req.status,
            actor=user.username,
            evidence=req.evidence,
        )
        if updated is None:
            raise HTTPException(
                status_code=404, detail={"message": f"整改记录 #{remediation_id} 不存在"}
            )
        return {"remediation": updated.model_dump(mode="json")}

    @app.get("/api/dashboard")
    async def get_dashboard(request: Request, as_of: date | None = None) -> dict[str, Any]:
        user = _require_perm(request, Permission.DASHBOARD_READ, "dashboard")
        read_all = has_permission(user.role, Permission.ASSESSMENT_READ_ALL)
        include_audit = has_permission(user.role, Permission.AUDIT_LOG_READ)
        summary = repo.get_dashboard_summary(
            as_of=as_of,
            submitted_by=None if read_all else user.username,
            include_audit_logs=include_audit,
        )
        return summary.model_dump(mode="json")

    return app


app = create_app()
