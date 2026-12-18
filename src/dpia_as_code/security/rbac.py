"""Three Lines of Defense RBAC, Object-Level AuthZ, and Separation of Duties (SoD).

Aligned with:
- `governance/01_governance_policy.md` §2 (1LoD Business/R&D, 2LoD DPO/CCO, 3LoD Audit)
- Sandhu RBAC / Dynamic Separation of Duties (SoD)
- OWASP API1:2023 Broken Object Level Authorization (BOLA) prevention
- `PC-ACC-01` Least-Privilege Access Control
"""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    """Governance roles mapped to IIA Three Lines of Defense."""

    REPORTER = "reporter"  # 1LoD: Business owner / R&D submitter
    DPO = "dpo"  # 2LoD: Data Protection Officer / Chief Compliance Officer
    AUDITOR = "auditor"  # 3LoD: Internal / External Auditor (strictly read-only)


class Permission(StrEnum):
    """Fine-grained capabilities enforced across API and repository boundaries."""

    ASSESSMENT_CREATE = "assessment:create"
    ASSESSMENT_READ_OWN = "assessment:read_own"
    ASSESSMENT_READ_ALL = "assessment:read_all"
    REMEDIATION_PROGRESS = "remediation:progress"
    REMEDIATION_CLOSE = "remediation:close"
    DASHBOARD_READ = "dashboard:read"
    AUDIT_LOG_READ = "audit_log:read"
    USER_MANAGE = "user:manage"


_ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.REPORTER: frozenset(
        {
            Permission.ASSESSMENT_CREATE,
            Permission.ASSESSMENT_READ_OWN,
            Permission.REMEDIATION_PROGRESS,
            Permission.DASHBOARD_READ,
        }
    ),
    Role.DPO: frozenset(
        {
            Permission.ASSESSMENT_CREATE,
            Permission.ASSESSMENT_READ_OWN,
            Permission.ASSESSMENT_READ_ALL,
            Permission.REMEDIATION_PROGRESS,
            Permission.REMEDIATION_CLOSE,
            Permission.DASHBOARD_READ,
            Permission.AUDIT_LOG_READ,
            Permission.USER_MANAGE,
        }
    ),
    Role.AUDITOR: frozenset(
        {
            Permission.ASSESSMENT_READ_OWN,
            Permission.ASSESSMENT_READ_ALL,
            Permission.DASHBOARD_READ,
            Permission.AUDIT_LOG_READ,
        }
    ),
}


class AuthorizationError(PermissionError):
    """Raised when an authenticated principal lacks required permission or violates SoD."""

    def __init__(self, message: str, *, permission: Permission | None = None) -> None:
        super().__init__(message)
        self.permission = permission


def parse_role(role: str | Role) -> Role:
    if isinstance(role, Role):
        return role
    try:
        return Role(str(role).strip().lower())
    except ValueError as exc:
        raise AuthorizationError(f"未识别的角色标识: '{role}'") from exc


def permissions_for_role(role: str | Role) -> frozenset[Permission]:
    return _ROLE_PERMISSIONS[parse_role(role)]


def has_permission(role: str | Role, permission: Permission) -> bool:
    try:
        return permission in permissions_for_role(role)
    except AuthorizationError:
        return False


def require_permission(role: str | Role, permission: Permission) -> None:
    if not has_permission(role, permission):
        raise AuthorizationError(
            f"当前角色 '{role}' 缺少权限 '{permission.value}'，操作已被最小权限策略拦截。",
            permission=permission,
        )


def can_access_assessment(role: str | Role, actor_username: str, submitted_by: str) -> bool:
    """Enforce Object-Level Authorization (OWASP API1 BOLA prevention)."""
    if has_permission(role, Permission.ASSESSMENT_READ_ALL):
        return True
    return has_permission(role, Permission.ASSESSMENT_READ_OWN) and actor_username == submitted_by


def validate_remediation_transition(
    *,
    role: str | Role,
    actor_username: str,
    submitted_by: str,
    new_status: str,
    evidence: str | None,
) -> None:
    """Enforce Separation of Duties (SoD) and evidence assurance on remediation updates."""
    parsed = parse_role(role)
    if new_status == "Closed":
        if not has_permission(parsed, Permission.REMEDIATION_CLOSE):
            raise AuthorizationError(
                "职责分离（SoD）拦截：整改闭环验收（Closed）仅限 DPO / 2LoD 角色执行，填报人不可自我验收。",
                permission=Permission.REMEDIATION_CLOSE,
            )
        if not (evidence and evidence.strip()):
            raise ValueError("关闭整改项（Closed）必须提供可核验的证据链接或工单凭证（evidence）。")
        return

    require_permission(parsed, Permission.REMEDIATION_PROGRESS)
    if not can_access_assessment(parsed, actor_username, submitted_by):
        raise AuthorizationError(
            "对象级权限拦截（BOLA）：1LoD 填报人仅可推进本人提交系统的整改进度。",
            permission=Permission.ASSESSMENT_READ_ALL,
        )
