# crg: ignore-file
"""Shared lexical signals for authentication, tenancy, and sensitive flows."""

from __future__ import annotations

import re

AUTH_SIGNALS = re.compile(
    r"""(?ix)
    (
        login_required | jwt_required | auth_required | permission_required |
        requires_auth | requireAuth | require_auth | isAuthenticated |
        get_current_user | get_current_active_user | current_user |
        Depends\s*\(\s*(?:get_current|require_|auth|oauth|security|HTTPBearer|APIKey) |
        Security\s*\( |
        @authenticated | passport\.authenticate | ensureLoggedIn |
        verifyToken | verify_token | authMiddleware | auth_middleware |
        requireRole | require_role | roles_required | rbac |
        HTTPAuthorizationCredentials | OAuth2PasswordBearer |
        require_api_key | X-CRG-API-Key | api[_-]?key
    )
    """
)

RBAC_SIGNALS = re.compile(
    r"""(?ix)
    (
        rbac | requireRole | require_role | roles_required | permission_required |
        has_permission | check_permission | RoleChecker | scopes\s*=
    )
    """
)

TENANT_SIGNALS = re.compile(
    r"""(?ix)
    (
        tenant | organisation_id | organization_id | org_id | owner_id |
        account_id | workspace_id | company_id | belongs_to |
        current_user\.id | user_id\s*== | owner\s*== | scoped |
        filter_by\([^)]*(?:user|owner|tenant|org) |
        WHERE\s+[^\n]*(?:tenant|owner|org_id|user_id)
    )
    """
)

IDEMPOTENCY_SIGNALS = re.compile(
    r"(?i)(idempotency[_-]?key|Idempotency-Key|x-idempotency)"
)
RATE_LIMIT_SIGNALS = re.compile(
    r"(?i)(rate[_-]?limit|RateLimit|slowapi|limiter|throttle|express-rate-limit)"
)
AUDIT_SIGNALS = re.compile(
    r"(?i)(audit[_-]?log|audit_event|write_audit|logger\.info|security_log|AuditLogger)"
)

SENSITIVE_PATH = re.compile(
    r"(?i)(billing|payment|payout|transfer|invoice|refund|charge|withdraw|"
    r"approve|approval|payroll|wire|checkout|subscribe)"
)

RESOURCE_ID = re.compile(
    r"""(?x)
    (?:
        \{[A-Za-z_][A-Za-z0-9_]*id\} |
        \{id\} |
        <(?:int:|uuid:|string:)?[A-Za-z_]*id> |
        <id> |
        :[A-Za-z_]*id\b |
        :id\b
    )
    """
)

STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


def has_auth(text: str) -> bool:
    return bool(AUTH_SIGNALS.search(text))


def has_rbac(text: str) -> bool:
    return bool(RBAC_SIGNALS.search(text))


def has_tenant_scope(text: str) -> bool:
    return bool(TENANT_SIGNALS.search(text))


def has_idempotency(text: str) -> bool:
    return bool(IDEMPOTENCY_SIGNALS.search(text))


def has_rate_limit(text: str) -> bool:
    return bool(RATE_LIMIT_SIGNALS.search(text))


def has_audit_log(text: str) -> bool:
    return bool(AUDIT_SIGNALS.search(text))


def is_sensitive(path: str, handler: str = "") -> bool:
    return bool(SENSITIVE_PATH.search(path) or SENSITIVE_PATH.search(handler))


def has_resource_id(path: str) -> bool:
    return bool(RESOURCE_ID.search(path))
