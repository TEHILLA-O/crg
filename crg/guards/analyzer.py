"""Turn discovered routes into authorization and business-logic findings."""

from __future__ import annotations

from pathlib import Path

from crg.compliance import apply_mapping
from crg.guards.javascript_routes import discover_javascript_routes
from crg.guards.python_routes import discover_python_routes
from crg.models import Category, Finding, RouteInfo, Severity
from crg.scanners.helpers import make_finding
from crg.scanners.walker import iter_files

_PY_SUFFIXES = {".py"}
_JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}


def discover_routes(root: Path) -> list[RouteInfo]:
    root = root.resolve()
    scan_root = root if root.is_dir() else root.parent
    files = [root] if root.is_file() else list(iter_files(root))
    routes: list[RouteInfo] = []
    for path in files:
        suffix = path.suffix.lower()
        if suffix in _PY_SUFFIXES:
            routes.extend(discover_python_routes(path, scan_root))
        elif suffix in _JS_SUFFIXES:
            routes.extend(discover_javascript_routes(path, scan_root))
    return routes


def audit_guards(root: Path) -> tuple[list[Finding], list[RouteInfo]]:
    routes = discover_routes(root)
    findings: list[Finding] = []
    for route in routes:
        findings.extend(_findings_for(route))
    return findings, routes


def _findings_for(route: RouteInfo) -> list[Finding]:
    findings: list[Finding] = []
    loc = f"{route.method} {route.path}"

    if route.is_state_changing and not route.has_auth and not route.has_rbac:
        findings.append(
            apply_mapping(
                make_finding(
                    rule_id="CRG-AUTH-001",
                    title="State-changing endpoint missing authentication",
                    description=(
                        f"{loc} ({route.handler} in {route.file_path}:{route.line}) "
                        "has no authentication or RBAC dependency/middleware."
                    ),
                    severity=Severity.HIGH,
                    category=Category.AUTHORIZATION,
                    file_path=route.file_path,
                    line=route.line,
                    snippet=f"{route.method} {route.path} -> {route.handler}",
                    remediation=(
                        "Require an authenticated principal on every state-changing route. "
                        "FastAPI: user=Depends(get_current_user). Flask: @login_required. "
                        "Express: router.post(path, requireAuth, handler)."
                    ),
                    metadata={"route": route.model_dump()},
                )
            )
        )

    if route.has_resource_id and not route.has_tenant_scope:
        findings.append(
            apply_mapping(
                make_finding(
                    rule_id="CRG-AUTH-002",
                    title="Resource ID route missing tenant or owner scoping",
                    description=(
                        f"{loc} accepts a resource identifier without a visible tenant, "
                        "organisation, or owner check (IDOR prevention)."
                    ),
                    severity=Severity.HIGH,
                    category=Category.AUTHORIZATION,
                    file_path=route.file_path,
                    line=route.line,
                    snippet=f"{route.method} {route.path} -> {route.handler}",
                    remediation=(
                        "Load the record constrained by the caller's tenant: "
                        "SELECT ... WHERE id = :id AND tenant_id = :current_tenant. "
                        "Return 403 when the row belongs to another tenant."
                    ),
                    metadata={"route": route.model_dump()},
                )
            )
        )

    if route.is_sensitive_business and route.is_state_changing:
        if not route.has_idempotency:
            findings.append(
                apply_mapping(
                    make_finding(
                        rule_id="CRG-AUTH-003",
                        title="Sensitive business route missing idempotency key",
                        description=(
                            f"{loc} looks like a billing, payment, transfer, or approval "
                            "flow and does not reference an idempotency key."
                        ),
                        severity=Severity.MEDIUM,
                        category=Category.BUSINESS_LOGIC,
                        file_path=route.file_path,
                        line=route.line,
                        snippet=f"{route.method} {route.path} -> {route.handler}",
                        remediation=(
                            "Require an Idempotency-Key header, persist the key with the "
                            "outcome, and return the original result on retries."
                        ),
                        metadata={"route": route.model_dump()},
                    )
                )
            )
        if not route.has_rate_limit:
            findings.append(
                apply_mapping(
                    make_finding(
                        rule_id="CRG-AUTH-004",
                        title="Sensitive business route missing rate limiting",
                        description=f"{loc} has no visible rate-limit or throttle control.",
                        severity=Severity.MEDIUM,
                        category=Category.BUSINESS_LOGIC,
                        file_path=route.file_path,
                        line=route.line,
                        snippet=f"{route.method} {route.path} -> {route.handler}",
                        remediation=(
                            "Apply a per-principal rate limit (for example SlowAPI or "
                            "express-rate-limit) on payment and approval endpoints."
                        ),
                        metadata={"route": route.model_dump()},
                    )
                )
            )
        if not route.has_audit_log:
            findings.append(
                apply_mapping(
                    make_finding(
                        rule_id="CRG-AUTH-005",
                        title="Sensitive business route missing audit logging",
                        description=f"{loc} does not record an audit event for the sensitive action.",
                        severity=Severity.MEDIUM,
                        category=Category.BUSINESS_LOGIC,
                        file_path=route.file_path,
                        line=route.line,
                        snippet=f"{route.method} {route.path} -> {route.handler}",
                        remediation=(
                            "Write an immutable audit record (actor, tenant, action, "
                            "resource, timestamp, outcome) for every sensitive mutation."
                        ),
                        metadata={"route": route.model_dump()},
                    )
                )
            )

    return findings
