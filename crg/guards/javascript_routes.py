# crg: ignore-file
"""Parse Express and Next.js route definitions for authorization guards."""

from __future__ import annotations

import re
from pathlib import Path

from crg.guards.signals import (
    STATE_CHANGING,
    has_audit_log,
    has_auth,
    has_idempotency,
    has_rate_limit,
    has_rbac,
    has_resource_id,
    has_tenant_scope,
    is_sensitive,
)
from crg.models import RouteInfo
from crg.scanners.walker import read_text, relative_to

_EXPRESS = re.compile(
    r"""(?:app|router|server)\.(get|post|put|patch|delete|use)\(\s*['"]([^'"]+)['"]([^;]*)""",
    re.IGNORECASE,
)
_NEXT_EXPORT = re.compile(
    r"""export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\s*\(""",
)
_NEXT_CONST = re.compile(
    r"""export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*=""",
)


def discover_javascript_routes(path: Path, root: Path) -> list[RouteInfo]:
    source = read_text(path)
    if source is None:
        return []
    rel = relative_to(path, root)
    routes: list[RouteInfo] = []
    routes.extend(_express(source, rel))
    routes.extend(_nextjs(source, rel, path))
    return routes


def _express(source: str, rel: str) -> list[RouteInfo]:
    if "express" not in source.lower() and "router." not in source and "app." not in source:
        return []
    lines = source.splitlines()
    routes: list[RouteInfo] = []
    for index, line in enumerate(lines, start=1):
        match = _EXPRESS.search(line)
        if not match:
            continue
        method = match.group(1).upper()
        if method == "USE":
            continue
        route_path = match.group(2)
        rest = match.group(3)
        # Include following lines so middleware listed on the next line is visible.
        context = line + "\n" + "\n".join(lines[index : min(len(lines), index + 20)])
        handler = _handler_name(rest) or "handler"
        routes.append(_build("express", method, route_path, handler, rel, index, context))
    return routes


def _nextjs(source: str, rel: str, path: Path) -> list[RouteInfo]:
    posix = path.as_posix()
    looks_like_next = (
        "/app/" in posix
        or posix.endswith("route.js")
        or posix.endswith("route.ts")
        or "/pages/api/" in posix
        or "next/server" in source
        or "NextResponse" in source
        or "NextRequest" in source
    )
    if not looks_like_next:
        return []
    route_path = _next_path_from_file(path)
    lines = source.splitlines()
    routes: list[RouteInfo] = []
    for index, line in enumerate(lines, start=1):
        match = _NEXT_EXPORT.search(line) or _NEXT_CONST.search(line)
        if not match:
            continue
        method = match.group(1).upper()
        context = "\n".join(lines[max(0, index - 8) : min(len(lines), index + 30)])
        routes.append(_build("nextjs", method, route_path, method, rel, index, context))
    # pages/api default export handles multiple methods via req.method
    if "/pages/api/" in posix and not routes:
        context = source
        methods = STATE_CHANGING | {"GET"}
        mentioned = {m for m in methods if re.search(rf"['\"]{m}['\"]", source)}
        for method in sorted(mentioned or {"GET"}):
            routes.append(_build("nextjs", method, route_path, "handler", rel, 1, context))
    return routes


def _next_path_from_file(path: Path) -> str:
    parts = list(path.parts)
    if "app" in parts:
        idx = parts.index("app")
        tail = parts[idx + 1 : -1]
        converted = []
        for part in tail:
            if part.startswith("(") and part.endswith(")"):
                continue
            if part.startswith("[") and part.endswith("]"):
                converted.append("{" + part.strip("[]") + "}")
            else:
                converted.append(part)
        return "/" + "/".join(converted) if converted else "/"
    if "api" in parts:
        idx = parts.index("api")
        tail = [p for p in parts[idx:] if not p.endswith((".js", ".ts", ".jsx", ".tsx"))]
        return "/" + "/".join(tail)
    return "/" + path.stem


def _handler_name(rest: str) -> str | None:
    names = re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:,|\))", rest)
    return names[-1] if names else None


def _build(
    framework: str,
    method: str,
    path: str,
    handler: str,
    file_path: str,
    line: int,
    context: str,
) -> RouteInfo:
    method = method.upper()
    return RouteInfo(
        framework=framework,
        method=method,
        path=path,
        handler=handler,
        file_path=file_path,
        line=line,
        has_auth=has_auth(context),
        has_rbac=has_rbac(context),
        has_tenant_scope=has_tenant_scope(context),
        has_idempotency=has_idempotency(context),
        has_rate_limit=has_rate_limit(context),
        has_audit_log=has_audit_log(context),
        is_state_changing=method in STATE_CHANGING,
        has_resource_id=has_resource_id(path),
        is_sensitive_business=is_sensitive(path, handler),
        auth_evidence=["middleware"] if has_auth(context) else [],
    )
