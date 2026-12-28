"""Parse FastAPI and Flask route definitions for authorization guards."""

from __future__ import annotations

import ast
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

_FASTAPI_DECORATOR = re.compile(
    r"""@(?:app|router|api)\.(get|post|put|patch|delete|options|head)\(\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
_FLASK_ROUTE = re.compile(
    r"""@(?:app|bp|blueprint)\.route\(\s*['"]([^'"]+)['"]([^)]*)\)""",
    re.IGNORECASE,
)
_FLASK_METHODS = re.compile(r"""methods\s*=\s*\[([^\]]+)\]""", re.IGNORECASE)
_FLASK_SHORTHAND = re.compile(
    r"""@(?:app|bp|blueprint)\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)


def discover_python_routes(path: Path, root: Path) -> list[RouteInfo]:
    source = read_text(path)
    if source is None:
        return []
    rel = relative_to(path, root)
    routes: list[RouteInfo] = []
    routes.extend(_fastapi_from_ast(source, rel))
    if not routes:
        routes.extend(_fastapi_from_regex(source, rel))
    routes.extend(_flask_from_regex(source, rel))
    return _unique(routes)


def _fastapi_from_ast(source: str, rel: str) -> list[RouteInfo]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    lines = source.splitlines()
    routes: list[RouteInfo] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            parsed = _parse_fastapi_decorator(decorator)
            if parsed is None:
                continue
            method, route_path = parsed
            window = _window(lines, node.lineno, node.end_lineno or node.lineno)
            deco_src = "\n".join(
                lines[max(0, (decorator.lineno or node.lineno) - 1) : node.lineno]
            )
            context = deco_src + "\n" + window
            routes.append(_route("fastapi", method, route_path, node.name, rel, node.lineno, context))
    return routes


def _parse_fastapi_decorator(decorator: ast.AST) -> tuple[str, str] | None:
    if not isinstance(decorator, ast.Call):
        return None
    func = decorator.func
    if not isinstance(func, ast.Attribute):
        return None
    method = func.attr.upper()
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
        return None
    if not decorator.args:
        return None
    arg0 = decorator.args[0]
    if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
        return method, arg0.value
    return None


def _fastapi_from_regex(source: str, rel: str) -> list[RouteInfo]:
    lines = source.splitlines()
    routes: list[RouteInfo] = []
    for index, line in enumerate(lines, start=1):
        match = _FASTAPI_DECORATOR.search(line)
        if not match:
            continue
        method, route_path = match.group(1).upper(), match.group(2)
        handler = _next_def(lines, index)
        context = "\n".join(lines[index - 1 : min(len(lines), index + 25)])
        routes.append(_route("fastapi", method, route_path, handler, rel, index, context))
    return routes


def _flask_from_regex(source: str, rel: str) -> list[RouteInfo]:
    if (
        "flask" not in source.lower()
        and ".route(" not in source
        and not _FLASK_SHORTHAND.search(source)
        and not _FLASK_ROUTE.search(source)
    ):
        return []
    lines = source.splitlines()
    routes: list[RouteInfo] = []
    for index, line in enumerate(lines, start=1):
        handler = _next_def(lines, index)
        context = "\n".join(lines[max(0, index - 6) : min(len(lines), index + 25)])
        short = _FLASK_SHORTHAND.search(line)
        if short:
            method, route_path = short.group(1).upper(), short.group(2)
            routes.append(_route("flask", method, route_path, handler, rel, index, context))
            continue
        match = _FLASK_ROUTE.search(line)
        if not match:
            continue
        route_path = match.group(1)
        methods_blob = match.group(2) or ""
        methods_match = _FLASK_METHODS.search(methods_blob) or _FLASK_METHODS.search(
            "\n".join(lines[index - 1 : min(len(lines), index + 3)])
        )
        methods = ["GET"]
        if methods_match:
            methods = [
                m.strip().strip("'\"").upper()
                for m in methods_match.group(1).split(",")
                if m.strip()
            ]
        for method in methods:
            routes.append(_route("flask", method, route_path, handler, rel, index, context))
    return routes


def _route(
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
        auth_evidence=_evidence(context),
    )


def _evidence(context: str) -> list[str]:
    found: list[str] = []
    for token in (
        "login_required",
        "Depends",
        "get_current_user",
        "jwt_required",
        "require_auth",
        "Security",
    ):
        if token in context:
            found.append(token)
    return found


def _window(lines: list[str], start: int, end: int) -> str:
    return "\n".join(lines[max(0, start - 1) : min(len(lines), end)])


def _next_def(lines: list[str], decorator_line: int) -> str:
    for line in lines[decorator_line : decorator_line + 8]:
        match = re.search(r"def\s+([A-Za-z_][A-Za-z0-9_]*)", line)
        if match:
            return match.group(1)
    return "handler"


def _unique(routes: list[RouteInfo]) -> list[RouteInfo]:
    seen: set[tuple[str, str, str, int]] = set()
    unique: list[RouteInfo] = []
    for route in routes:
        key = (route.method, route.path, route.file_path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(route)
    return unique
