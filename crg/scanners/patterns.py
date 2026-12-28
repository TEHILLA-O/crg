# crg: ignore-file
"""Regex and pattern rules for Python, JavaScript/TypeScript, YAML, and JSON."""

from __future__ import annotations

import re
from pathlib import Path

from crg.models import Category, Finding, Severity
from crg.scanners.helpers import line_snippet, make_finding, offset_to_line
from crg.scanners.walker import read_text, relative_to

_JS_EVAL = re.compile(r"\b(?:eval|Function)\s*\(")
_JS_CHILD_SHELL = re.compile(
    r"""(?:exec|execSync|spawn|spawnSync)\s*\(\s*[`'"].*(?:\$\{|\+)"""
)
_JS_TLS = re.compile(
    r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"
)
_JS_SQL = re.compile(
    r"""(?:query|execute)\s*\(\s*[`'"][^`'"]*(?:SELECT|INSERT|UPDATE|DELETE)[^`'"]*[`'"]\s*\+""",
    re.IGNORECASE,
)
_CORS_STAR = re.compile(
    r"""(?ix)
    (?:
        allow_origins\s*=\s*\[[^\]]*['"]\*['"]
      | Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]
      | origin\s*:\s*['"]\*['"]
      | cors\(\s*\{[^}]*origin\s*:\s*['"]\*['"]
    )
    """
)
_DEBUG_TRUE = re.compile(
    r"""(?ix)
    (?:
        \bDEBUG\s*[:=]\s*(?:True|true|1)
      | app\.debug\s*=\s*True
      | ['"]debug['"]\s*:\s*true
    )
    """
)
_HEADER_HINTS = (
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy",
    "secure_headers",
    "helmet(",
    "Talisman",
)
_APP_HINTS = re.compile(
    r"FastAPI\(|Flask\(|(?<![A-Za-z_])express\(|require\(['\"]express['\"]\)"
)
_PY_SQL_FSTRING = re.compile(
    r"""(?:execute|executemany)\s*\(\s*f['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)""",
    re.IGNORECASE,
)
_INNER_HTML = re.compile(r"\.innerHTML\s*=")
_DOCUMENT_WRITE = re.compile(r"document\.write\s*\(")


def scan_patterns(path: Path, root: Path) -> list[Finding]:
    source = read_text(path)
    if source is None:
        return []
    rel = relative_to(path, root)
    suffix = path.suffix.lower()
    findings: list[Finding] = []

    def emit(
        match: re.Match[str],
        rule_id: str,
        title: str,
        severity: Severity,
        category: Category,
        remediation: str,
    ) -> None:
        line = offset_to_line(source, match.start())
        findings.append(
            make_finding(
                rule_id=rule_id,
                title=title,
                description=f"{title} in {rel}:{line}.",
                severity=severity,
                category=category,
                file_path=rel,
                line=line,
                snippet=line_snippet(source, line),
                remediation=remediation,
            )
        )

    if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        for match in _JS_EVAL.finditer(source):
            emit(
                match,
                "CRG-CODE-001",
                "Dynamic code evaluation in JavaScript/TypeScript",
                Severity.HIGH,
                Category.CODE,
                "Remove eval/Function constructors; parse JSON with JSON.parse and dispatch explicitly.",
            )
        for match in _JS_TLS.finditer(source):
            emit(
                match,
                "CRG-CODE-005",
                "TLS verification disabled in Node.js",
                Severity.HIGH,
                Category.CRYPTO,
                "Leave rejectUnauthorized at its default (true) and install required CA certificates.",
            )
        for match in _JS_SQL.finditer(source):
            emit(
                match,
                "CRG-CODE-004",
                "SQL query assembled with string concatenation",
                Severity.HIGH,
                Category.CODE,
                "Use parameterized queries: db.query('SELECT ... WHERE id = $1', [id]).",
            )
        for match in _JS_CHILD_SHELL.finditer(source):
            emit(
                match,
                "CRG-CODE-007",
                "Child process command built from interpolated strings",
                Severity.HIGH,
                Category.CODE,
                "Use execFile/spawn with an argument array and never interpolate untrusted input into a shell.",
            )
        for match in _INNER_HTML.finditer(source):
            emit(
                match,
                "CRG-WEB-003",
                "Assignment to innerHTML",
                Severity.MEDIUM,
                Category.WEB,
                "Prefer textContent or a sanitizing renderer so untrusted strings cannot become markup.",
            )
        for match in _DOCUMENT_WRITE.finditer(source):
            emit(
                match,
                "CRG-WEB-003",
                "Use of document.write",
                Severity.MEDIUM,
                Category.WEB,
                "Build DOM nodes with textContent/append rather than document.write.",
            )

    if suffix == ".py":
        for match in _PY_SQL_FSTRING.finditer(source):
            emit(
                match,
                "CRG-CODE-004",
                "SQL statement built with an f-string",
                Severity.HIGH,
                Category.CODE,
                "Use bound parameters: cursor.execute('SELECT ... WHERE id = ?', (record_id,))",
            )

    for match in _CORS_STAR.finditer(source):
        emit(
            match,
            "CRG-WEB-001",
            "Permissive CORS policy allowing any origin",
            Severity.HIGH,
            Category.WEB,
            "Allow-list trusted origins explicitly; never combine Access-Control-Allow-Origin: * with credentials.",
        )

    if suffix in {".py", ".yml", ".yaml", ".json", ".toml", ".env", ".ini", ".cfg"}:
        for match in _DEBUG_TRUE.finditer(source):
            emit(
                match,
                "CRG-CFG-001",
                "Debug mode enabled",
                Severity.MEDIUM,
                Category.CONFIG,
                "Disable debug in production and gate it behind an environment flag that defaults to false.",
            )

    if (
        suffix in {".py", ".js", ".ts"}
        and _APP_HINTS.search(source)
        and not any(hint in source for hint in _HEADER_HINTS)
    ):
            findings.append(
                make_finding(
                    rule_id="CRG-WEB-002",
                    title="HTTP security headers not configured",
                    description=(
                        f"Web application entry {rel} does not set common security headers "
                        "(HSTS, X-Content-Type-Options, X-Frame-Options, or CSP)."
                    ),
                    severity=Severity.MEDIUM,
                    category=Category.WEB,
                    file_path=rel,
                    line=1,
                    snippet=line_snippet(source, 1),
                    remediation=(
                        "Add middleware that sets Strict-Transport-Security, X-Content-Type-Options: nosniff, "
                        "X-Frame-Options: DENY, and a Content-Security-Policy. helmet() is the usual Express choice."
                    ),
                    confidence="medium",
                )
            )

    return findings
