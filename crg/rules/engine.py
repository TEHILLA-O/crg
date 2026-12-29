# crg: ignore-file
"""Apply YAML/JSON defensive policy rules to a workspace."""

from __future__ import annotations

import ast
import fnmatch
import re
from pathlib import Path

from crg.compliance import apply_mapping
from crg.models import Finding, RuleDocument
from crg.scanners.helpers import line_snippet, make_finding, offset_to_line
from crg.scanners.walker import (
    file_is_ignored,
    is_dockerfile,
    iter_files,
    line_is_ignored,
    looks_textual,
    read_text,
    relative_to,
)

_RULE_FILE_MARKERS = ("/rules/builtin/", "/crg/rules/")


def apply_rules(root: Path, rules: list[RuleDocument]) -> list[Finding]:
    root = root.resolve()
    scan_root = root if root.is_dir() else root.parent
    files = [root] if root.is_file() else list(iter_files(root))
    findings: list[Finding] = []
    enabled = [rule for rule in rules if rule.enabled]
    for path in files:
        if not looks_textual(path) and not is_dockerfile(path):
            continue
        rel = relative_to(path, scan_root)
        if _is_rule_definition(rel):
            continue
        source = read_text(path)
        if source is None or file_is_ignored(source):
            continue
        for rule in enabled:
            if not _matches_glob(rel, path.name, rule.globs):
                continue
            for finding in _apply_rule(rule, rel, source, path):
                if not line_is_ignored(source, finding.line):
                    findings.append(finding)
    return findings


def _is_rule_definition(rel: str) -> bool:
    posix = "/" + rel.replace("\\", "/")
    return any(marker in posix for marker in _RULE_FILE_MARKERS) or rel.startswith("rules/")


def _matches_glob(rel: str, name: str, globs: list[str]) -> bool:
    for pattern in globs:
        if pattern in {"**/*", "*", "**"}:
            return True
        if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(name, pattern):
            return True
        # Allow **/Dockerfile to match a root Dockerfile
        name_matches = Path(pattern).name == name or fnmatch.fnmatch(name, Path(pattern).name)
        if name_matches and (pattern.startswith("**/") or "/" not in pattern):
            return True
        if pattern.endswith("Dockerfile") and name.lower().startswith("dockerfile"):
            return True
    return False


def _apply_rule(rule: RuleDocument, rel: str, source: str, path: Path) -> list[Finding]:
    findings: list[Finding] = []
    for pattern in rule.forbidden_regex:
        try:
            compiled = re.compile(pattern, re.MULTILINE)
        except re.error:
            continue
        for match in compiled.finditer(source):
            line = offset_to_line(source, match.start())
            findings.append(_finding(rule, rel, source, line, f"Forbidden pattern matched: {pattern}"))

    if rule.required_regex:
        missing = []
        for pattern in rule.required_regex:
            try:
                compiled = re.compile(pattern, re.MULTILINE)
            except re.error:
                continue
            if not compiled.search(source):
                missing.append(pattern)
        if missing and rule.required_regex:
            findings.append(
                _finding(
                    rule,
                    rel,
                    source,
                    1,
                    "Required pattern(s) not found: " + ", ".join(missing),
                )
            )

    if rule.forbidden_ast and path.suffix.lower() == ".py":
        findings.extend(_ast_findings(rule, rel, source))
    return findings


def _ast_findings(rule: RuleDocument, rel: str, source: str) -> list[Finding]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    wanted = set(rule.forbidden_ast)
    findings: list[Finding] = []
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Call):
            names.append(_qual(node.func) or "")
            if isinstance(node.func, ast.Name):
                names.append(node.func.id)
            if isinstance(node.func, ast.Attribute):
                names.append(node.func.attr)
        for name in names:
            if name in wanted:
                line = getattr(node, "lineno", 1)
                findings.append(
                    _finding(rule, rel, source, line, f"Forbidden AST call matched: {name}")
                )
                break
    return findings


def _qual(func: ast.AST) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        base = _qual(func.value)
        return f"{base}.{func.attr}" if base else func.attr
    return None


def _finding(rule: RuleDocument, rel: str, source: str, line: int, detail: str) -> Finding:
    finding = make_finding(
        rule_id=rule.id,
        title=rule.title,
        description=rule.description or detail,
        severity=rule.severity,
        category=rule.category,
        file_path=rel,
        line=line,
        snippet=line_snippet(source, line),
        remediation=rule.remediation,
        business_impact=rule.business_impact,
        frameworks=rule.frameworks,
        metadata={"detail": detail, "source": rule.source},
    )
    return apply_mapping(finding)
