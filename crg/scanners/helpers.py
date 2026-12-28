"""Shared helpers for emitting findings with source context."""

from __future__ import annotations

from crg.compliance import apply_mapping
from crg.models import Category, Finding, FrameworkMapping, Severity


def line_snippet(source: str, line: int, radius: int = 0) -> str:
    lines = source.splitlines()
    if not lines:
        return ""
    index = max(1, min(line, len(lines))) - 1
    start = max(0, index - radius)
    end = min(len(lines), index + radius + 1)
    return "\n".join(lines[start:end]).strip()[:400]


def make_finding(
    *,
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    category: Category,
    file_path: str,
    line: int = 1,
    column: int = 1,
    snippet: str = "",
    remediation: str = "",
    business_impact: str = "",
    frameworks: FrameworkMapping | None = None,
    confidence: str = "high",
    metadata: dict | None = None,
) -> Finding:
    finding = Finding(
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        category=category,
        file_path=file_path,
        line=max(1, line),
        column=max(1, column),
        snippet=snippet,
        remediation=remediation,
        business_impact=business_impact,
        frameworks=frameworks or FrameworkMapping(),
        confidence=confidence,
        metadata=metadata or {},
    )
    return apply_mapping(finding)


def offset_to_line(source: str, offset: int) -> int:
    return source.count("\n", 0, max(0, offset)) + 1
