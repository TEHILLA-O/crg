"""High-level scan orchestration used by the CLI and REST API."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from crg.guards.analyzer import audit_guards
from crg.models import Finding, ScanResult
from crg.rules.engine import apply_rules
from crg.rules.loader import load_builtin_rules
from crg.scanners.engine import scan_workspace


class ScanError(ValueError):
    """Raised when a scan target cannot be used."""


def resolve_target(path: str | Path, workspace_root: Path | None = None) -> Path:
    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise ScanError(f"scan target does not exist: {target}")
    if workspace_root is not None:
        root = workspace_root.resolve()
        try:
            target.relative_to(root)
        except ValueError as exc:
            raise ScanError(f"scan target {target} is outside workspace root {root}") from exc
    return target


def run_scan(
    path: str | Path,
    *,
    include_guards: bool = True,
    include_dependencies: bool = True,
    include_custom_rules: bool = True,
    extra_rules: list | None = None,
    workspace_root: Path | None = None,
) -> ScanResult:
    target = resolve_target(path, workspace_root=workspace_root)
    result = ScanResult(target=str(target), status="running")
    findings, sbom, files_scanned = scan_workspace(
        target, include_dependencies=include_dependencies
    )
    routes = []
    if include_guards:
        guard_findings, routes = audit_guards(target)
        findings.extend(guard_findings)
    if include_custom_rules:
        rules = load_builtin_rules()
        if extra_rules:
            rules.extend(extra_rules)
        findings.extend(apply_rules(target, rules))
    result.findings = _dedupe(findings)
    result.routes = routes
    result.sbom = sbom
    result.recompute_summary(files_scanned)
    result.status = "completed"
    result.finished_at = datetime.now(UTC)
    return result


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.file_path, finding.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))
    return unique


def exceeds_threshold(result: ScanResult, fail_on: str | None) -> bool:
    if not fail_on:
        return False
    threshold = fail_on.lower()
    ranks = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    if threshold not in ranks:
        raise ScanError(f"unknown fail-on severity: {fail_on}")
    minimum = ranks[threshold]
    return any(finding.severity.rank >= minimum for finding in result.findings)
