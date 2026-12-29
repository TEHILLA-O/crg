"""Orchestrate file-level static scanners for a workspace."""

from __future__ import annotations

from pathlib import Path

from crg.models import Finding, SbomSummary
from crg.scanners.dependencies import scan_dependencies
from crg.scanners.docker import scan_dockerfile
from crg.scanners.patterns import scan_patterns
from crg.scanners.python_ast import scan_python_ast
from crg.scanners.secrets import scan_secrets
from crg.scanners.walker import (
    file_is_ignored,
    is_dockerfile,
    iter_files,
    line_is_ignored,
    looks_textual,
    read_text,
    relative_to,
)


def scan_workspace(
    root: Path,
    *,
    include_dependencies: bool = True,
) -> tuple[list[Finding], SbomSummary, int]:
    """Scan *root* and return findings, SBOM, and files scanned."""
    root = root.resolve()
    findings: list[Finding] = []
    files_scanned = 0

    targets = [root] if root.is_file() else list(iter_files(root))
    scan_root = root if root.is_dir() else root.parent

    for path in targets:
        if not looks_textual(path) and not is_dockerfile(path):
            continue
        source = read_text(path)
        if source is not None and file_is_ignored(source):
            continue
        files_scanned += 1
        findings.extend(scan_secrets(path, scan_root))
        if path.suffix.lower() == ".py":
            findings.extend(scan_python_ast(path, scan_root))
        findings.extend(scan_patterns(path, scan_root))
        if is_dockerfile(path):
            findings.extend(scan_dockerfile(path, scan_root))

    sbom = SbomSummary()
    if include_dependencies and root.is_dir():
        dep_findings, sbom = scan_dependencies(root)
        findings.extend(dep_findings)
    elif include_dependencies and root.is_file():
        dep_findings, sbom = scan_dependencies(root.parent)
        findings.extend(dep_findings)

    filtered = [
        finding
        for finding in _dedupe(findings)
        if not _finding_ignored(finding, scan_root)
    ]
    return filtered, sbom, files_scanned


def _finding_ignored(finding: Finding, scan_root: Path) -> bool:
    path = scan_root / finding.file_path
    source = read_text(path)
    if source is None:
        return False
    return file_is_ignored(source) or line_is_ignored(source, finding.line)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.file_path, finding.line, finding.title)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    unique.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))
    return unique


# Re-export for callers that want relative paths without importing walker.
__all__ = ["relative_to", "scan_workspace"]
