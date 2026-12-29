"""Inspect dependency manifests for unpinned versions and emit a CycloneDX SBOM."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from crg.models import Category, Finding, SbomComponent, SbomSummary, Severity
from crg.scanners.helpers import line_snippet, make_finding
from crg.scanners.walker import read_text, relative_to

_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)\s*(\[[^\]]+\])?\s*([=<>!~]=?[^;#\s]+)?",
)
_RISKY_PACKAGES = {
    "pycrypto": "pycrypto is unmaintained; use pycryptodome or cryptography.",
    "python-jwt": "Prefer PyJWT with explicit algorithm allow-lists.",
    "django-insecure": "Placeholder name used to flag obviously unsafe extras.",
}

_UNPINNED_SPEC = re.compile(r"^(\*|latest|x|X)$")


def scan_dependencies(root: Path) -> tuple[list[Finding], SbomSummary]:
    findings: list[Finding] = []
    components: list[SbomComponent] = []

    for req in root.rglob("requirements*.txt"):
        if _skipped(req, root):
            continue
        f, c = _scan_requirements(req, root)
        findings.extend(f)
        components.extend(c)

    for pyproject in root.rglob("pyproject.toml"):
        if _skipped(pyproject, root):
            continue
        f, c = _scan_pyproject(pyproject, root)
        findings.extend(f)
        components.extend(c)

    for package_json in root.rglob("package.json"):
        if _skipped(package_json, root):
            continue
        f, c = _scan_package_json(package_json, root)
        findings.extend(f)
        components.extend(c)

    unpinned = [f"{c.ecosystem}:{c.name}" for c in components if not c.pinned]
    sbom = SbomSummary(components=components, unpinned=unpinned)
    return findings, sbom


def cyclonedx_document(sbom: SbomSummary, target: str) -> dict:
    """Return a CycloneDX 1.5 JSON document."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": sbom.spec_version,
        "serialNumber": sbom.serial_number,
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "TEHILLA-O", "name": "CRG", "version": "1.0.0"}],
            "component": {"type": "application", "name": Path(target).name or "workspace"},
        },
        "components": [
            {
                "type": "library",
                "name": component.name,
                "version": component.version or "unspecified",
                "purl": component.purl,
                "properties": [
                    {"name": "crg:ecosystem", "value": component.ecosystem},
                    {"name": "crg:pinned", "value": str(component.pinned).lower()},
                    {"name": "crg:source", "value": component.source_file},
                ],
            }
            for component in sbom.components
        ],
    }


def _skipped(path: Path, root: Path) -> bool:
    parts = set(path.resolve().relative_to(root.resolve()).parts) if _is_relative(path, root) else set(path.parts)
    return bool(parts & {".git", "node_modules", ".venv", "venv", "__pycache__"})


def _is_relative(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _scan_requirements(path: Path, root: Path) -> tuple[list[Finding], list[SbomComponent]]:
    source = read_text(path) or ""
    rel = relative_to(path, root)
    findings: list[Finding] = []
    components: list[SbomComponent] = []
    for index, raw in enumerate(source.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "http://", "https://", "git+")):
            continue
        match = _REQ_LINE.match(line)
        if not match:
            continue
        name, _extras, spec = match.group(1), match.group(2), match.group(3)
        pinned = bool(spec and spec.startswith("=="))
        version = spec[2:] if pinned and spec else (spec or None)
        components.append(
            SbomComponent(
                name=name,
                version=version,
                ecosystem="pypi",
                pinned=pinned,
                source_file=rel,
                purl=f"pkg:pypi/{name.lower()}@{version}" if version else f"pkg:pypi/{name.lower()}",
            )
        )
        if not pinned:
            findings.append(
                make_finding(
                    rule_id="CRG-DEP-001",
                    title="Unpinned Python dependency",
                    description=f"{name} in {rel}:{index} is not pinned with '=='.",
                    severity=Severity.MEDIUM,
                    category=Category.DEPENDENCY,
                    file_path=rel,
                    line=index,
                    snippet=line_snippet(source, index),
                    remediation=f"Pin {name} to an exact version, e.g. {name}==x.y.z, and record hashes in a lockfile.",
                )
            )
        if name.lower() in _RISKY_PACKAGES:
            findings.append(
                make_finding(
                    rule_id="CRG-DEP-003",
                    title="Known risky dependency",
                    description=_RISKY_PACKAGES[name.lower()],
                    severity=Severity.HIGH,
                    category=Category.DEPENDENCY,
                    file_path=rel,
                    line=index,
                    snippet=line_snippet(source, index),
                    remediation=_RISKY_PACKAGES[name.lower()],
                )
            )
    return findings, components


def _scan_pyproject(path: Path, root: Path) -> tuple[list[Finding], list[SbomComponent]]:
    source = read_text(path) or ""
    rel = relative_to(path, root)
    findings: list[Finding] = []
    components: list[SbomComponent] = []
    try:
        data = tomllib.loads(source)
    except tomllib.TOMLDecodeError:
        return findings, components

    deps: list[str] = []
    project = data.get("project") or {}
    deps.extend(project.get("dependencies") or [])
    optional = project.get("optional-dependencies") or {}
    for extra in optional.values():
        deps.extend(extra)
    poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    for name, spec in poetry.items():
        if name.lower() == "python":
            continue
        deps.append(_poetry_dep(name, spec))

    for dep in deps:
        parsed = _parse_pep508(dep)
        if parsed is None:
            continue
        name, spec = parsed
        pinned = bool(spec and spec.startswith("=="))
        version = spec[2:] if pinned and spec else spec
        components.append(
            SbomComponent(
                name=name,
                version=version,
                ecosystem="pypi",
                pinned=pinned,
                source_file=rel,
                purl=f"pkg:pypi/{name.lower()}@{version}" if version else f"pkg:pypi/{name.lower()}",
            )
        )
        if not pinned:
            line = _line_of(source, name)
            findings.append(
                make_finding(
                    rule_id="CRG-DEP-001",
                    title="Unpinned Python dependency",
                    description=f"{name} in {rel} is not pinned with '=='.",
                    severity=Severity.MEDIUM,
                    category=Category.DEPENDENCY,
                    file_path=rel,
                    line=line,
                    snippet=line_snippet(source, line),
                    remediation=f"Pin {name} to an exact version in pyproject.toml or a lockfile used by CI.",
                )
            )
    return findings, components


def _scan_package_json(path: Path, root: Path) -> tuple[list[Finding], list[SbomComponent]]:
    source = read_text(path) or ""
    rel = relative_to(path, root)
    findings: list[Finding] = []
    components: list[SbomComponent] = []
    try:
        data = json.loads(source)
    except json.JSONDecodeError:
        return findings, components
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        block = data.get(section) or {}
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            spec_str = str(spec)
            pinned = bool(re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.]+)?", spec_str))
            components.append(
                SbomComponent(
                    name=name,
                    version=spec_str,
                    ecosystem="npm",
                    pinned=pinned,
                    source_file=rel,
                    purl=f"pkg:npm/{name}@{spec_str}",
                )
            )
            if not pinned or _UNPINNED_SPEC.match(spec_str):
                line = _line_of(source, f'"{name}"')
                findings.append(
                    make_finding(
                        rule_id="CRG-DEP-002",
                        title="Unpinned npm dependency",
                        description=f"{name}@{spec_str} in {rel} is not pinned to an exact version.",
                        severity=Severity.MEDIUM,
                        category=Category.DEPENDENCY,
                        file_path=rel,
                        line=line,
                        snippet=line_snippet(source, line),
                        remediation=f"Pin {name} to an exact version and commit package-lock.json.",
                    )
                )
    return findings, components


def _poetry_dep(name: str, spec: object) -> str:
    if not isinstance(spec, str):
        return name
    if spec[:1] in "=<>!~":
        return f"{name}{spec}"
    if spec[:1].isdigit():
        return f"{name}=={spec}"
    return name


def _parse_pep508(dep: str) -> tuple[str, str | None] | None:
    text = dep.strip()
    if not text or text.startswith("#"):
        return None
    match = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]+\])?\s*(.*)$", text)
    if not match:
        return None
    spec = match.group(2).strip() or None
    if spec:
        spec = spec.split(";", 1)[0].strip()
    return match.group(1), spec


def _line_of(source: str, needle: str) -> int:
    for index, line in enumerate(source.splitlines(), start=1):
        if needle in line:
            return index
    return 1
