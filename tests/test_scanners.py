"""Unit tests for static scanners."""

from __future__ import annotations

from pathlib import Path

from crg.engine import run_scan
from crg.scanners.dependencies import cyclonedx_document, scan_dependencies
from crg.scanners.docker import scan_dockerfile
from crg.scanners.python_ast import scan_python_ast
from crg.scanners.secrets import scan_secrets


def test_secret_scanner_flags_dummy_fixture_key(sample_app: Path) -> None:
    findings = scan_secrets(sample_app / "app.py", sample_app)
    assert any(f.rule_id == "CRG-SEC-001" for f in findings)


def test_python_ast_flags_eval_and_tls(sample_app: Path) -> None:
    findings = scan_python_ast(sample_app / "app.py", sample_app)
    rule_ids = {f.rule_id for f in findings}
    assert "CRG-CODE-001" in rule_ids
    assert "CRG-CODE-005" in rule_ids
    assert "CRG-CODE-004" in rule_ids


def test_dockerfile_flags_root_and_latest(sample_app: Path) -> None:
    findings = scan_dockerfile(sample_app / "Dockerfile", sample_app)
    rule_ids = {f.rule_id for f in findings}
    assert "CRG-DOCKER-001" in rule_ids
    assert "CRG-DOCKER-002" in rule_ids


def test_dependency_auditor_and_sbom(sample_app: Path) -> None:
    findings, sbom = scan_dependencies(sample_app)
    assert any(f.rule_id == "CRG-DEP-001" for f in findings)
    assert any(f.rule_id == "CRG-DEP-002" for f in findings)
    assert any(f.rule_id == "CRG-DEP-003" for f in findings)
    assert sbom.bom_format == "CycloneDX"
    assert sbom.components
    doc = cyclonedx_document(sbom, str(sample_app))
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.5"
    assert doc["components"]


def test_full_scan_finds_intentional_gaps(sample_app: Path) -> None:
    result = run_scan(sample_app)
    rule_ids = {f.rule_id for f in result.findings}
    assert "CRG-SEC-001" in rule_ids
    assert "CRG-DOCKER-001" in rule_ids
    assert "CRG-AUTH-001" in rule_ids
    assert "CRG-AUTH-002" in rule_ids
    assert result.summary.total > 0
    assert result.summary.files_scanned > 0
    assert result.sbom.components
