"""Report exporter tests."""

from __future__ import annotations

import json
from pathlib import Path

from crg.engine import run_scan
from crg.reports.export import render_report


def test_markdown_html_sarif_json_reports(sample_app: Path) -> None:
    result = run_scan(sample_app)
    md, md_type = render_report(result, "markdown")
    assert "CRG compliance report" in md
    assert "OWASP ASVS" in md
    assert "UK Cyber Essentials" in md
    assert "UK GDPR" in md
    assert md_type.startswith("text/markdown")

    html, html_type = render_report(result, "html")
    assert "<html" in html
    assert "Business impact" in html
    assert "Remediation" in html
    assert html_type.startswith("text/html")

    sarif, sarif_type = render_report(result, "sarif")
    payload = json.loads(sarif)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["tool"]["driver"]["name"] == "CRG"
    assert payload["runs"][0]["results"]
    assert "sarif" in sarif_type

    raw, json_type = render_report(result, "json")
    data = json.loads(raw)
    assert data["scan_id"] == result.scan_id
    assert data["sbom_cyclonedx"]["bomFormat"] == "CycloneDX"
    assert json_type == "application/json"
