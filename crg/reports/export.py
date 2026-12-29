"""Render Markdown, JSON, SARIF 2.1.0, and print-ready HTML reports."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime

from crg.compliance import CONTROL_CATALOGUE
from crg.models import ScanResult
from crg.scanners.dependencies import cyclonedx_document
from crg.version import __version__

SUPPORTED_FORMATS = ("markdown", "html", "sarif", "json")


def render_report(result: ScanResult, fmt: str) -> tuple[str, str]:
    """Return (body, media_type) for the requested format."""
    key = fmt.lower().strip()
    if key in {"md", "markdown"}:
        return render_markdown(result), "text/markdown; charset=utf-8"
    if key == "html":
        return render_html(result), "text/html; charset=utf-8"
    if key == "sarif":
        return render_sarif(result), "application/sarif+json"
    if key == "json":
        return render_json(result), "application/json"
    raise ValueError(f"unsupported report format: {fmt}")


def render_json(result: ScanResult) -> str:
    payload = result.model_dump(mode="json")
    payload["sbom_cyclonedx"] = cyclonedx_document(result.sbom, result.target)
    payload["control_catalogue"] = CONTROL_CATALOGUE
    return json.dumps(payload, indent=2)


def render_sarif(result: ScanResult) -> str:
    rules = {}
    sarif_results = []
    for finding in result.findings:
        rules[finding.rule_id] = {
            "id": finding.rule_id,
            "name": finding.title,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.description},
            "help": {"text": finding.remediation or finding.description},
            "defaultConfiguration": {"level": _sarif_level(finding.severity.value)},
            "properties": {
                "category": finding.category.value,
                "owasp_asvs": finding.frameworks.owasp_asvs,
                "uk_cyber_essentials": finding.frameworks.uk_cyber_essentials,
                "uk_gdpr_article_32": finding.frameworks.uk_gdpr_article_32,
            },
        }
        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "level": _sarif_level(finding.severity.value),
                "message": {"text": finding.description},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {
                                "startLine": finding.line,
                                "startColumn": finding.column,
                                "snippet": {"text": finding.snippet},
                            },
                        }
                    }
                ],
                "properties": {
                    "severity": finding.severity.value,
                    "business_impact": finding.business_impact,
                    "remediation": finding.remediation,
                },
            }
        )
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CRG",
                        "informationUri": "https://github.com/TEHILLA-O/crg",
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": result.status == "completed",
                        "endTimeUtc": (result.finished_at or datetime.now(UTC)).isoformat(),
                    }
                ],
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(document, indent=2)


def render_markdown(result: ScanResult) -> str:
    summary = result.summary
    lines = [
        "# CRG compliance report",
        "",
        f"- **Scan ID:** `{result.scan_id}`",
        f"- **Target:** `{result.target}`",
        f"- **Status:** {result.status}",
        f"- **Started:** {result.started_at.isoformat()}",
        f"- **Finished:** {result.finished_at.isoformat() if result.finished_at else 'n/a'}",
        "",
        "## Executive summary",
        "",
        f"CRG scanned **{summary.files_scanned}** files and discovered **{summary.routes_discovered}** HTTP routes.",
        f"The audit recorded **{summary.total}** findings "
        f"({summary.critical} critical, {summary.high} high, {summary.medium} medium, "
        f"{summary.low} low, {summary.info} info).",
        "",
        "Findings are mapped to OWASP ASVS, UK Cyber Essentials, and UK GDPR Article 32.",
        "",
        "## Severity breakdown",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
        f"| Critical | {summary.critical} |",
        f"| High | {summary.high} |",
        f"| Medium | {summary.medium} |",
        f"| Low | {summary.low} |",
        f"| Info | {summary.info} |",
        "",
        "## Findings",
        "",
    ]
    if not result.findings:
        lines.append("No findings were recorded.")
    for finding in result.findings:
        lines.extend(
            [
                f"### {finding.rule_id}: {finding.title}",
                "",
                f"- **Severity:** {finding.severity.value}",
                f"- **Category:** {finding.category.value}",
                f"- **Location:** `{finding.file_path}:{finding.line}`",
                f"- **OWASP ASVS:** {', '.join(finding.frameworks.owasp_asvs) or 'n/a'}",
                f"- **UK Cyber Essentials:** {', '.join(finding.frameworks.uk_cyber_essentials) or 'n/a'}",
                f"- **UK GDPR Article 32:** {', '.join(finding.frameworks.uk_gdpr_article_32) or 'n/a'}",
                "",
                finding.description,
                "",
                f"**Business impact:** {finding.business_impact}",
                "",
                f"**Remediation:** {finding.remediation}",
                "",
            ]
        )
        if finding.snippet:
            lines.extend(["```", finding.snippet, "```", ""])
    lines.extend(
        [
            "## Software bill of materials",
            "",
            f"Components: {len(result.sbom.components)}. Unpinned: {len(result.sbom.unpinned)}.",
            "",
        ]
    )
    for component in result.sbom.components:
        pin = "pinned" if component.pinned else "unpinned"
        lines.append(
            f"- `{component.ecosystem}:{component.name}` {component.version or 'unspecified'} ({pin})"
        )
    lines.append("")
    return "\n".join(lines)


def render_html(result: ScanResult) -> str:
    summary = result.summary
    rows = []
    for finding in result.findings:
        rows.append(
            "<article class='finding {sev}'>"
            "<header><span class='sev'>{sev}</span> <code>{rule}</code> {title}</header>"
            "<p class='loc'><code>{path}:{line}</code> · {category}</p>"
            "<p>{description}</p>"
            "<p><strong>Business impact.</strong> {impact}</p>"
            "<p><strong>Remediation.</strong> {remediation}</p>"
            "<p class='maps'><strong>OWASP ASVS:</strong> {asvs}<br>"
            "<strong>UK Cyber Essentials:</strong> {ce}<br>"
            "<strong>UK GDPR Art. 32:</strong> {gdpr}</p>"
            "{snippet}"
            "</article>".format(
                sev=html.escape(finding.severity.value),
                rule=html.escape(finding.rule_id),
                title=html.escape(finding.title),
                path=html.escape(finding.file_path),
                line=finding.line,
                category=html.escape(finding.category.value),
                description=html.escape(finding.description),
                impact=html.escape(finding.business_impact),
                remediation=html.escape(finding.remediation),
                asvs=html.escape(", ".join(finding.frameworks.owasp_asvs) or "n/a"),
                ce=html.escape(", ".join(finding.frameworks.uk_cyber_essentials) or "n/a"),
                gdpr=html.escape(", ".join(finding.frameworks.uk_gdpr_article_32) or "n/a"),
                snippet=(
                    f"<pre>{html.escape(finding.snippet)}</pre>" if finding.snippet else ""
                ),
            )
        )
    findings_html = "\n".join(rows) or "<p>No findings were recorded.</p>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>CRG compliance report {html.escape(result.scan_id)}</title>
  <style>
    :root {{
      --ink: #1c1c1c;
      --muted: #5c5c5c;
      --line: #d8d8d8;
      --paper: #ffffff;
      --band: #f4f4f2;
      --critical: #7a1f1f;
      --high: #8a4b08;
      --medium: #6b5a12;
      --low: #2f4f6f;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0 auto;
      max-width: 920px;
      padding: 32px 28px 64px;
      color: var(--ink);
      background: var(--paper);
      font: 15px/1.5 "Palatino Linotype", Palatino, "Times New Roman", serif;
    }}
    h1, h2 {{ font-weight: 600; letter-spacing: 0.01em; }}
    h1 {{ font-size: 28px; margin: 0 0 8px; }}
    .meta, .muted {{ color: var(--muted); }}
    .summary {{
      display: grid;
      grid-template-columns: repeat(5, 1fr);
      gap: 8px;
      margin: 24px 0;
    }}
    .summary div {{
      background: var(--band);
      border: 1px solid var(--line);
      padding: 12px;
      text-align: center;
    }}
    .summary strong {{ display: block; font-size: 22px; }}
    .finding {{
      border-top: 1px solid var(--line);
      padding: 16px 0 8px;
      page-break-inside: avoid;
    }}
    .finding header {{ font-size: 17px; }}
    .finding .sev {{
      text-transform: uppercase;
      font: 12px/1.2 ui-sans-serif, system-ui, sans-serif;
      letter-spacing: 0.06em;
      margin-right: 8px;
    }}
    .finding.critical .sev {{ color: var(--critical); }}
    .finding.high .sev {{ color: var(--high); }}
    .finding.medium .sev {{ color: var(--medium); }}
    .finding.low .sev {{ color: var(--low); }}
    pre {{
      background: var(--band);
      border: 1px solid var(--line);
      padding: 10px 12px;
      overflow: auto;
      font: 12px/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.92em; }}
    @media print {{
      body {{ max-width: none; padding: 0; }}
      .summary div {{ break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <h1>CRG compliance report</h1>
  <p class="meta">Scan {html.escape(result.scan_id)} · {html.escape(result.target)} · {html.escape(result.status)}</p>
  <p>This report maps static-analysis and authorization-guard findings to
  OWASP ASVS, UK Cyber Essentials, and UK GDPR Article 32. It is intended
  for engineering and security review.</p>
  <div class="summary">
    <div><strong>{summary.critical}</strong>Critical</div>
    <div><strong>{summary.high}</strong>High</div>
    <div><strong>{summary.medium}</strong>Medium</div>
    <div><strong>{summary.low}</strong>Low</div>
    <div><strong>{summary.total}</strong>Total</div>
  </div>
  <h2>Findings</h2>
  {findings_html}
</body>
</html>
"""


def _sarif_level(severity: str) -> str:
    return {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }.get(severity, "warning")
