"""Typer command-line interface for CRG."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from crg.config import get_settings
from crg.db import Database
from crg.engine import ScanError, exceeds_threshold, run_scan
from crg.reports.export import render_report
from crg.rules.loader import load_builtin_rules, validate_rule_file, validate_rule_text
from crg.rules.schema import RuleValidationError
from crg.testgen.generator import write_regression_tests

app = typer.Typer(
    name="crg",
    help="Code Risk Guard — defensive static auditing and compliance reporting.",
    no_args_is_help=True,
)
rules_app = typer.Typer(help="List and validate defensive policy rules.")
app.add_typer(rules_app, name="rules")
console = Console()


def _db() -> Database:
    return Database(get_settings().db_path)


@app.command()
def scan(
    path: Path = typer.Argument(..., exists=True, readable=True, help="Workspace path to scan"),
    fail_on: str | None = typer.Option(
        None, "--fail-on", help="Exit 1 if any finding is at or above this severity (high|critical|...)."
    ),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write JSON result to this file"),
    no_guards: bool = typer.Option(False, "--no-guards", help="Skip authorization guard auditing"),
    no_deps: bool = typer.Option(False, "--no-deps", help="Skip dependency auditing"),
) -> None:
    """Scan a local workspace and persist the result."""
    try:
        result = run_scan(path, include_guards=not no_guards, include_dependencies=not no_deps)
    except ScanError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    _db().save_scan(result)
    table = Table(title=f"CRG scan {result.scan_id}")
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    for name in ("critical", "high", "medium", "low", "info"):
        table.add_row(name, str(getattr(result.summary, name)))
    console.print(table)
    console.print(f"scan_id: {result.scan_id}")
    console.print(f"Target: {result.target}")
    console.print(f"Findings: {result.summary.total}  Routes: {result.summary.routes_discovered}")
    if output:
        output.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    if fail_on:
        try:
            if exceeds_threshold(result, fail_on):
                console.print(f"[red]Failing CI gate: findings at or above {fail_on}[/red]")
                raise typer.Exit(code=1)
        except ScanError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=2) from exc


@app.command()
def report(
    scan_id: str = typer.Argument(..., help="Scan identifier returned by `crg scan`"),
    format: str = typer.Option("markdown", "--format", "-f", help="markdown|html|sarif|json"),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Render a stored scan as Markdown, HTML, SARIF, or JSON."""
    result = _db().get_scan(scan_id)
    if result is None:
        console.print(f"[red]scan not found: {scan_id}[/red]")
        raise typer.Exit(code=2)
    try:
        body, _media = render_report(result, format)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2) from exc
    if output:
        output.write_text(body, encoding="utf-8")
        console.print(f"Wrote {output}")
    else:
        console.print(body)


@rules_app.command("list")
def rules_list() -> None:
    """List built-in and stored custom defensive rules."""
    builtin = load_builtin_rules()
    custom = _db().list_custom_rules()
    table = Table(title="CRG defensive rules")
    table.add_column("ID")
    table.add_column("Severity")
    table.add_column("Source")
    table.add_column("Title")
    for rule in [*builtin, *custom]:
        table.add_row(rule.id, rule.severity.value, rule.source, rule.title)
    console.print(table)
    console.print(f"{len(builtin)} built-in, {len(custom)} custom")


@rules_app.command("validate")
def rules_validate(
    path: Path | None = typer.Argument(None, help="YAML or JSON rule file"),
    text: str | None = typer.Option(None, "--text", help="Inline YAML/JSON rule document"),
) -> None:
    """Validate a custom rule document against the CRG schema."""
    try:
        if text:
            rules = validate_rule_text(text)
        elif path:
            rules = validate_rule_file(path)
        else:
            # Validate the built-in pack.
            rules = load_builtin_rules()
            if len(rules) < 20:
                raise RuleValidationError("built-in pack must contain at least 20 rules")
        console.print(f"[green]valid[/green] — {len(rules)} rule(s)")
        for rule in rules:
            console.print(f"  {rule.id} ({rule.severity.value})")
    except (RuleValidationError, OSError) as exc:
        console.print(f"[red]invalid: {exc}[/red]")
        raise typer.Exit(code=1) from exc


@app.command()
def testgen(
    path: Path = typer.Argument(..., exists=True, readable=True),
    output: Path = typer.Option(
        Path("generated_security_tests/test_crg_authz.py"),
        "--output",
        "-o",
    ),
) -> None:
    """Generate defensive pytest authorization regression tests for discovered routes."""
    written = write_regression_tests(path, output)
    console.print(f"Wrote defensive regression tests to {written}")


@app.command()
def serve(
    host: str | None = typer.Option(None, help="Bind address"),
    port: int | None = typer.Option(None, help="Bind port"),
) -> None:
    """Start the authenticated CRG REST API."""
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "crg.api.app:app",
        host=host or settings.host,
        port=port or settings.port,
        reload=False,
    )


@app.command("sbom")
def sbom_cmd(
    scan_id: str = typer.Argument(...),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Export the CycloneDX SBOM summary for a stored scan."""
    from crg.scanners.dependencies import cyclonedx_document

    result = _db().get_scan(scan_id)
    if result is None:
        console.print(f"[red]scan not found: {scan_id}[/red]")
        raise typer.Exit(code=2)
    body = json.dumps(cyclonedx_document(result.sbom, result.target), indent=2)
    if output:
        output.write_text(body, encoding="utf-8")
    else:
        console.print(body)


if __name__ == "__main__":
    app()
