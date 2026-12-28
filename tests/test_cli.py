"""CLI tests including CI fail-on exit codes."""

from __future__ import annotations

from pathlib import Path

from crg.cli import app
from typer.testing import CliRunner

runner = CliRunner()


def test_cli_scan_and_fail_on_high(sample_app: Path, db_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(sample_app), "--fail-on", "high"])
    assert result.exit_code == 1
    assert "Findings:" in result.stdout or "CRG scan" in result.stdout


def test_cli_rules_list_and_validate(db_path: Path) -> None:
    listed = runner.invoke(app, ["rules", "list"])
    assert listed.exit_code == 0
    assert "CRG-SEC-001" in listed.stdout
    validated = runner.invoke(app, ["rules", "validate"])
    assert validated.exit_code == 0
    assert "valid" in validated.stdout


def test_cli_report_and_testgen(sample_app: Path, db_path: Path, tmp_path: Path) -> None:
    scan = runner.invoke(app, ["scan", str(sample_app)])
    assert scan.exit_code == 0
    # Recover scan id from the database via a second report listing isn't available;
    # parse the table title "CRG scan <id>".
    scan_id = None
    for line in scan.stdout.splitlines():
        if line.startswith("scan_id:"):
            scan_id = line.split(":", 1)[1].strip()
            break
    assert scan_id
    report = runner.invoke(app, ["report", scan_id, "--format", "sarif"])
    assert report.exit_code == 0
    assert "2.1.0" in report.stdout
    out = tmp_path / "test_authz.py"
    generated = runner.invoke(app, ["testgen", str(sample_app), "--output", str(out)])
    assert generated.exit_code == 0
    assert out.exists()
    assert "401" in out.read_text(encoding="utf-8")
