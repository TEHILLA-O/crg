"""Defensive regression test generator tests."""

from __future__ import annotations

from pathlib import Path

from crg.testgen.generator import generate_regression_tests


def test_generated_tests_assert_401_and_403(sample_app: Path) -> None:
    source = generate_regression_tests(sample_app)
    assert "401" in source
    assert "403" in source
    assert "unauthenticated" in source
    assert "cross_tenant" in source
    assert "exploit" not in source.lower()
    compile(source, "generated_crg_tests.py", "exec")
