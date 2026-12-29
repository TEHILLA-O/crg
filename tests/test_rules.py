"""Custom policy rule schema and engine tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from crg.rules.engine import apply_rules
from crg.rules.loader import load_builtin_rules, parse_rule_document, validate_rule_text
from crg.rules.schema import RuleValidationError


def test_builtin_pack_has_at_least_twenty_rules() -> None:
    rules = load_builtin_rules()
    assert len(rules) >= 20
    ids = {rule.id for rule in rules}
    assert "CRG-SEC-001" in ids
    assert "CRG-DOCKER-001" in ids
    assert "CRG-AUTH-006" in ids


def test_validate_yaml_and_json_rules() -> None:
    yaml_doc = """
id: CUSTOM-001
title: Ban pickle
severity: high
category: code
globs:
  - "**/*.py"
forbidden_ast:
  - pickle.loads
remediation: Use JSON.
"""
    rules = validate_rule_text(yaml_doc)
    assert rules[0].id == "CUSTOM-001"

    json_doc = """
    {"id": "CUSTOM-002", "title": "Ban md5", "severity": "medium",
     "globs": ["**/*.py"], "forbidden_regex": ["hashlib.md5"],
     "remediation": "Use sha256"}
    """
    rules = parse_rule_document(json_doc)
    assert rules[0].id == "CUSTOM-002"


def test_invalid_rule_rejected() -> None:
    with pytest.raises(RuleValidationError):
        validate_rule_text("id: NOPE\ntitle: missing matcher\nseverity: low\n")


def test_custom_rule_matches_fixture(sample_app: Path) -> None:
    rules = validate_rule_text(
        """
id: CUSTOM-EVAL
title: eval is forbidden
severity: high
category: code
globs: ["**/*.py"]
forbidden_ast: ["eval"]
remediation: remove eval
"""
    )
    findings = apply_rules(sample_app, rules)
    assert any(f.rule_id == "CUSTOM-EVAL" and f.file_path.endswith("app.py") for f in findings)
