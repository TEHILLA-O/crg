"""Schema validation for YAML/JSON defensive policy rules."""

from __future__ import annotations

import json
from typing import Any

import yaml
from pydantic import ValidationError

from crg.models import RuleDocument


class RuleValidationError(ValueError):
    """Raised when a custom rule fails schema validation."""


def parse_rule_payload(payload: Any, *, source: str = "custom") -> list[RuleDocument]:
    """Accept a single rule object or a list/`rules:` wrapper."""
    if payload is None:
        raise RuleValidationError("rule document is empty")
    if isinstance(payload, dict) and "rules" in payload and isinstance(payload["rules"], list):
        items = payload["rules"]
    elif isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = [payload]
    else:
        raise RuleValidationError("rule document must be a mapping or a list of mappings")

    documents: list[RuleDocument] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise RuleValidationError(f"rule at index {index} is not a mapping")
        data = dict(item)
        data.setdefault("source", source)
        try:
            documents.append(RuleDocument.model_validate(data))
        except ValidationError as exc:
            raise RuleValidationError(f"rule at index {index} failed validation: {exc}") from exc
        _require_matcher(documents[-1])
    return documents


def parse_rule_text(text: str, *, source: str = "custom") -> list[RuleDocument]:
    stripped = text.strip()
    if not stripped:
        raise RuleValidationError("rule document is empty")
    payload: Any
    try:
        payload = json.loads(stripped) if stripped[0] in "{[" else yaml.safe_load(stripped)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise RuleValidationError(f"could not parse rule document: {exc}") from exc
    return parse_rule_payload(payload, source=source)


def _require_matcher(rule: RuleDocument) -> None:
    if not (rule.forbidden_regex or rule.required_regex or rule.forbidden_ast):
        raise RuleValidationError(
            f"rule {rule.id} must declare forbidden_regex, required_regex, or forbidden_ast"
        )
    if not rule.globs:
        raise RuleValidationError(f"rule {rule.id} must declare at least one target glob")
