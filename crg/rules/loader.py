"""Load built-in and on-disk defensive policy rules."""

from __future__ import annotations

from pathlib import Path

from crg.models import RuleDocument
from crg.rules.schema import RuleValidationError, parse_rule_text

_PACKAGE_BUILTIN = Path(__file__).resolve().parent / "builtin"
_REPO_BUILTIN = Path(__file__).resolve().parents[2] / "rules" / "builtin"


def builtin_directories() -> list[Path]:
    dirs: list[Path] = []
    for candidate in (_PACKAGE_BUILTIN, _REPO_BUILTIN):
        if candidate.is_dir() and candidate not in dirs:
            dirs.append(candidate)
    return dirs


def load_rules_from_directory(directory: Path, *, source: str) -> list[RuleDocument]:
    rules: list[RuleDocument] = []
    if not directory.is_dir():
        return rules
    for path in sorted(directory.glob("*")):
        if path.suffix.lower() not in {".yaml", ".yml", ".json"}:
            continue
        text = path.read_text(encoding="utf-8")
        loaded = parse_rule_text(text, source=source)
        rules.extend(loaded)
    return rules


def load_builtin_rules() -> list[RuleDocument]:
    seen: set[str] = set()
    rules: list[RuleDocument] = []
    for directory in builtin_directories():
        for rule in load_rules_from_directory(directory, source="builtin"):
            if rule.id in seen:
                continue
            seen.add(rule.id)
            rules.append(rule)
    return rules


def parse_rule_document(text: str, *, source: str = "custom") -> list[RuleDocument]:
    return parse_rule_text(text, source=source)


def validate_rule_text(text: str) -> list[RuleDocument]:
    return parse_rule_text(text, source="custom")


def validate_rule_file(path: Path) -> list[RuleDocument]:
    return parse_rule_text(path.read_text(encoding="utf-8"), source="custom")


__all__ = [
    "RuleValidationError",
    "builtin_directories",
    "load_builtin_rules",
    "load_rules_from_directory",
    "parse_rule_document",
    "validate_rule_file",
    "validate_rule_text",
]
