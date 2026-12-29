# crg: ignore-file
"""AST-aware Python static analysis. Parses source; never executes it."""

from __future__ import annotations

import ast
from pathlib import Path

from crg.models import Category, Finding, Severity
from crg.scanners.helpers import line_snippet, make_finding
from crg.scanners.walker import read_text, relative_to

_UNSAFE_CALLS = {
    "eval": (
        "CRG-CODE-001",
        "Use of eval() on potentially untrusted input",
        Severity.HIGH,
        "Replace eval with a safe parser (ast.literal_eval, json.loads) or an explicit dispatch table.",
    ),
    "exec": (
        "CRG-CODE-001",
        "Use of exec() on potentially untrusted input",
        Severity.HIGH,
        "Remove dynamic code execution; call known functions through an allow-list.",
    ),
}

_DESERIALIZE = {
    ("pickle", "loads"): "pickle.loads",
    ("pickle", "load"): "pickle.load",
    ("cPickle", "loads"): "cPickle.loads",
    ("marshal", "loads"): "marshal.loads",
    ("shelve", "open"): "shelve.open",
    ("yaml", "load"): "yaml.load",
    ("yaml", "unsafe_load"): "yaml.unsafe_load",
}

_WEAK_HASHES = {"md5", "sha1", "MD5", "SHA1"}
_WEAK_CIPHERS = {"DES", "ARC4", "RC4", "Blowfish"}


class _Visitor(ast.NodeVisitor):
    def __init__(self, source: str, rel: str) -> None:
        self.source = source
        self.rel = rel
        self.findings: list[Finding] = []

    def _add(
        self,
        node: ast.AST,
        rule_id: str,
        title: str,
        severity: Severity,
        category: Category,
        remediation: str,
        description: str | None = None,
    ) -> None:
        line = getattr(node, "lineno", 1)
        self.findings.append(
            make_finding(
                rule_id=rule_id,
                title=title,
                description=description or f"{title} in {self.rel}:{line}.",
                severity=severity,
                category=category,
                file_path=self.rel,
                line=line,
                column=getattr(node, "col_offset", 0) + 1,
                snippet=line_snippet(self.source, line),
                remediation=remediation,
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node.func)
        if name in _UNSAFE_CALLS:
            rule_id, title, severity, remediation = _UNSAFE_CALLS[name]
            self._add(node, rule_id, title, severity, Category.CODE, remediation)

        qual = _qual_name(node.func)
        if qual in {f"{mod}.{attr}" for (mod, attr) in _DESERIALIZE}:
            if qual == "yaml.load" and _yaml_load_is_safe(node):
                pass
            else:
                self._add(
                    node,
                    "CRG-CODE-002",
                    f"Insecure deserialization via {qual}",
                    Severity.HIGH,
                    Category.CODE,
                    "Use yaml.safe_load, or a schema-validated JSON parser. Never unpickle untrusted bytes.",
                )

        if qual in {"hashlib.md5", "hashlib.sha1"} or (
            isinstance(node.func, ast.Attribute) and node.func.attr in _WEAK_HASHES
        ):
            self._add(
                node,
                "CRG-CODE-006",
                "Weak hash algorithm (MD5/SHA-1)",
                Severity.MEDIUM,
                Category.CRYPTO,
                "Use SHA-256 or SHA-3 for integrity, and a password hash such as Argon2 or bcrypt for credentials.",
            )

        if qual in {"ssl._create_unverified_context", "ssl._create_stdlib_context"}:
            self._add(
                node,
                "CRG-CODE-005",
                "TLS certificate verification disabled",
                Severity.HIGH,
                Category.CRYPTO,
                "Use ssl.create_default_context() and leave certificate verification enabled.",
            )

        for keyword in node.keywords:
            if keyword.arg == "verify" and _is_false(keyword.value):
                self._add(
                    node,
                    "CRG-CODE-005",
                    "HTTP client called with TLS verification disabled",
                    Severity.HIGH,
                    Category.CRYPTO,
                    "Remove verify=False and trust the platform CA bundle (or a pinned corporate CA).",
                )
            if keyword.arg == "shell" and _is_true(keyword.value):
                self._add(
                    node,
                    "CRG-CODE-007",
                    "subprocess invoked with shell=True",
                    Severity.HIGH,
                    Category.CODE,
                    "Pass an argument list and keep shell=False so metacharacters are not interpreted.",
                )

        if (
            name in {"execute", "executemany", "executescript"}
            and node.args
            and _looks_like_dynamic_sql(node.args[0])
        ):
                self._add(
                    node,
                    "CRG-CODE-004",
                    "SQL statement built with string concatenation or interpolation",
                    Severity.HIGH,
                    Category.CODE,
                    "Use bound parameters: cursor.execute('SELECT ... WHERE id = ?', (record_id,))",
                )

        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in _WEAK_CIPHERS:
            self._add(
                node,
                "CRG-CODE-006",
                f"Weak cipher primitive {node.attr}",
                Severity.HIGH,
                Category.CRYPTO,
                "Use AES-GCM or ChaCha20-Poly1305 from a maintained cryptography library.",
            )
        self.generic_visit(node)


def _call_name(func: ast.AST) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _qual_name(func: ast.AST) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        base = _qual_name(func.value)
        if base:
            return f"{base}.{func.attr}"
        return func.attr
    return None


def _is_false(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_true(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _yaml_load_is_safe(node: ast.Call) -> bool:
    for keyword in node.keywords:
        if keyword.arg == "Loader":
            text = ast.dump(keyword.value)
            if "SafeLoader" in text or "CSafeLoader" in text or "BaseLoader" in text:
                return True
    return False


def _looks_like_dynamic_sql(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return _contains_sql_verb(node)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _contains_sql_verb(node)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _contains_sql_verb(node.func.value)
    return False


def _contains_sql_verb(node: ast.AST) -> bool:
    text = ast.dump(node).upper()
    return any(verb in text for verb in ("SELECT", "INSERT", "UPDATE", "DELETE", "DROP"))


def scan_python_ast(path: Path, root: Path) -> list[Finding]:
    source = read_text(path)
    if source is None:
        return []
    rel = relative_to(path, root)
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError:
        return []
    visitor = _Visitor(source, rel)
    visitor.visit(tree)
    return visitor.findings
