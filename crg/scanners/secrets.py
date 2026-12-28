# crg: ignore-file
"""Detect hardcoded secrets and credential material in source and config."""

from __future__ import annotations

import re
from pathlib import Path

from crg.models import Category, Finding, Severity
from crg.scanners.helpers import line_snippet, make_finding, offset_to_line
from crg.scanners.walker import is_dockerfile, looks_textual, read_text, relative_to

# Patterns are assembled so this module does not match itself during a self-scan.
_AWS_ACCESS = re.compile("AKIA" + r"[0-9A-Z]{16}")
_GITHUB_PAT = re.compile("ghp" + r"_[A-Za-z0-9]{20,}")
_GITHUB_OAUTH = re.compile("gho" + r"_[A-Za-z0-9]{20,}")
_SLACK = re.compile("xox" + r"[baprs]-[A-Za-z0-9-]{10,}")
_PRIVATE_KEY = re.compile(
    "-----" + r"BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY" + "-----"
)
_GENERIC_ASSIGN = re.compile(
    r"""(?ix)
    \b(
        api[_-]?key | secret[_-]?key | secret | password | passwd |
        access[_-]?token | auth[_-]?token | private[_-]?key | client[_-]?secret
    )\b
    \s*[:=]\s*
    ['"]([^'"]{8,})['"]
    """
)
_STRIPE_LIKE = re.compile(r"""['"](sk|pk|rk)_(live|test)_[A-Za-z0-9]{8,}['"]""")
_PLACEHOLDER = re.compile(
    r"(?i)^(changeme|change-me|dummy|example|placeholder|your[_-]?|xxx+|todo|not[-_]?a[-_]?real|"
    r"fixture|sample|test[-_]?key|redacted|\*+|<.*>|\$\{.*\})$"
)

_SKIP_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
}


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if _PLACEHOLDER.match(stripped):
        return True
    return stripped.lower().startswith(("os.environ", "process.env", "${", "{{"))


def scan_secrets(path: Path, root: Path) -> list[Finding]:
    if not looks_textual(path) and not is_dockerfile(path):
        return []
    if path.name in _SKIP_NAMES:
        return []
    source = read_text(path)
    if source is None:
        return []
    rel = relative_to(path, root)
    findings: list[Finding] = []

    def add(rule_id: str, title: str, match: re.Match[str], severity: Severity, remediation: str) -> None:
        line = offset_to_line(source, match.start())
        findings.append(
            make_finding(
                rule_id=rule_id,
                title=title,
                description=f"{title} in {rel}:{line}.",
                severity=severity,
                category=Category.SECRET,
                file_path=rel,
                line=line,
                snippet=line_snippet(source, line),
                remediation=remediation,
            )
        )

    for match in _AWS_ACCESS.finditer(source):
        add(
            "CRG-SEC-003",
            "Hardcoded cloud access key identifier",
            match,
            Severity.CRITICAL,
            "Load cloud credentials from a secrets manager or environment variables; rotate any exposed key.",
        )
    for match in _GITHUB_PAT.finditer(source):
        add(
            "CRG-SEC-001",
            "Hardcoded GitHub personal access token",
            match,
            Severity.CRITICAL,
            "Revoke the token and inject credentials at runtime from a secret store.",
        )
    for match in _GITHUB_OAUTH.finditer(source):
        add(
            "CRG-SEC-001",
            "Hardcoded GitHub OAuth token",
            match,
            Severity.CRITICAL,
            "Revoke the token and inject credentials at runtime from a secret store.",
        )
    for match in _SLACK.finditer(source):
        add(
            "CRG-SEC-001",
            "Hardcoded Slack token",
            match,
            Severity.CRITICAL,
            "Revoke the token and store it outside source control.",
        )
    for match in _PRIVATE_KEY.finditer(source):
        add(
            "CRG-SEC-002",
            "Private key material committed to source",
            match,
            Severity.CRITICAL,
            "Remove the key from the repository, rotate it, and load keys from a protected filesystem or HSM.",
        )
    for match in _STRIPE_LIKE.finditer(source):
        add(
            "CRG-SEC-001",
            "Hardcoded payment-processor secret",
            match,
            Severity.CRITICAL,
            "Move payment secrets to a vault and rotate the exposed value.",
        )

    for match in _GENERIC_ASSIGN.finditer(source):
        value = match.group(2)
        if _is_placeholder(value):
            continue
        # Ignore obvious documentation sentences.
        if " " in value and len(value) < 24:
            continue
        line = offset_to_line(source, match.start())
        findings.append(
            make_finding(
                rule_id="CRG-SEC-001",
                title="Hardcoded secret or API key assignment",
                description=(
                    f"Credential-like value assigned to '{match.group(1)}' in {rel}:{line}."
                ),
                severity=Severity.HIGH,
                category=Category.SECRET,
                file_path=rel,
                line=line,
                snippet=line_snippet(source, line),
                remediation=(
                    "Read secrets from environment variables or a secret manager. "
                    "Example: api_key = os.environ['API_KEY']"
                ),
            )
        )

    return _dedupe(findings)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, int]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.file_path, finding.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique
