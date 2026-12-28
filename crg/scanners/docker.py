# crg: ignore-file
"""Dockerfile hardening checks: root user and unpinned base images."""

from __future__ import annotations

import re
from pathlib import Path

from crg.models import Category, Finding, Severity
from crg.scanners.helpers import line_snippet, make_finding
from crg.scanners.walker import is_dockerfile, read_text, relative_to

_FROM = re.compile(r"^\s*FROM\s+(\S+)", re.IGNORECASE | re.MULTILINE)
_USER = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE | re.MULTILINE)
_ADD_REMOTE = re.compile(r"^\s*ADD\s+https?://", re.IGNORECASE | re.MULTILINE)


def scan_dockerfile(path: Path, root: Path) -> list[Finding]:
    if not is_dockerfile(path):
        return []
    source = read_text(path)
    if source is None:
        return []
    rel = relative_to(path, root)
    findings: list[Finding] = []

    users = list(_USER.finditer(source))
    if not users:
        findings.append(
            make_finding(
                rule_id="CRG-DOCKER-001",
                title="Dockerfile does not drop root privileges",
                description=f"{rel} never sets a non-root USER, so the container defaults to root.",
                severity=Severity.HIGH,
                category=Category.DOCKER,
                file_path=rel,
                line=1,
                snippet=line_snippet(source, 1),
                remediation="Create an unprivileged user and add `USER appuser` before CMD/ENTRYPOINT.",
            )
        )
    else:
        last = users[-1]
        user = last.group(1).split(":")[0]
        if user in {"root", "0"}:
            line = source[: last.start()].count("\n") + 1
            findings.append(
                make_finding(
                    rule_id="CRG-DOCKER-001",
                    title="Dockerfile explicitly runs as root",
                    description=f"{rel} sets USER {user}.",
                    severity=Severity.HIGH,
                    category=Category.DOCKER,
                    file_path=rel,
                    line=line,
                    snippet=line_snippet(source, line),
                    remediation="Switch to a dedicated non-root user after installing packages.",
                )
            )

    for match in _FROM.finditer(source):
        image = match.group(1)
        if image.lower() == "scratch":
            continue
        line = source[: match.start()].count("\n") + 1
        unpinned = ":" not in image.split("/")[-1] or image.endswith(":latest")
        digest_pinned = "@sha256:" in image
        if unpinned and not digest_pinned:
            findings.append(
                make_finding(
                    rule_id="CRG-DOCKER-002",
                    title="Unpinned or latest container base image",
                    description=f"{rel} uses base image '{image}' without an immutable tag or digest.",
                    severity=Severity.MEDIUM,
                    category=Category.DOCKER,
                    file_path=rel,
                    line=line,
                    snippet=line_snippet(source, line),
                    remediation=(
                        "Pin the base image to a version tag and, for production, a digest: "
                        "FROM python:3.12.7-slim@sha256:…"
                    ),
                )
            )

    for match in _ADD_REMOTE.finditer(source):
        line = source[: match.start()].count("\n") + 1
        findings.append(
            make_finding(
                rule_id="CRG-DOCKER-003",
                title="Dockerfile ADD fetches a remote URL",
                description=f"{rel} uses ADD with a remote URL, which bypasses image layer checksums.",
                severity=Severity.LOW,
                category=Category.DOCKER,
                file_path=rel,
                line=line,
                snippet=line_snippet(source, line),
                remediation="Download artefacts in a verified build step and COPY them into the image.",
            )
        )

    return findings
