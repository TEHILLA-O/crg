"""SQLite persistence for scans, findings, and custom defensive rules."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from crg.models import Finding, RuleDocument, ScanResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    result_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS custom_rules (
    rule_id TEXT PRIMARY KEY,
    document_json TEXT NOT NULL,
    raw_source TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class Database:
    """Thin SQLite wrapper. Connections are short-lived and process-safe enough for a local API."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA)

    def save_scan(self, result: ScanResult) -> None:
        payload = result.model_dump(mode="json")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans
                    (scan_id, target, status, started_at, finished_at, result_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    result.target,
                    result.status,
                    result.started_at.isoformat(),
                    result.finished_at.isoformat() if result.finished_at else None,
                    json.dumps(payload),
                ),
            )

    def get_scan(self, scan_id: str) -> ScanResult | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT result_json FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        if row is None:
            return None
        return ScanResult.model_validate(json.loads(row["result_json"]))

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, target, status, started_at, finished_at, result_json
                FROM scans
                ORDER BY started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            result = json.loads(row["result_json"])
            items.append(
                {
                    "scan_id": row["scan_id"],
                    "target": row["target"],
                    "status": row["status"],
                    "started_at": row["started_at"],
                    "finished_at": row["finished_at"],
                    "summary": result.get("summary", {}),
                }
            )
        return items

    def filter_findings(
        self,
        scan_id: str,
        severity: str | None = None,
        category: str | None = None,
        framework: str | None = None,
    ) -> list[Finding]:
        scan = self.get_scan(scan_id)
        if scan is None:
            return []
        findings = scan.findings
        if severity:
            findings = [f for f in findings if f.severity.value == severity.lower()]
        if category:
            findings = [f for f in findings if f.category.value == category.lower()]
        if framework:
            key = framework.lower().replace("-", "_").replace(" ", "_")
            filtered: list[Finding] = []
            for finding in findings:
                mapping = finding.frameworks
                haystacks = [
                    *mapping.owasp_asvs,
                    *mapping.uk_cyber_essentials,
                    *mapping.uk_gdpr_article_32,
                ]
                blob = " ".join(haystacks).lower()
                aliases = {
                    "asvs": mapping.owasp_asvs,
                    "owasp": mapping.owasp_asvs,
                    "owasp_asvs": mapping.owasp_asvs,
                    "cyber_essentials": mapping.uk_cyber_essentials,
                    "uk_cyber_essentials": mapping.uk_cyber_essentials,
                    "gdpr": mapping.uk_gdpr_article_32,
                    "uk_gdpr": mapping.uk_gdpr_article_32,
                    "article_32": mapping.uk_gdpr_article_32,
                }
                if aliases.get(key) or key in blob or any(key in item.lower() for item in haystacks):
                    filtered.append(finding)
            findings = filtered
        return findings

    def save_rule(self, rule: RuleDocument, raw_source: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO custom_rules (rule_id, document_json, raw_source, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    rule.id,
                    rule.model_dump_json(),
                    raw_source,
                    datetime.now(UTC).isoformat(),
                ),
            )

    def list_custom_rules(self) -> list[RuleDocument]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT document_json FROM custom_rules ORDER BY rule_id"
            ).fetchall()
        return [RuleDocument.model_validate(json.loads(row["document_json"])) for row in rows]

    def get_custom_rule(self, rule_id: str) -> RuleDocument | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT document_json FROM custom_rules WHERE rule_id = ?", (rule_id,)
            ).fetchone()
        if row is None:
            return None
        return RuleDocument.model_validate(json.loads(row["document_json"]))
