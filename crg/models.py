"""Pydantic domain models shared across scanners, API, CLI, and reports."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }[self]


class Category(str, Enum):
    SECRET = "secret"
    CODE = "code"
    CONFIG = "config"
    DEPENDENCY = "dependency"
    DOCKER = "docker"
    AUTHORIZATION = "authorization"
    BUSINESS_LOGIC = "business_logic"
    CRYPTO = "crypto"
    WEB = "web"
    POLICY = "policy"


class FrameworkMapping(BaseModel):
    """Control mappings for a finding."""

    owasp_asvs: list[str] = Field(default_factory=list)
    uk_cyber_essentials: list[str] = Field(default_factory=list)
    uk_gdpr_article_32: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """A single defensive audit finding."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    rule_id: str
    title: str
    description: str
    severity: Severity
    category: Category
    file_path: str
    line: int = 1
    column: int = 1
    snippet: str = ""
    remediation: str = ""
    business_impact: str = ""
    frameworks: FrameworkMapping = Field(default_factory=FrameworkMapping)
    confidence: str = "high"
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("file_path")
    @classmethod
    def _normalize_path(cls, value: str) -> str:
        return value.replace("\\", "/")


class RouteInfo(BaseModel):
    """A discovered HTTP route used by guard auditing and test generation."""

    framework: str
    method: str
    path: str
    handler: str
    file_path: str
    line: int
    has_auth: bool = False
    has_rbac: bool = False
    has_tenant_scope: bool = False
    has_idempotency: bool = False
    has_rate_limit: bool = False
    has_audit_log: bool = False
    is_state_changing: bool = False
    has_resource_id: bool = False
    is_sensitive_business: bool = False
    auth_evidence: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class SbomComponent(BaseModel):
    name: str
    version: str | None = None
    ecosystem: str
    pinned: bool = False
    source_file: str
    purl: str | None = None


class SbomSummary(BaseModel):
    bom_format: str = "CycloneDX"
    spec_version: str = "1.5"
    serial_number: str = Field(default_factory=lambda: f"urn:uuid:{uuid4()}")
    components: list[SbomComponent] = Field(default_factory=list)
    unpinned: list[str] = Field(default_factory=list)


class ScanSummary(BaseModel):
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    files_scanned: int = 0
    routes_discovered: int = 0
    by_category: dict[str, int] = Field(default_factory=dict)


class ScanResult(BaseModel):
    scan_id: str = Field(default_factory=lambda: uuid4().hex)
    target: str
    status: str = "completed"
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    findings: list[Finding] = Field(default_factory=list)
    routes: list[RouteInfo] = Field(default_factory=list)
    sbom: SbomSummary = Field(default_factory=SbomSummary)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    error: str | None = None

    def recompute_summary(self, files_scanned: int) -> None:
        summary = ScanSummary(files_scanned=files_scanned, routes_discovered=len(self.routes))
        for finding in self.findings:
            summary.total += 1
            setattr(summary, finding.severity.value, getattr(summary, finding.severity.value) + 1)
            summary.by_category[finding.category.value] = (
                summary.by_category.get(finding.category.value, 0) + 1
            )
        self.summary = summary


class ScanRequest(BaseModel):
    path: str | None = None
    include_guards: bool = True
    include_dependencies: bool = True
    include_custom_rules: bool = True


class RuleDocument(BaseModel):
    """User-defined or built-in defensive policy rule."""

    id: str
    title: str
    description: str = ""
    severity: Severity
    category: Category = Category.POLICY
    frameworks: FrameworkMapping = Field(default_factory=FrameworkMapping)
    globs: list[str] = Field(default_factory=lambda: ["**/*"])
    forbidden_regex: list[str] = Field(default_factory=list)
    required_regex: list[str] = Field(default_factory=list)
    forbidden_ast: list[str] = Field(default_factory=list)
    remediation: str = ""
    business_impact: str = ""
    enabled: bool = True
    source: str = "builtin"

    @field_validator("id")
    @classmethod
    def _id_format(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("rule id must not be empty")
        return cleaned
