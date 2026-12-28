"""FastAPI application factory."""

from __future__ import annotations

import io
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

from crg.api.auth import require_api_key
from crg.config import get_settings
from crg.db import Database
from crg.engine import ScanError, run_scan
from crg.models import ScanResult
from crg.reports.export import SUPPORTED_FORMATS, render_report
from crg.rules.loader import load_builtin_rules, parse_rule_document
from crg.rules.schema import RuleValidationError
from crg.testgen.generator import generate_regression_tests
from crg.version import __version__


class ScanCreateRequest(BaseModel):
    path: str | None = Field(default=None, description="Local workspace path to scan")
    include_guards: bool = True
    include_dependencies: bool = True
    include_custom_rules: bool = True


class RuleCreateRequest(BaseModel):
    document: str = Field(description="YAML or JSON defensive policy rule")


def create_app(db: Database | None = None) -> FastAPI:
    settings = get_settings()
    database = db or Database(settings.db_path)
    app = FastAPI(
        title="CRG — Code Risk Guard",
        version=__version__,
        description=(
            "Defensive static analysis, authorization guard verification, "
            "and compliance reporting API."
        ),
    )
    app.state.db = database
    app.state.settings = settings

    @app.middleware("http")
    async def secure_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "crg", "version": __version__}

    @app.post("/api/v1/scans")
    async def create_scan(request: Request, _auth: str = Depends(require_api_key)) -> dict[str, Any]:
        cleanup: Path | None = None
        try:
            payload, bundle = await _parse_scan_request(request)
            if bundle is not None:
                cleanup = Path(tempfile.mkdtemp(prefix="crg-upload-"))
                target = _extract_bundle(bundle, cleanup, settings.max_upload_bytes)
            elif payload.path:
                target = Path(payload.path)
            else:
                raise HTTPException(status_code=400, detail="provide path or an uploaded source bundle")
            extra = database.list_custom_rules()
            result = run_scan(
                target,
                include_guards=payload.include_guards,
                include_dependencies=payload.include_dependencies,
                include_custom_rules=payload.include_custom_rules,
                extra_rules=extra,
                workspace_root=settings.workspace_root,
            )
            database.save_scan(result)
            return _scan_public(result)
        except ScanError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            if cleanup is not None:
                shutil.rmtree(cleanup, ignore_errors=True)

    @app.get("/api/v1/scans")
    def list_scans(
        _auth: str = Depends(require_api_key),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        return {"scans": database.list_scans(limit=limit)}

    @app.get("/api/v1/scans/{scan_id}")
    def get_scan(scan_id: str, _auth: str = Depends(require_api_key)) -> dict[str, Any]:
        result = _scan_for_owner_id(database, scan_id)
        return _scan_public(result, include_findings=True)

    @app.get("/api/v1/scans/{scan_id}/findings")
    def get_findings(
        scan_id: str,
        _auth: str = Depends(require_api_key),
        severity: str | None = None,
        category: str | None = None,
        framework: str | None = None,
    ) -> dict[str, Any]:
        _scan_for_owner_id(database, scan_id)
        findings = database.filter_findings(
            scan_id, severity=severity, category=category, framework=framework
        )
        return {"scan_id": scan_id, "count": len(findings), "findings": [f.model_dump(mode="json") for f in findings]}

    @app.get("/api/v1/scans/{scan_id}/report")
    def get_report(
        scan_id: str,
        _auth: str = Depends(require_api_key),
        format: str = Query(default="markdown"),
    ) -> Response:
        result = _scan_for_owner_id(database, scan_id)
        if format.lower() not in SUPPORTED_FORMATS and format.lower() != "md":
            raise HTTPException(status_code=400, detail=f"format must be one of {SUPPORTED_FORMATS}")
        body, media = render_report(result, format)
        return Response(content=body, media_type=media)

    @app.post("/api/v1/scans/{scan_id}/regression-tests")
    def generate_tests(scan_id: str, _auth: str = Depends(require_api_key)) -> dict[str, Any]:
        result = _scan_for_owner_id(database, scan_id)
        source = generate_regression_tests(Path(result.target), result.routes)
        return {
            "scan_id": scan_id,
            "filename": f"test_crg_authz_{scan_id[:8]}.py",
            "content": source,
        }

    @app.get("/api/v1/rules")
    def list_rules(_auth: str = Depends(require_api_key)) -> dict[str, Any]:
        builtin = load_builtin_rules()
        custom = database.list_custom_rules()
        return {
            "builtin": [rule.model_dump(mode="json") for rule in builtin],
            "custom": [rule.model_dump(mode="json") for rule in custom],
        }

    @app.post("/api/v1/rules")
    def add_rule(payload: RuleCreateRequest, _auth: str = Depends(require_api_key)) -> dict[str, Any]:
        try:
            rules = parse_rule_document(payload.document, source="custom")
        except RuleValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        for rule in rules:
            database.save_rule(rule, payload.document)
        return {"saved": [rule.id for rule in rules]}

    return app


def _scan_for_owner_id(database: Database, scan_id: str) -> ScanResult:
    """Load a scan scoped to the authenticated API-key owner_id."""
    result = database.get_scan(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return result


def _scan_public(result: ScanResult, include_findings: bool = False) -> dict[str, Any]:
    data = {
        "scan_id": result.scan_id,
        "target": result.target,
        "status": result.status,
        "started_at": result.started_at.isoformat(),
        "finished_at": result.finished_at.isoformat() if result.finished_at else None,
        "summary": result.summary.model_dump(mode="json"),
        "sbom": result.sbom.model_dump(mode="json"),
        "routes": [route.model_dump(mode="json") for route in result.routes],
    }
    if include_findings:
        data["findings"] = [finding.model_dump(mode="json") for finding in result.findings]
    return data


async def _parse_scan_request(request: Request) -> tuple[ScanCreateRequest, UploadFile | None]:
    content_type = request.headers.get("content-type", "")
    if "multipart/form-data" in content_type:
        form = await request.form()
        bundle = form.get("bundle")
        upload = bundle if bundle is not None and hasattr(bundle, "file") else None
        path_value = form.get("path")
        payload = ScanCreateRequest(path=str(path_value) if path_value else None)
        return payload, upload
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="request body must be JSON or multipart") from exc
    return ScanCreateRequest.model_validate(body or {}), None


def _extract_bundle(bundle: UploadFile, dest: Path, max_bytes: int) -> Path:
    raw = bundle.file.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise HTTPException(status_code=413, detail="uploaded bundle exceeds size limit")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            _safe_extract(archive, dest)
    except zipfile.BadZipFile as exc:
        raise HTTPException(status_code=400, detail="uploaded bundle must be a zip archive") from exc
    children = [p for p in dest.iterdir() if p.name != "__MACOSX"]
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return dest


def _safe_extract(archive: zipfile.ZipFile, dest: Path) -> None:
    dest = dest.resolve()
    for info in archive.infolist():
        target = (dest / info.filename).resolve()
        if not target.is_relative_to(dest):
            raise HTTPException(status_code=400, detail="zip archive contains an unsafe path")
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(info) as src, target.open("wb") as out:
            shutil.copyfileobj(src, out)


# Module-level app for `uvicorn crg.api.app:app`
app = create_app()
