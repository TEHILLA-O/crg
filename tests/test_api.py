"""REST API integration tests."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient


def test_health_is_unauthenticated(api_client: TestClient) -> None:
    response = api_client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_scans_require_api_key(api_client: TestClient, sample_app: Path) -> None:
    response = api_client.post("/api/v1/scans", json={"path": str(sample_app)})
    assert response.status_code == 401


def test_scan_findings_report_rules_and_testgen(
    api_client: TestClient, auth_headers: dict[str, str], sample_app: Path
) -> None:
    created = api_client.post(
        "/api/v1/scans", json={"path": str(sample_app)}, headers=auth_headers
    )
    assert created.status_code == 200, created.text
    scan_id = created.json()["scan_id"]
    assert created.json()["summary"]["total"] > 0

    listed = api_client.get("/api/v1/scans", headers=auth_headers)
    assert listed.status_code == 200
    assert any(item["scan_id"] == scan_id for item in listed.json()["scans"])

    detail = api_client.get(f"/api/v1/scans/{scan_id}", headers=auth_headers)
    assert detail.status_code == 200
    assert detail.json()["findings"]

    high = api_client.get(
        f"/api/v1/scans/{scan_id}/findings",
        params={"severity": "high"},
        headers=auth_headers,
    )
    assert high.status_code == 200
    assert all(item["severity"] == "high" for item in high.json()["findings"])

    authz = api_client.get(
        f"/api/v1/scans/{scan_id}/findings",
        params={"category": "authorization"},
        headers=auth_headers,
    )
    assert authz.status_code == 200
    assert authz.json()["count"] >= 1

    asvs = api_client.get(
        f"/api/v1/scans/{scan_id}/findings",
        params={"framework": "asvs"},
        headers=auth_headers,
    )
    assert asvs.status_code == 200
    assert asvs.json()["count"] >= 1

    for fmt in ("markdown", "html", "sarif", "json"):
        report = api_client.get(
            f"/api/v1/scans/{scan_id}/report",
            params={"format": fmt},
            headers=auth_headers,
        )
        assert report.status_code == 200, fmt
        assert report.text

    tests = api_client.post(
        f"/api/v1/scans/{scan_id}/regression-tests", headers=auth_headers
    )
    assert tests.status_code == 200
    assert "401" in tests.json()["content"]
    assert "403" in tests.json()["content"]

    rules = api_client.get("/api/v1/rules", headers=auth_headers)
    assert rules.status_code == 200
    assert len(rules.json()["builtin"]) >= 20

    added = api_client.post(
        "/api/v1/rules",
        headers=auth_headers,
        json={
            "document": (
                "id: CUSTOM-API-1\n"
                "title: Ban eval\n"
                "severity: high\n"
                "category: code\n"
                "globs: ['**/*.py']\n"
                "forbidden_ast: [eval]\n"
                "remediation: remove eval\n"
            )
        },
    )
    assert added.status_code == 200
    assert "CUSTOM-API-1" in added.json()["saved"]


def test_scan_uploaded_bundle(
    api_client: TestClient, auth_headers: dict[str, str], sample_app: Path
) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path in sample_app.rglob("*"):
            if path.is_file():
                archive.write(path, arcname=str(Path("sample_app") / path.relative_to(sample_app)))
    buffer.seek(0)
    response = api_client.post(
        "/api/v1/scans",
        headers=auth_headers,
        files={"bundle": ("sample.zip", buffer.getvalue(), "application/zip")},
    )
    assert response.status_code == 200, response.text
    assert response.json()["summary"]["total"] > 0
