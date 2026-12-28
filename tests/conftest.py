"""Shared pytest fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest
from crg.api.app import create_app
from crg.db import Database
from fastapi.testclient import TestClient

FIXTURES = Path(__file__).parent / "fixtures" / "sample_app"


@pytest.fixture
def sample_app() -> Path:
    return FIXTURES


@pytest.fixture
def db_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "crg.db"
    monkeypatch.setenv("CRG_DB_PATH", str(path))
    monkeypatch.setenv("CRG_API_KEY", "test-crg-key")
    return path


@pytest.fixture
def api_client(db_path: Path) -> TestClient:
    app = create_app(Database(db_path))
    return TestClient(app)


@pytest.fixture
def auth_headers() -> dict[str, str]:
    return {"X-CRG-API-Key": "test-crg-key"}
