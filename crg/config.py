"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Process-wide CRG settings."""

    model_config = SettingsConfigDict(env_prefix="CRG_", extra="ignore")

    api_key: str = Field(
        default="crg-dev-key-change-me",
        description="Shared secret expected in the X-CRG-API-Key header.",
    )
    db_path: Path = Field(default=Path(".crg/crg.db"))
    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8080)
    max_upload_bytes: int = Field(default=25 * 1024 * 1024)
    scan_timeout_seconds: int = Field(default=120)
    workspace_root: Path | None = Field(
        default=None,
        description="Optional root that scan paths must stay inside.",
    )


def get_settings() -> Settings:
    """Return a fresh Settings instance (env is re-read)."""
    return Settings()
