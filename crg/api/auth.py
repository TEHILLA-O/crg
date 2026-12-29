"""API-key authentication for the CRG REST API."""

from __future__ import annotations

import hmac

from fastapi import Header, HTTPException, status

from crg.config import get_settings


def require_api_key(x_crg_api_key: str | None = Header(default=None, alias="X-CRG-API-Key")) -> str:
    settings = get_settings()
    expected = settings.api_key
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="CRG_API_KEY is not configured",
        )
    provided = x_crg_api_key or ""
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid or missing X-CRG-API-Key",
        )
    return provided
