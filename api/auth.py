"""Service-to-service authentication for the OctaStrike Job Gateway."""

from __future__ import annotations

import hmac
import os

from fastapi import Header, HTTPException, status


def verify_service_token(
    x_service_token: str | None = Header(default=None, alias="X-Service-Token"),
) -> None:
    expected = os.environ.get("OCTASTRIKE_SERVICE_TOKEN", "").strip()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OCTASTRIKE_SERVICE_TOKEN is not configured on the OctaStrike gateway.",
        )
    if not x_service_token or not hmac.compare_digest(x_service_token, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing service token.",
        )
