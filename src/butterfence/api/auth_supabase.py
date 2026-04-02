"""
Supabase JWT authentication dependency for FastAPI.

All new cloud endpoints (IaC scan, IAM review, graph, settings)
use this instead of the existing BUTTERFENCE_API_KEY middleware.
Existing endpoints (/intercept, /redteam/*, /threats, etc.) are
NOT changed — they keep using require_api_key.
"""

from __future__ import annotations

import os
from functools import lru_cache

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)


@lru_cache(maxsize=1)
def _get_supabase_client():
    """Lazily create the Supabase admin client (cached singleton)."""
    supabase_url = os.environ.get("SUPABASE_URL", "")
    service_role_key = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")

    if not supabase_url or not service_role_key:
        raise RuntimeError(
            "SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set "
            "for JWT verification. Set IAM_MOCK=1 to skip for local dev."
        )

    from supabase import create_client  # type: ignore
    return create_client(supabase_url, service_role_key)


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(_bearer),
) -> dict:
    """
    FastAPI dependency — verifies a Supabase access token.

    Returns a dict: {"id": "<uuid>", "email": "<email>"}

    Raises HTTP 401 on invalid / expired token.

    Usage in a route::

        @router.post("/api/iac/scan")
        async def iac_scan(..., user: dict = Depends(get_current_user)):
            user_id = user["id"]
    """
    # ── Master Dev Bypass (added for testing) ───────────────
    if os.environ.get("DEV_BYPASS_AUTH") == "1":
        return {"id": "7494b9fb-ff54-44ed-954d-a6ec0e3588df", "email": "mock-dev@butterfence.local"}

    token = credentials.credentials if credentials else ""

    # ── Dev bypass: if Supabase env vars are absent, allow a mock user ──────
    # Set SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY to disable this bypass.
    supabase_url = os.environ.get("SUPABASE_URL", "")
    if not supabase_url:
        # Running locally without Supabase — return a fixed dev user.
        # Remove this branch before production deployment.
        if token == os.environ.get("BUTTERFENCE_API_KEY", ""):
            return {"id": "00000000-0000-0000-0000-000000000000", "email": "dev@local"}
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="SUPABASE_URL not configured and token is not the dev API key.",
        )

    # ── Production path: verify via Supabase service role ───────────────────
    try:
        client = _get_supabase_client()
        response = client.auth.get_user(token)
        user = response.user
        if user is None:
            raise ValueError("No user in response")
        return {"id": str(user.id), "email": str(user.email)}
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired Supabase token: {exc}",
        ) from exc
