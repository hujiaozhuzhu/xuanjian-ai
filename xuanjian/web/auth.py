"""API Key authentication for the web console.

Security rules:
- If ``Settings.api_key`` is empty: allow localhost (127.0.0.1 / ::1) without
  auth, reject remote requests with 401.
- If key is set: every request must carry ``X-XuanJian-Key`` header matching.
- Key is never returned in full — always masked (``***`` + last 4 chars).
"""
from __future__ import annotations

from typing import Any

from fastapi import Header, HTTPException, Request, status


def mask_key(key: str | None) -> str:
    """Mask an API key, showing only the last 4 characters."""
    if not key:
        return "(unset — localhost auth-free, remote requires key)"
    if len(key) <= 4:
        return "***" + key
    return "***" + key[-4:]


def is_local_host(request: Request) -> bool:
    """Check if the request originates from localhost or in-process (TestClient)."""
    client = request.client
    if client is None:
        return True  # in-process request (e.g. TestClient) — trust as local
    return client.host in ("127.0.0.1", "::1", "localhost", "testclient")


async def verify_auth(
    request: Request,
    x_xuanjian_key: str | None = Header(default=None, alias="X-XuanJian-Key"),
) -> dict[str, Any]:
    """Dependency that verifies API key authentication.

    Returns a dict with auth info. Raises 401 if unauthorized.
    """
    from xuanjian.web.app import get_settings

    settings = get_settings()
    api_key = settings.api_key

    # No key configured: localhost allowed, remote blocked
    if not api_key:
        if is_local_host(request):
            return {"authenticated": True, "mode": "local_trust", "key_set": False}
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Remote access requires an API key. Set XUANJIAN_API_KEY env var.",
            headers={"WWW-Authenticate": "X-XuanJian-Key"},
        )

    # Key configured: every request must match
    if x_xuanjian_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-XuanJian-Key header.",
            headers={"WWW-Authenticate": "X-XuanJian-Key"},
        )
    if x_xuanjian_key != api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
            headers={"WWW-Authenticate": "X-XuanJian-Key"},
        )
    return {"authenticated": True, "mode": "key", "key_set": True}


def validate_target_path(target: str, workspace: str) -> bool:
    """Validate that a target path stays within the workspace (path traversal guard).

    Red line #4: target path must not escape the workspace boundary.
    """
    if not target:
        return True
    # Reject obvious traversal patterns
    if ".." in target:
        return False
    if target.startswith("/") or target.startswith("\\"):
        # absolute paths outside workspace — reject unless within workspace
        try:
            from pathlib import Path

            ws = Path(workspace).resolve()
            tgt = Path(target).resolve()
            try:
                tgt.relative_to(ws)
                return True
            except ValueError:
                return False
        except Exception:
            return False
    return True


__all__ = ["mask_key", "is_local_host", "verify_auth", "validate_target_path"]
