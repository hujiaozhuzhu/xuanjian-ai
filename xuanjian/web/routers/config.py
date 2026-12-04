"""Config router — view and update web console configuration.

Endpoints:
- ``GET /config`` — view config (key masked, switches visible)
- ``PUT /config`` — update config (toggles, not key)

Red line #9: key is always masked in responses.
Red line #8: PoC generation switch is visible and defaults to off.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from xuanjian.web.auth import mask_key, verify_auth
from xuanjian.web.events import publish

router = APIRouter(tags=["config"])


class ConfigUpdateRequest(BaseModel):
    """Config update request — only toggles, never the raw key."""

    enable_poc_gen: bool | None = None
    enable_mobile_unpack: bool | None = None
    web_port: int | None = None


@router.get("/config")
async def get_config(auth: dict = Depends(verify_auth)) -> dict[str, Any]:
    """Get current configuration. API key is always masked."""
    from xuanjian.web.app import get_settings

    settings = get_settings()
    return {
        "api_key": mask_key(settings.api_key),
        "key_set": bool(settings.api_key),
        "auth_mode": auth.get("mode", "unknown"),
        "enable_poc_gen": settings.enable_poc_gen,
        "enable_mobile_unpack": settings.enable_mobile_unpack,
        "host": settings.host,
        "port": settings.port,
        "workspace": settings.workspace,
        "version": "6.0.0",
    }


@router.put("/config")
async def update_config(
    body: ConfigUpdateRequest,
    auth: dict = Depends(verify_auth),
) -> dict[str, Any]:
    """Update configuration toggles. Cannot set the raw API key via API."""
    from xuanjian.web.app import get_settings

    settings = get_settings()
    changed: list[str] = []

    if body.enable_poc_gen is not None:
        settings.enable_poc_gen = body.enable_poc_gen
        changed.append("enable_poc_gen")
    if body.enable_mobile_unpack is not None:
        settings.enable_mobile_unpack = body.enable_mobile_unpack
        changed.append("enable_mobile_unpack")
    if body.web_port is not None:
        if not (1024 <= body.web_port <= 65535):
            raise HTTPException(status_code=422, detail="web_port must be 1024-65535")
        settings.port = body.web_port
        changed.append("port")

    # Publish config_changed event
    if changed:
        try:
            import asyncio

            asyncio.ensure_future(
                publish("config_changed", {"changed": changed})
            )
        except Exception:
            pass

    return {
        "ok": True,
        "changed": changed,
        "api_key": mask_key(settings.api_key),
        "enable_poc_gen": settings.enable_poc_gen,
        "enable_mobile_unpack": settings.enable_mobile_unpack,
        "port": settings.port,
    }
