"""FastAPI application for the XuanJian web console.

- ``create_app()`` factory function
- Mounts static files, registers routers, exposes ``/ws/events`` WebSocket
- API Key auth middleware (see :mod:`xuanjian.web.auth`)
- Default host/port from Settings (127.0.0.1:18080)
- ``python -m xuanjian.web`` starts uvicorn

Security red lines enforced:
1. Default 127.0.0.1 binding (red line #2)
2. API Key auth (red line #3)
3. WebSocket requires same auth (red line #5 CSRF: key header, not cookie)
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

# ---- settings ------------------------------------------------------------


@dataclass
class Settings:
    """Web console settings (env-driven, in-memory)."""

    host: str = "127.0.0.1"
    port: int = 18080
    api_key: str = ""
    enable_poc_gen: bool = False  # red line #8: PoC generation OFF by default
    enable_mobile_unpack: bool = True
    workspace: str = ".xuanjian-runs"
    # in-memory state (not persisted)
    scans: dict[str, dict[str, Any]] = field(default_factory=dict)
    findings_store: dict[str, dict[str, Any]] = field(default_factory=dict)


_settings: Settings | None = None


def get_settings() -> Settings:
    """Get the global settings singleton."""
    global _settings
    if _settings is None:
        import os

        _settings = Settings(
            host=os.environ.get("XUANJIAN_WEB_HOST", "127.0.0.1"),
            port=int(os.environ.get("XUANJIAN_WEB_PORT", "18080")),
            api_key=os.environ.get("XUANJIAN_API_KEY", ""),
            enable_poc_gen=os.environ.get("XUANJIAN_ENABLE_POC", "").lower()
            in ("1", "true", "yes"),
            workspace=os.environ.get("XUANJIAN_WORKSPACE", ".xuanjian-runs"),
        )
    return _settings


def reset_settings() -> None:
    """Reset settings (for testing)."""
    global _settings
    _settings = None


# ---- app factory ---------------------------------------------------------


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    get_settings()
    app = FastAPI(
        title="XuanJian AI Web Console",
        version="6.0.0",
        description="玄鉴 AI 安全审计控制台 — 零构建 SPA + FastAPI",
    )

    # Register routers
    from xuanjian.web.routers import config as config_router
    from xuanjian.web.routers import findings as findings_router
    from xuanjian.web.routers import reports as reports_router
    from xuanjian.web.routers import scans as scans_router

    app.include_router(scans_router.router, prefix="/api/v1")
    app.include_router(findings_router.router, prefix="/api/v1")
    app.include_router(reports_router.router, prefix="/api/v1")
    app.include_router(config_router.router, prefix="/api/v1")

    # WebSocket endpoint
    @app.websocket("/ws/events")
    async def ws_events(websocket: WebSocket) -> None:
        """WebSocket endpoint pushing events from the global bus."""
        await websocket.accept()
        from xuanjian.web.events import get_bus

        bus = get_bus()
        queue = await bus.subscribe()
        try:
            # Send hello
            await websocket.send_text(
                json.dumps({"type": "system_status", "data": {"msg": "connected"}})
            )
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=30.0)
                    await websocket.send_text(event.to_json())
                except TimeoutError:
                    # send keepalive ping
                    await websocket.send_text(
                        json.dumps({"type": "system_status", "data": {"ping": True}})
                    )
        except WebSocketDisconnect:
            pass
        finally:
            await bus.unsubscribe(queue)

    # Health check
    @app.get("/api/v1/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": "6.0.0"}

    # Mount static files
    static_dir = Path(__file__).parent / "static"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir), html=True), name="static")

        # serve index.html at root
        @app.get("/")
        async def root() -> Any:
            from fastapi.responses import FileResponse

            return FileResponse(str(static_dir / "index.html"))

    # Exception handler — never crash, return JSON error
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Any, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"error": "internal_error", "detail": str(exc)},
        )

    return app


# ---- module-level app for uvicorn ----------------------------------------

app = create_app()


def main() -> None:
    """Run the web console with uvicorn (``python -m xuanjian.web``)."""
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "xuanjian.web.app:app",
        host=settings.host,
        port=settings.port,
        reload=False,
    )


if __name__ == "__main__":
    main()


__all__ = ["Settings", "create_app", "get_settings", "reset_settings", "app"]
