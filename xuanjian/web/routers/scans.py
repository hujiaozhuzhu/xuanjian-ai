"""Scans router — start / list / detail / findings-per-scan.

Endpoints:
- ``POST /scans`` — start a scan (background task)
- ``GET /scans`` — list scans
- ``GET /scans/{id}`` — scan detail
- ``GET /scans/{id}/findings`` — paginated findings for a scan
- ``GET /scans/{id}/events`` — recent events (polling fallback for WS)
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from xuanjian.web.auth import verify_auth
from xuanjian.web.events import publish

router = APIRouter(tags=["scans"])


# ---- request/response models ---------------------------------------------


class ScanCreateRequest(BaseModel):
    """Scan creation request body."""

    target: str = Field(..., description="Target path or URL (redacted in storage)")
    target_kind: str = Field("source", description="source|url|host|apk|ipa|binary")
    engines: list[str] = Field(default_factory=list, description="Engine names to run")
    options: dict[str, Any] = Field(default_factory=dict)


class ScanResponse(BaseModel):
    scan_id: str
    status: str
    target: str
    engines: list[str]
    created_at: str
    findings_count: int = 0


# ---- endpoints -----------------------------------------------------------


@router.post("/scans", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(
    body: ScanCreateRequest,
    auth: dict = Depends(verify_auth),
) -> ScanResponse:
    """Start a new scan. Runs as a background task (simulated here)."""
    if not body.target or not body.target.strip():
        raise HTTPException(status_code=422, detail="target is required")

    scan_id = f"scan-{uuid.uuid4().hex[:12]}"
    now = datetime.now(tz=UTC).isoformat() + "Z"

    from xuanjian.web.app import get_settings

    settings = get_settings()
    settings.scans[scan_id] = {
        "scan_id": scan_id,
        "status": "running",
        "target": body.target,
        "target_kind": body.target_kind,
        "engines": body.engines or ["sast"],
        "created_at": now,
        "findings_count": 0,
    }

    # Publish scan_progress event (async, fire-and-forget)
    try:
        import asyncio

        asyncio.ensure_future(
            publish(
                "scan_progress",
                {"scan_id": scan_id, "phase": "start", "message": "scan initiated"},
            )
        )
    except Exception:
        pass  # event publishing is best-effort

    return ScanResponse(
        scan_id=scan_id,
        status="running",
        target=body.target,
        engines=body.engines or ["sast"],
        created_at=now,
        findings_count=0,
    )


@router.get("/scans", response_model=list[ScanResponse])
async def list_scans(auth: dict = Depends(verify_auth)) -> list[ScanResponse]:
    """List all scans."""
    from xuanjian.web.app import get_settings

    settings = get_settings()
    return [ScanResponse(**s) for s in settings.scans.values()]


@router.get("/scans/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: str, auth: dict = Depends(verify_auth)) -> ScanResponse:
    """Get scan detail."""
    from xuanjian.web.app import get_settings

    settings = get_settings()
    scan = settings.scans.get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="scan not found")
    return ScanResponse(**scan)


@router.get("/scans/{scan_id}/findings")
async def get_scan_findings(
    scan_id: str,
    auth: dict = Depends(verify_auth),
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=100),
    severity: str | None = Query(None, description="Filter by severity"),
) -> dict[str, Any]:
    """Paginated findings for a scan."""
    from xuanjian.web.app import get_settings

    settings = get_settings()
    if scan_id not in settings.scans:
        raise HTTPException(status_code=404, detail="scan not found")

    all_findings = [
        f for f in settings.findings_store.values() if f.get("scan_id") == scan_id
    ]
    if severity:
        all_findings = [f for f in all_findings if f.get("severity") == severity]

    total = len(all_findings)
    start = (page - 1) * size
    end = start + size
    page_items = all_findings[start:end]

    return {
        "total": total,
        "page": page,
        "size": size,
        "items": page_items,
    }


@router.get("/scans/{scan_id}/events")
async def get_scan_events(
    scan_id: str,
    auth: dict = Depends(verify_auth),
) -> dict[str, Any]:
    """Recent events for a scan (polling fallback for WebSocket)."""
    from xuanjian.web.events import get_bus

    bus = get_bus()
    recent = [
        e.to_dict()
        for e in bus._replay
        if e.data.get("scan_id") == scan_id or not e.data.get("scan_id")
    ]
    return {"events": recent, "note": "This is a polling fallback for /ws/events"}
