"""Findings router — mark false-positive / confirm findings.

Endpoints:
- ``PATCH /findings/{id}`` — update finding status (false_positive / confirmed)
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from xuanjian.web.auth import verify_auth
from xuanjian.web.events import publish

router = APIRouter(tags=["findings"])


class FindingPatchRequest(BaseModel):
    """Patch request for updating a finding's status."""

    status: str | None = None  # "confirmed" | "false_positive" | "open"
    note: str | None = None


@router.patch("/findings/{finding_id}")
async def patch_finding(
    finding_id: str,
    body: FindingPatchRequest,
    auth: dict = Depends(verify_auth),
) -> dict[str, Any]:
    """Update a finding's status (mark false positive / confirmed)."""
    from xuanjian.web.app import get_settings

    settings = get_settings()
    finding = settings.findings_store.get(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="finding not found")

    if body.status:
        if body.status not in ("confirmed", "false_positive", "open"):
            raise HTTPException(
                status_code=422,
                detail="status must be: confirmed | false_positive | open",
            )
        finding["status"] = body.status
    if body.note is not None:
        finding["note"] = body.note

    # Publish event
    try:
        import asyncio

        asyncio.ensure_future(
            publish(
                "config_changed",
                {"entity": "finding", "id": finding_id, "status": finding.get("status")},
            )
        )
    except Exception:
        pass

    return {"ok": True, "finding": finding}
