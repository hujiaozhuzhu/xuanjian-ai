"""Reports router — generate and download reports.

Endpoints:
- ``POST /reports`` — generate report (body: scan_id, template, format)
- ``GET /reports/{filename}`` — download generated report file

Report files are saved to ``.xuanjian-runs/reports/`` (gitignored).
Red line #9: exported reports never leak raw keys (builder redacts).
"""
from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from xuanjian.web.auth import verify_auth
from xuanjian.web.events import publish

router = APIRouter(tags=["reports"])


class ReportRequest(BaseModel):
    """Report generation request."""

    scan_id: str = Field(..., description="Scan ID to generate report for")
    template: str = Field("nsfocus", description="Report template name")
    format: str = Field("html", description="Output format: html | md | docx")


@router.post("/reports")
async def generate_report(
    body: ReportRequest,
    auth: dict = Depends(verify_auth),
) -> dict[str, Any]:
    """Generate a report for a scan."""
    if body.format not in ("html", "md", "docx"):
        raise HTTPException(
            status_code=422,
            detail="format must be: html | md | docx",
        )
    if body.template != "nsfocus":
        raise HTTPException(
            status_code=422,
            detail="only 'nsfocus' template is supported",
        )

    from xuanjian.web.app import get_settings

    settings = get_settings()
    scan_data = settings.scans.get(body.scan_id)
    if not scan_data:
        raise HTTPException(status_code=404, detail="scan not found")

    # Build findings list from store
    try:
        from xuanjian.core.contracts import Finding, ScanContext, Target, TargetKind
        from xuanjian.report import ReportBuilder

        findings_data = [
            f
            for f in settings.findings_store.values()
            if f.get("scan_id") == body.scan_id
        ]
        findings = [Finding(**{k: v for k, v in f.items() if k != "scan_id"}) for f in findings_data]

        target = Target(
            kind=TargetKind(scan_data.get("target_kind", "source")),
            path=scan_data.get("target"),
        )
        ctx = ScanContext(
            scan_id=body.scan_id,
            targets=[target],
            engines=scan_data.get("engines", []),
        )
        builder = ReportBuilder(ctx, findings)

        reports_dir = Path(settings.workspace) / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        filename = f"report-{body.scan_id}-{uuid.uuid4().hex[:6]}"

        if body.format == "html":
            out_path = reports_dir / f"{filename}.html"
            out_path.write_text(builder.render_html(), encoding="utf-8")
        elif body.format == "md":
            out_path = reports_dir / f"{filename}.md"
            out_path.write_text(builder.render_markdown(), encoding="utf-8")
        else:  # docx
            out_path = reports_dir / f"{filename}.docx"
            try:
                builder.render_docx(out_path)
            except ImportError as e:
                raise HTTPException(
                    status_code=501,
                    detail=f"DOCX export unavailable: {e}",
                ) from e

        # Publish event
        try:
            import asyncio

            asyncio.ensure_future(
                publish(
                    "report_ready",
                    {
                        "scan_id": body.scan_id,
                        "format": body.format,
                        "filename": out_path.name,
                    },
                )
            )
        except Exception:
            pass

        return {
            "ok": True,
            "scan_id": body.scan_id,
            "format": body.format,
            "filename": out_path.name,
            "download_url": f"/api/v1/reports/{out_path.name}",
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Report generation failed: {e}",
        ) from e


@router.get("/reports/{filename}")
async def download_report(
    filename: str,
    auth: dict = Depends(verify_auth),
) -> Any:
    """Download a generated report file."""
    # Path traversal guard (red line #4)
    if ".." in filename or "/" in filename or "\\" in filename:
        raise HTTPException(status_code=400, detail="invalid filename")

    from xuanjian.web.app import get_settings

    settings = get_settings()
    file_path = Path(settings.workspace) / "reports" / filename
    if not file_path.exists() or not file_path.is_file():
        raise HTTPException(status_code=404, detail="report file not found")

    return FileResponse(str(file_path), filename=filename)
