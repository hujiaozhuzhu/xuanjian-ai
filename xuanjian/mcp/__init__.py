"""xuanjian MCP server — exposes engines as MCP tools (optional ``[mcp]`` extra).

The ``mcp`` package is imported **lazily** inside :func:`build_server`, so this
module stays importable even when ``mcp`` is not installed. In that case
``build_server`` raises a helpful :class:`ImportError`.

Run with ``python -m xuanjian.mcp`` (stdio transport).

Tools exposed:
    * ``run_scan(targets, engines)``    — start a scan, return summary + findings.
    * ``list_scans(limit)``             — recent scans.
    * ``get_findings(scan_id)``         — findings for a scan.
    * ``generate_report(scan_id, template)`` — build a report (delegates to xuanjian.report).
"""
from __future__ import annotations

import json
import uuid
from typing import Any

from ..core.config import get_settings
from ..core.contracts import ScanContext, Target, TargetKind
from ..core.pipeline import Pipeline
from ..core.registry import available_engines
from ..core.storage import Storage

_MCP_NAME = "xuanjian"
_MCP_VERSION = "0.1.0"


def _classify(raw: str) -> Target:
    if raw.startswith(("http://", "https://")):
        return Target(kind=TargetKind.URL, url=raw)
    if ":" in raw and raw.split(":")[-1].isdigit():
        return Target(kind=TargetKind.HOST, url=raw)
    low = raw.lower()
    if low.endswith(".apk"):
        return Target(kind=TargetKind.APK, path=raw)
    if low.endswith(".ipa"):
        return Target(kind=TargetKind.IPA, path=raw)
    return Target(kind=TargetKind.SOURCE, path=raw)


def _storage() -> Storage:
    return Storage(get_settings().db_path)


# ---- tool implementations --------------------------------------------------


def tool_run_scan(targets: list[str], engines: list[str] | None = None) -> dict[str, Any]:
    """Execute a scan synchronously and return a summary."""
    settings = get_settings()
    settings.workspace.mkdir(parents=True, exist_ok=True)
    ctx = ScanContext(
        scan_id=uuid.uuid4().hex[:12],
        targets=[_classify(t) for t in targets],
        engines=engines or available_engines(),
        workspace=settings.workspace,
    )
    pipeline = Pipeline()
    findings = list(pipeline.run(ctx))
    sev_counts: dict[str, int] = {}
    for f in findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
    return {
        "scan_id": ctx.scan_id,
        "engines": ctx.engines,
        "target_count": len(ctx.targets),
        "finding_count": len(findings),
        "by_severity": sev_counts,
        "findings": [
            {
                "id": f.id,
                "engine": f.engine,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "target": f.target,
                "file": f.file,
                "line": f.line,
                "description": f.description,
                "cwe": f.cwe,
                "owasp": f.owasp,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }


def tool_list_scans(limit: int = 20) -> list[dict[str, Any]]:
    return _storage().list_scans(limit=limit)


def tool_get_findings(scan_id: str) -> dict[str, Any]:
    storage = _storage()
    scan = storage.get_scan(scan_id)
    if scan is None:
        return {"error": f"scan {scan_id} not found"}
    findings = storage.get_findings(scan_id)
    return {
        "scan_id": scan_id,
        "status": scan["status"],
        "finding_count": len(findings),
        "findings": [
            {
                "id": f.id,
                "engine": f.engine,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "file": f.file,
                "line": f.line,
                "description": f.description,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }


def tool_generate_report(scan_id: str, template: str = "nsfocus") -> dict[str, Any]:
    try:
        from ..report import build_report  # type: ignore[attr-defined]
    except ImportError:
        return {"error": "report module not installed; install xuanjian with report extra"}
    storage = _storage()
    scan = storage.get_scan(scan_id)
    if scan is None:
        return {"error": f"scan {scan_id} not found"}
    findings = storage.get_findings(scan_id)
    html = build_report(scan, findings, template=template)  # type: ignore[attr-defined]
    out_path = settings_workspace() / f"report_{scan_id}.html"
    out_path.write_text(html, encoding="utf-8")
    return {"scan_id": scan_id, "report_path": str(out_path), "bytes": len(html)}


def settings_workspace():
    return get_settings().workspace


# ---- server factory --------------------------------------------------------


def build_server():
    """Build and return an MCP ``Server`` with xuanjian tools registered.

    Raises:
        ImportError: if the ``mcp`` package is not installed.
    """
    try:
        from mcp import types
        from mcp.server import Server
    except ImportError as exc:
        raise ImportError(
            "mcp package not installed. Install with: pip install 'xuanjian[mcp]'"
        ) from exc

    server = Server(name=_MCP_NAME, version=_MCP_VERSION)

    @server.list_tools()  # type: ignore[misc]
    async def _list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="run_scan",
                description="Run a xuanjian scan against targets and return findings.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "targets": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Targets: paths / urls / host:port.",
                        },
                        "engines": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Engine names (default: all available).",
                        },
                    },
                    "required": ["targets"],
                },
            ),
            types.Tool(
                name="list_scans",
                description="List recent scans.",
                inputSchema={
                    "type": "object",
                    "properties": {"limit": {"type": "integer", "default": 20}},
                },
            ),
            types.Tool(
                name="get_findings",
                description="Get findings for a scan.",
                inputSchema={
                    "type": "object",
                    "properties": {"scan_id": {"type": "string"}},
                    "required": ["scan_id"],
                },
            ),
            types.Tool(
                name="generate_report",
                description="Generate an HTML report for a scan.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "scan_id": {"type": "string"},
                        "template": {"type": "string", "default": "nsfocus"},
                    },
                    "required": ["scan_id"],
                },
            ),
        ]

    @server.call_tool()  # type: ignore[misc]
    async def _call_tool(name: str, arguments: dict[str, Any]) -> list[types.TextContent]:
        if name == "run_scan":
            result = tool_run_scan(
                targets=arguments.get("targets", []),
                engines=arguments.get("engines"),
            )
        elif name == "list_scans":
            result = tool_list_scans(limit=arguments.get("limit", 20))
        elif name == "get_findings":
            result = tool_get_findings(scan_id=arguments.get("scan_id", ""))
        elif name == "generate_report":
            result = tool_generate_report(
                scan_id=arguments.get("scan_id", ""),
                template=arguments.get("template", "nsfocus"),
            )
        else:
            result = {"error": f"unknown tool: {name}"}
        return [types.TextContent(type="text", text=json.dumps(result, ensure_ascii=False, default=str))]

    return server


def main() -> None:
    """Entry point for ``python -m xuanjian.mcp``."""
    import asyncio

    srv = build_server()
    try:
        from mcp.server.stdio import stdio_server
    except ImportError as exc:
        raise ImportError("mcp stdio transport not available") from exc

    async def _run() -> None:
        async with stdio_server() as (read, write):
            await srv.run(read, write, srv.create_initialization_options())

    asyncio.run(_run())


if __name__ == "__main__":
    main()
