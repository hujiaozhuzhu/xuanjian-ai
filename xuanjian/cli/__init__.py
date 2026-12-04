"""xuanjian CLI — Typer entry point. Thin wrapper over core.pipeline.

Commands: scan, list, report, serve, mobile, --version.
Sample data policy: targets are codenames
echoed verbatim from user input but no internal sample uses real fingerprints.
"""
from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from .. import __version__
from ..core.config import get_settings
from ..core.contracts import (
    Finding,
    Progress,
    ScanContext,
    Severity,
    Target,
    TargetKind,
)
from ..core.pipeline import Pipeline
from ..core.registry import available_engines
from ..core.storage import Storage

app = typer.Typer(
    name="xuanjian",
    help="玄鉴 XuanJian AI — multi-language code audit & pentest platform.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9.\-]+:\d{1,5}$")
_SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


# ---- helpers ---------------------------------------------------------------


def _classify_target(raw: str) -> Target:
    """Infer TargetKind from a raw string. Defaults to SOURCE for paths."""
    if raw.startswith(("http://", "https://")):
        return Target(kind=TargetKind.URL, url=raw)
    if _HOST_PORT_RE.match(raw):
        return Target(kind=TargetKind.HOST, url=raw)
    low = raw.lower()
    if low.endswith(".apk"):
        return Target(kind=TargetKind.APK, path=raw)
    if low.endswith(".ipa"):
        return Target(kind=TargetKind.IPA, path=raw)
    return Target(kind=TargetKind.SOURCE, path=raw)


def _emit_factory(console: Console, scan_id: str):
    """Build a progress callback that prints to the rich console."""

    def _emit(p: Progress) -> None:
        tag = p.phase.upper()
        console.print(
            f"  [{tag}] {p.engine}"
            + (f": {p.message}" if p.message else "")
            + (f" ({p.current}/{p.total})" if p.total else ""),
            style="dim",
        )

    return _emit


def _print_findings(findings: list[Finding]) -> None:
    if not findings:
        console.print("[dim]No findings.[/dim]")
        return
    table = Table(title=f"Findings ({len(findings)})", show_lines=False)
    table.add_column("#", style="dim", width=4)
    table.add_column("Sev", width=8)
    table.add_column("Engine", width=14)
    table.add_column("Title", overflow="fold")
    table.add_column("Conf", width=10)
    for i, f in enumerate(findings, 1):
        style = _SEVERITY_COLORS.get(f.severity, "white")
        table.add_row(
            str(i),
            f"[{style}]{f.severity.value}[/]",
            f.engine,
            f.title,
            f.confidence.value,
        )
    console.print(table)


def _run_scan(targets: list[str], engines: list[str], workspace: Path | None) -> None:
    if not targets:
        console.print("[red]No targets specified.[/red]")
        raise typer.Exit(2)
    settings = get_settings()
    ws = workspace or settings.workspace
    ws.mkdir(parents=True, exist_ok=True)
    ctx = ScanContext(
        scan_id=uuid.uuid4().hex[:12],
        targets=[_classify_target(t) for t in targets],
        engines=engines or available_engines(),
        workspace=ws,
    )
    if not ctx.engines:
        console.print("[yellow]No engines available. Install external tools or specify --engines.[/yellow]")
    console.print(f"[bold]scan[/bold] {ctx.scan_id}  engines={ctx.engines}  targets={len(ctx.targets)}")
    pipeline = Pipeline()
    emit = _emit_factory(console, ctx.scan_id)
    findings: list[Finding] = []
    for f in pipeline.run(ctx, emit=emit):
        findings.append(f)
        style = _SEVERITY_COLORS.get(f.severity, "white")
        console.print(
            f"  [{style}]{f.severity.value:<8}[/] {f.engine:<12} {f.title}",
            highlight=False,
        )
    console.print(f"\n[bold green]done[/]  {len(findings)} finding(s)  scan_id={ctx.scan_id}")
    _print_findings(findings)


# ---- commands --------------------------------------------------------------


@app.callback(invoke_without_command=True)
def _root(
    version: Annotated[
        bool, typer.Option("--version", "-V", help="Show version and exit.")
    ] = False,
) -> None:
    if version:
        console.print(f"xuanjian {__version__}")
        raise typer.Exit()


@app.command()
def scan(
    target: Annotated[
        list[str] | None,
        typer.Option("-t", "--target", help="Target (repeatable): path / url / host:port."),
    ] = None,
    engines: Annotated[
        str, typer.Option("--engines", help="Comma-separated engine names (default: all available).")
    ] = "",
    workspace: Annotated[
        Path | None, typer.Option("--workspace", help="Workspace directory.")
    ] = None,
) -> None:
    """Run a scan against one or more targets."""
    eng_list = [e.strip() for e in engines.split(",") if e.strip()] if engines else []
    _run_scan(target or [], eng_list, workspace)


@app.command(name="list")
def list_scans(
    limit: Annotated[int, typer.Option("--limit", "-n", help="Max rows.")] = 20,
) -> None:
    """List recent scans."""
    storage = Storage(get_settings().db_path)
    rows = storage.list_scans(limit=limit)
    if not rows:
        console.print("[dim]No scans yet.[/dim]")
        return
    table = Table(title="Recent scans")
    table.add_column("ID", style="bold")
    table.add_column("Status")
    table.add_column("Created")
    table.add_column("Engines", overflow="fold")
    for r in rows:
        table.add_row(
            r["id"],
            r["status"],
            r["created_at"].strftime("%Y-%m-%d %H:%M"),
            ",".join(r.get("engines", [])),
        )
    console.print(table)


@app.command()
def report(
    scan_id: Annotated[str, typer.Argument(help="Scan ID to report on.")],
    template: Annotated[
        str, typer.Option("--template", help="Report template (e.g. nsfocus).")
    ] = "nsfocus",
    out: Annotated[
        Path, typer.Option("--out", "-o", help="Output file path (.html).")
    ] = Path("report.html"),
) -> None:
    """Generate a report for a scan."""
    storage = Storage(get_settings().db_path)
    scan = storage.get_scan(scan_id)
    if scan is None:
        console.print(f"[red]Scan {scan_id} not found.[/red]")
        raise typer.Exit(1)
    findings = storage.get_findings(scan_id)
    try:
        from ..report import build_report  # type: ignore[attr-defined]
    except ImportError:
        console.print(
            "[yellow]Report module not installed. The 'report' agent may still be writing it.\n"
            "Once available: `pip install -e .` and rerun.[/yellow]"
        )
        raise typer.Exit(2) from None
    html = build_report(scan, findings, template=template)  # type: ignore[attr-defined]
    out.write_text(html, encoding="utf-8")
    console.print(f"[green]report written:[/] {out}")


@app.command()
def serve(
    host: Annotated[str, typer.Option("--host", help="Bind host.")] = "",
    port: Annotated[int, typer.Option("--port", help="Bind port.")] = 0,
) -> None:
    """Start the web UI (requires fastapi; bundled in core deps)."""
    try:
        from ..web import create_app  # type: ignore[attr-defined]
    except ImportError:
        console.print(
            "[yellow]Web module not available. Install with: pip install fastapi uvicorn[/yellow]"
        )
        raise typer.Exit(2) from None
    settings = get_settings()
    bind_host = host or settings.web_host
    bind_port = port or settings.web_port
    web_app = create_app()  # type: ignore[attr-defined]
    try:
        import uvicorn

        uvicorn.run(web_app, host=bind_host, port=bind_port)
    except ImportError:
        console.print("[yellow]uvicorn not installed; cannot serve.[/yellow]")
        raise typer.Exit(2) from None


@app.command()
def mobile(
    target: Annotated[
        list[str] | None,
        typer.Option("-t", "--target", help="APK/IPA path (repeatable)."),
    ] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Shortcut for `scan --engines mobile`."""
    _run_scan(target or [], ["mobile"], workspace)


if __name__ == "__main__":
    app()
