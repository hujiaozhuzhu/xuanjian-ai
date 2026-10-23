"""report 子命令组（v6.4）：把静态结果 + 探针结果 + 人工计划合成一份可交付报告。

为什么单独做：此前报告只有 Markdown 合规文本（markdown），
要么手工排版，要么在 Word 里重新搬一遍。现在一条命令出单文件 HTML，
浏览器直接打印成 PDF。

用法：
    fp-sentinel report build --results-file r.json --probe-json p.json --out report.html
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import typer

from .. import __version__
from ..reporting.report_build import ReportBundle, build_html_report, build_markdown_report

report_app = typer.Typer(
    name="report",
    help="报告构建：单文件 HTML / Markdown（含主题聚合、探针结论、人工计划）",
    no_args_is_help=True,
)


def _merge_probe(payloads: List[Dict[str, Any]]) -> Dict[str, Any]:
    """把多个探针 JSON 合并成报告需要的结构。

    探针产物形状不同（headers/assets 是 findings，traversal 有 hits，
    dirs 有 baseline，auth 有 rate_limit），这里按形状归位，而不是靠文件名猜。
    """
    merged: Dict[str, Any] = {}
    findings: List[Dict[str, Any]] = []
    for payload in payloads:
        if not isinstance(payload, dict):
            continue
        if "rate_limit" in payload or "login_form" in payload:
            merged["auth"] = payload
            continue
        if "baseline" in payload and "hits" in payload:
            merged["dirs"] = payload
            continue
        if "tested" in payload and "hits" in payload:
            merged["traversal"] = payload
            continue
        traversal = payload.get("traversal")
        if isinstance(traversal, dict):
            merged["traversal"] = traversal
        for item in payload.get("findings") or []:
            if isinstance(item, dict):
                findings.append(item)
    if findings:
        merged["findings"] = findings
    return merged


@report_app.command("build")
def build(
    results_file: str = typer.Option(..., "--results-file", "-f", help="scan --results-file 产出"),
    probe_json: str = typer.Option(
        "", "--probe-json", "-p",
        help="探针 JSON（逗号分隔多个：headers/assets、traversal、dirs、auth 均可混用）",
    ),
    manifest: str = typer.Option(
        "", "--manifest", help="sidecar manifest（缺省自动找 <results>.manifest.json）",
    ),
    logic_md: str = typer.Option("", "--logic-md", help="人工验证计划 Markdown（probe logic-plan 产出）"),
    out: str = typer.Option("report.html", "--out", "-o", help="输出文件路径"),
    fmt: str = typer.Option("html", "--format", help="输出格式 html / md"),
    title: str = typer.Option("代码审计报告", "--title", help="报告标题"),
    target: str = typer.Option("", "--target", help="审计对象描述（URL 或代码路径）"),
    project: str = typer.Option("", "--project", help="项目名"),
) -> None:
    """构建交付级报告：结论摘要 → 硬编码 → 弱加密 → 构造链 → 主题 → 探针 → 人工计划。"""
    results_path = Path(results_file)
    if not results_path.is_file():
        typer.echo(f"[FAIL] 结果文件不存在: {results_path}")
        raise typer.Exit(1)

    try:
        findings = json.loads(results_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        typer.echo(f"[FAIL] 结果 JSON 解析失败: {exc}")
        raise typer.Exit(1)
    if isinstance(findings, dict):
        findings = findings.get("findings", [])

    probes: List[Dict[str, Any]] = []
    for item in [p.strip() for p in probe_json.split(",") if p.strip()]:
        path = Path(item)
        if not path.is_file():
            typer.echo(f"[WARN] 探针 JSON 不存在，跳过: {path}")
            continue
        try:
            probes.append(json.loads(path.read_text(encoding="utf-8")))
        except json.JSONDecodeError as exc:
            typer.echo(f"[WARN] 探针 JSON 解析失败，跳过: {path} ({exc})")

    manifest_path = Path(manifest) if manifest else Path(str(results_path) + ".manifest.json")
    manifest_payload: Dict[str, Any] = {}
    if manifest_path.is_file():
        try:
            manifest_payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            manifest_payload = {}

    logic_text = ""
    if logic_md:
        logic_path = Path(logic_md)
        if logic_path.is_file():
            logic_text = logic_path.read_text(encoding="utf-8")
        else:
            typer.echo(f"[WARN] 人工计划文件不存在，跳过: {logic_path}")

    bundle = ReportBundle(
        title=title,
        target=target or str(results_path.parent),
        project=project,
        tool_version=__version__,
        findings=list(findings or []),
        probe=_merge_probe(probes),
        manifest=manifest_payload,
        logic_markdown=logic_text,
    )

    out_path = Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "md":
        out_path.write_text(build_markdown_report(bundle), encoding="utf-8")
    else:
        out_path.write_text(build_html_report(bundle), encoding="utf-8")

    typer.echo(f"[OK] 报告已生成：{out_path}（{fmt}，{len(bundle.findings)} 条命中）")
    if fmt == "html":
        typer.echo("[TIP] 浏览器打开后 Ctrl+P → 另存为 PDF（建议 A4、开启背景图形）")


__all__ = ["report_app"]
