"""audit 子命令组：登录口审计检查单门禁（v6.0）。

来源：《玄鉴使用复盘与改进建议》P0-3 —— 把 24 项检查单前置为强制门禁。
本模块只暴露 audit_app = typer.Typer()，由 fp_sentinel/cli/__init__.py 统一注册。

安全边界：
- 只读写本地检查单 JSON，不发起任何网络请求；
- checklist-check 不合规时以非零退出码 fail-closed，供 CI/报告生成前置校验。
"""

import json
from pathlib import Path
from typing import Optional

import typer

from ..execution.checklist import (
    ALLOWED_STATUSES,
    CHECKLIST_ITEMS,
    CHECKLIST_VERSION,
    build_template,
    validate_checklist,
)
from ..reporting.categorize import SECTION_TITLES, group_findings, section_order
from ..reporting.themes import build_themes

audit_app = typer.Typer(
    name="audit",
    help="审计流程门禁：登录口 24 项检查单模板与强制校验",
    no_args_is_help=True,
)


@audit_app.command("checklist-template")
def checklist_template(
    output: Optional[str] = typer.Option(
        None, "--output", "-o", help="模板输出路径；不指定则打印到标准输出"
    ),
) -> None:
    """生成 24 项登录口审计检查单模板。"""
    template = build_template()
    payload = json.dumps(template, ensure_ascii=False, indent=2)
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(payload, encoding="utf-8")
        typer.echo(f"检查单模板已写入: {path}")
        typer.echo(f"条目数: {len(CHECKLIST_ITEMS)}  版本: {CHECKLIST_VERSION}")
        typer.echo(f"允许状态: {list(ALLOWED_STATUSES)}")
    else:
        typer.echo(payload)


@audit_app.command("checklist-check")
def checklist_check(
    file: str = typer.Option(..., "--file", "-f", help="待校验的检查单 JSON 路径"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="只输出结论，不打印明细"),
) -> None:
    """校验检查单是否逐项闭合；不合规则 fail-closed（退出码 1）。"""
    path = Path(file)
    if not path.is_file():
        typer.echo(f"[FAIL] 检查单文件不存在: {path}")
        raise typer.Exit(1)

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        typer.echo(f"[FAIL] 检查单 JSON 解析失败: {exc}")
        raise typer.Exit(1)

    ok, errors, missing = validate_checklist(payload)

    if ok:
        typer.echo(
            f"[PASS] 检查单已闭合：{len(CHECKLIST_ITEMS)}/{len(CHECKLIST_ITEMS)} 项，"
            f"版本 {CHECKLIST_VERSION}。可以进入报告生成。"
        )
        return

    typer.echo(f"[FAIL] 检查单未闭合：{len(CHECKLIST_ITEMS)} 项中 "
               f"{len(missing)} 项缺失，{len(errors)} 项不合规。")
    if not quiet:
        for item_id in missing:
            typer.echo(f"  - 缺失: {item_id}")
        for err in errors:
            typer.echo(f"  - 不合规: {err}")
    typer.echo("报告生成已被阻断（fail-closed）：缺结论不得出报告。")
    raise typer.Exit(1)


@audit_app.command("group")
def group(
    results_file: str = typer.Option(
        ..., "--results-file", "-f",
        help="scan --results-file 产出的 findings JSON（数组或 {findings:[...]}）",
    ),
    as_json: bool = typer.Option(False, "--json", help="以 JSON 输出分组结构"),
    as_themes: bool = typer.Option(
        False, "--themes",
        help="输出报告级语义聚合（22 条 → N 个问题主题，含影响与黑盒验证动作）",
    ),
) -> None:
    """按约定分组 findings：硬编码 → 弱加密 → 构造链。

    用户约定：硬编码与弱加密必须单独成节，排在构造链之前。
    本命令做确定性分组，输出可直接贴进报告的章节大纲。

    --themes 在分组之上再收一层：把逐条命中收敛为「问题主题」，
    回答报告读者真正关心的「这个登录口到底有几个问题」。
    """
    path = Path(results_file)
    if not path.is_file():
        typer.echo(f"[FAIL] 结果文件不存在: {path}")
        raise typer.Exit(1)

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        typer.echo(f"[FAIL] 结果 JSON 解析失败: {exc}")
        raise typer.Exit(1)

    if isinstance(payload, dict):
        findings = payload.get("findings", [])
    elif isinstance(payload, list):
        findings = payload
    else:
        typer.echo("[FAIL] 无法识别的结果结构：期望数组或含 findings 的对象")
        raise typer.Exit(1)

    if as_themes:
        report = build_themes(findings)
        if as_json:
            typer.echo(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        else:
            typer.echo(report.render_markdown())
        return

    sectioned = group_findings(findings)
    if as_json:
        typer.echo(json.dumps(sectioned.to_dict(), ensure_ascii=False, indent=2))
        return

    typer.echo("报告章节顺序（固定）：")
    for idx, key in enumerate(section_order(), 1):
        typer.echo(f"  {idx}. {SECTION_TITLES[key]}")
    typer.echo("")
    typer.echo(sectioned.render_outline())
    typer.echo("")
    typer.echo(f"（提示：加 --themes 可把 {len(findings)} 条命中收敛为问题主题）")
