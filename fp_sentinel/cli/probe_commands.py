"""probe 子命令组：动态探针（v6.3）。

与静态扫描的分工：
- 静态（scan）永远离线，不联网；
- probe 只有在显式 --url 且声明已授权时才发起请求，默认限速 0.2s/请求。

命令：
    probe headers    响应头 / CSP / Cookie 属性（Secure/HttpOnly/SameSite）
    probe assets     外链脚本 SRI、混合内容、sourcemap 暴露
    probe traversal  路径遍历在线验证（读特征命中即停）
    probe wordlist   导出/查看路径遍历字典（本地生成，不联网）
    probe all        headers + assets + traversal 分诊，一次出报告段落
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer

from ..probe.assets_check import analyze_assets
from ..probe.guard import AuthorizationError, require_authorization
from ..probe.headers_check import analyze_headers
from ..probe.http import HttpProbe
from ..probe.report import probe_report_to_dict, render_probe_markdown
from ..probe.traversal import (
    TraversalTester,
    build_traversal_wordlist,
    iter_traversal_payloads,
    wordlist_stats,
    write_wordlist,
)

probe_app = typer.Typer(
    name="probe",
    help="动态探针：响应头/Cookie、SRI/sourcemap、路径遍历（需显式授权）",
    no_args_is_help=True,
)

_BOUNDARY_NOTES = (
    "本探针只发只读 GET，不带 Cookie/认证头，不写任何服务端数据。",
    "验证码次数限制、登录锁定、会话固定等需人工在浏览器侧确认。",
    "业务逻辑越权（改包改价/改金额）不在探针范围，需人工构造用例。",
)


def _guard(authorized: bool) -> None:
    try:
        require_authorization(authorized)
    except AuthorizationError as exc:
        typer.echo("[BLOCK] " + str(exc))
        raise typer.Exit(2)


def _probe(url: str, *, timeout: float, delay: float, max_requests: int, insecure: bool) -> HttpProbe:
    return HttpProbe(
        timeout=timeout,
        delay=delay,
        max_requests=max_requests,
        verify_tls=not insecure,
    )


@probe_app.command("headers")
def headers(
    url: str = typer.Option(..., "--url", "-u", help="目标页面 URL（http/https）"),
    authorized: bool = typer.Option(False, "--i-have-authorization", help="声明已获授权"),
    insecure: bool = typer.Option(False, "--insecure", help="跳过 TLS 证书校验（自签站点）"),
    timeout: float = typer.Option(10.0, "--timeout", help="单请求超时秒数"),
    json_out: bool = typer.Option(False, "--json", help="以 JSON 输出"),
) -> None:
    """检查响应头：CSP / HSTS / 基线安全头 / Cookie 属性。"""
    _guard(authorized)
    with _probe(url, timeout=timeout, delay=0.0, max_requests=4, insecure=insecure) as client:
        resp = client.get(url)
        if resp.error:
            typer.echo(f"[FAIL] 请求失败：{resp.error}")
            raise typer.Exit(1)
        findings = analyze_headers(resp)
        made = client.requests_made
        payload = probe_report_to_dict(
            url=url, header_findings=findings, requests_made=made
        )
    if json_out:
        typer.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    typer.echo(render_probe_markdown(
        url=url,
        header_findings=findings,
        requests_made=made,
        notes=(),
    ))


@probe_app.command("assets")
def assets(
    url: str = typer.Option(..., "--url", "-u", help="目标页面 URL"),
    authorized: bool = typer.Option(False, "--i-have-authorization", help="声明已获授权"),
    check_sourcemap: bool = typer.Option(True, "--check-sourcemap/--no-check-sourcemap", help="是否实际请求 .map 文件"),
    insecure: bool = typer.Option(False, "--insecure", help="跳过 TLS 证书校验"),
    timeout: float = typer.Option(10.0, "--timeout", help="单请求超时秒数"),
    json_out: bool = typer.Option(False, "--json", help="以 JSON 输出"),
) -> None:
    """检查外链脚本 SRI、混合内容、内联脚本与 sourcemap 暴露。"""
    _guard(authorized)
    with _probe(url, timeout=timeout, delay=0.2, max_requests=20, insecure=insecure) as client:
        resp = client.get(url)
        if resp.error:
            typer.echo(f"[FAIL] 请求失败：{resp.error}")
            raise typer.Exit(1)
        findings = analyze_assets(resp, client, probe_sourcemaps=check_sourcemap)
        made = client.requests_made
    if json_out:
        typer.echo(json.dumps(
            probe_report_to_dict(url=url, asset_findings=findings, requests_made=made),
            ensure_ascii=False, indent=2,
        ))
        return
    typer.echo(render_probe_markdown(url=url, asset_findings=findings, requests_made=made))


@probe_app.command("traversal")
def traversal(
    url: str = typer.Option(..., "--url", "-u", help="含可控参数的 URL，如 https://x/down?file=a.txt"),
    param: str = typer.Option("file", "--param", "-p", help="承载文件路径的参数名"),
    authorized: bool = typer.Option(False, "--i-have-authorization", help="声明已获授权"),
    strategy: str = typer.Option("triage", "--strategy", help="triage=分诊采样(默认) / full=全量字典"),
    max_requests: int = typer.Option(120, "--max-requests", help="本次请求硬上限"),
    delay: float = typer.Option(0.2, "--delay", help="请求间隔秒数（防触发风控）"),
    stop_after: int = typer.Option(1, "--stop-after", help="命中几个目标文件后停止"),
    out: Optional[str] = typer.Option(None, "--out", help="把 Markdown 结论写到文件"),
    insecure: bool = typer.Option(False, "--insecure", help="跳过 TLS 证书校验"),
    json_out: bool = typer.Option(False, "--json", help="以 JSON 输出"),
) -> None:
    """路径遍历在线验证：命中即停，只认已知文件的强特征串。"""
    _guard(authorized)
    if strategy not in ("triage", "full"):
        typer.echo("[FAIL] --strategy 只支持 triage / full")
        raise typer.Exit(1)

    with _probe(url, timeout=10.0, delay=delay, max_requests=max_requests, insecure=insecure) as client:
        tester = TraversalTester(client)
        if strategy == "triage":
            payloads = tester.triage_payloads(limit=max_requests)
            typer.echo(f"[INFO] 分诊采样 {len(payloads)} 条载荷（全量字典 {wordlist_stats().total} 条）")
        else:
            payloads = list(iter_traversal_payloads())
            typer.echo(f"[INFO] 全量字典 {len(payloads)} 条，请求上限 {max_requests} 条")

        result = tester.run(
            url, param, payloads,
            max_requests=max_requests,
            stop_after_hits=stop_after,
        )
        made = client.requests_made

    if json_out:
        typer.echo(json.dumps(
            probe_report_to_dict(url=url, traversal_result=result, requests_made=made),
            ensure_ascii=False, indent=2,
        ))
    else:
        text = render_probe_markdown(
            url=url, traversal_result=result, requests_made=made, notes=_BOUNDARY_NOTES
        )
        typer.echo(text)
        if out:
            Path(out).write_text(text, encoding="utf-8")
            typer.echo(f"[OK] 已写入 {out}")

    if result.hits:
        raise typer.Exit(0)


@probe_app.command("wordlist")
def wordlist(
    kind: str = typer.Option("traversal", "--kind", help="字典类型（当前仅 traversal）"),
    out: Optional[str] = typer.Option(None, "--out", help="导出路径；缺省只打印统计"),
    encoding: str = typer.Option("", "--encoding", help="只导出指定编码（逗号分隔，如 raw_slash,url_double）"),
    level: str = typer.Option("", "--level", help="只导出指定回溯深度（逗号分隔，如 3,5,6）"),
    os_filter: str = typer.Option("", "--os", help="linux / windows；缺省全部"),
    stats_only: bool = typer.Option(False, "--stats", help="只打印统计，不导出"),
    json_out: bool = typer.Option(False, "--json", help="统计以 JSON 输出"),
) -> None:
    """导出/查看路径遍历字典（本地生成，不联网、不需授权）。"""
    if kind != "traversal":
        typer.echo("[FAIL] 当前仅支持 --kind traversal")
        raise typer.Exit(1)

    kwargs = {}
    if encoding:
        kwargs["encodings"] = [e.strip() for e in encoding.split(",") if e.strip()]
    if level:
        kwargs["levels"] = [int(x) for x in level.split(",") if x.strip()]
    if os_filter:
        kwargs["os_filter"] = os_filter

    stat = wordlist_stats(**kwargs)
    if json_out:
        typer.echo(json.dumps(stat.to_dict(), ensure_ascii=False, indent=2))
    else:
        typer.echo(f"路径遍历字典：{stat.total} 条（去重后）")
        typer.echo(f"  目标文件 {stat.unique_targets} 个 / 编码 {len(stat.by_encoding)} 种")
        typer.echo(f"  分布 OS：{stat.by_os}")
        typer.echo(f"  回溯深度：{stat.by_level}")

    if out and not stats_only:
        count = write_wordlist(out, **kwargs)
        typer.echo(f"[OK] 已导出 {count} 条到 {out}")
    elif not stats_only:
        sample = build_traversal_wordlist(**kwargs)[:5]
        typer.echo("  样例：")
        for item in sample:
            typer.echo(f"    {item}")


@probe_app.command("all")
def all_probes(
    url: str = typer.Option(..., "--url", "-u", help="目标页面 URL"),
    param: str = typer.Option("file", "--param", "-p", help="路径遍历的参数名（无此参数则跳过）"),
    traversal_url: Optional[str] = typer.Option(
        None, "--traversal-url",
        help="路径遍历的注入点（缺省等于 --url；页面与接口不同域/不同路径时必须显式给）",
    ),
    authorized: bool = typer.Option(False, "--i-have-authorization", help="声明已获授权"),
    skip_traversal: bool = typer.Option(False, "--skip-traversal", help="只做头部/资源检查"),
    max_requests: int = typer.Option(120, "--max-requests", help="路径遍历请求上限"),
    delay: float = typer.Option(0.2, "--delay", help="请求间隔秒数"),
    out: Optional[str] = typer.Option(None, "--out", help="Markdown 输出路径"),
    insecure: bool = typer.Option(False, "--insecure", help="跳过 TLS 证书校验"),
) -> None:
    """一次跑完：响应头 + 外链资源 + 路径遍历分诊，产出报告段落。"""
    _guard(authorized)
    with _probe(url, timeout=10.0, delay=delay, max_requests=max_requests + 20, insecure=insecure) as client:
        resp = client.get(url)
        if resp.error:
            typer.echo(f"[FAIL] 请求失败：{resp.error}")
            raise typer.Exit(1)
        header_findings = analyze_headers(resp)
        asset_findings = analyze_assets(resp, client, probe_sourcemaps=True)

        traversal_result = None
        target_for_traversal = traversal_url or url
        if not skip_traversal:
            tester = TraversalTester(client)
            traversal_result = tester.run(
                target_for_traversal, param, tester.triage_payloads(limit=max_requests),
                max_requests=max_requests,
            )
        made = client.requests_made

    notes = list(_BOUNDARY_NOTES)
    if not skip_traversal:
        notes.insert(0, f"路径遍历注入点：{target_for_traversal}（参数 {param}）")

    text = render_probe_markdown(
        url=url,
        header_findings=header_findings,
        asset_findings=asset_findings,
        traversal_result=traversal_result,
        requests_made=made,
        notes=notes,
    )
    typer.echo(text)
    if out:
        Path(out).write_text(text, encoding="utf-8")
        typer.echo(f"[OK] 已写入 {out}")


__all__ = ["probe_app"]
