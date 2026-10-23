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
from ..probe.auth import AuthProbe
from ..probe.dirs import BACKUP_EXTENSIONS, DirectoryScanner, build_paths
from ..probe.guard import AuthorizationError, require_authorization
from ..probe.headers_check import analyze_headers
from ..probe.http import HttpProbe
from ..probe.logic_plan import build_logic_plan, render_plan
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
            # json 模式下 stdout 必须保持纯净可解析：进度类输出一律走 stderr
            typer.echo(
                f"[INFO] 分诊采样 {len(payloads)} 条载荷（全量字典 {wordlist_stats().total} 条）",
                err=json_out,
            )
        else:
            payloads = list(iter_traversal_payloads())
            typer.echo(
                f"[INFO] 全量字典 {len(payloads)} 条，请求上限 {max_requests} 条",
                err=json_out,
            )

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


def _write_json(path: str, payload) -> None:
    Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    typer.echo(f"[OK] JSON 已写入 {path}")


@probe_app.command("dirs")
def dirs(
    url: str = typer.Option(..., "--url", "-u", help="站点根 URL（如 https://x/）"),
    authorized: bool = typer.Option(False, "--i-have-authorization", help="声明已获授权"),
    wordlist: Optional[str] = typer.Option(
        None, "--wordlist", "-w", help="外部字典（每行一个路径，替换内置字典）"
    ),
    ext: str = typer.Option(
        "", "--ext",
        help="对无扩展名基础路径追加的后缀（逗号分隔）；给 all 则用内置备份后缀集合",
    ),
    max_requests: int = typer.Option(300, "--max-requests", help="请求硬上限"),
    delay: float = typer.Option(0.2, "--delay", help="请求间隔秒数"),
    baseline_samples: int = typer.Option(3, "--baseline-samples", help="软 404 基线采样数"),
    out: Optional[str] = typer.Option(None, "--out", help="Markdown 结论输出路径"),
    json_out: Optional[str] = typer.Option(None, "--out-json", help="JSON 输出路径（供 report build 使用）"),
    insecure: bool = typer.Option(False, "--insecure", help="跳过 TLS 证书校验"),
) -> None:
    """目录/接口探测：先用随机 token 建软 404 基线，再判候选路径是否真实存在。"""
    _guard(authorized)

    if wordlist:
        file_path = Path(wordlist)
        if not file_path.is_file():
            typer.echo(f"[FAIL] 字典不存在: {wordlist}")
            raise typer.Exit(1)
        base_paths = [
            line.strip()
            for line in file_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    else:
        base_paths = None

    if ext.strip().lower() == "all":
        extensions = list(BACKUP_EXTENSIONS)
    elif ext:
        extensions = [
            item if item.startswith(".") else "." + item
            for item in (part.strip() for part in ext.split(","))
            if item
        ]
    else:
        extensions = []

    paths = build_paths(base_paths, extensions=extensions)
    typer.echo(f"[INFO] 待测路径 {len(paths)} 条；请求上限 {max_requests}")

    with _probe(url, timeout=10.0, delay=delay, max_requests=max_requests, insecure=insecure) as client:
        scanner = DirectoryScanner(client, baseline_samples=baseline_samples)
        result = scanner.run(url, paths, max_requests=max_requests)
        made = client.requests_made

    baseline = result.baseline
    typer.echo(
        f"[INFO] 基线：HTTP {baseline.status}，正文约 {baseline.typical_length} 字节，"
        f"软 404：{'是' if baseline.soft_404 else '否'}"
    )
    typer.echo(f"[INFO] 已测 {result.tested} 条，命中 {len(result.hits)} 条（请求 {made} 次）")
    for hit in result.hits:
        typer.echo(
            f"  [{hit.severity:6}] {hit.status} {hit.path:<46} {hit.kind:<18} {hit.title[:40]}"
        )

    if out:
        lines = [f"## 目录/接口探测（{url}）", ""]
        lines.append(
            f"- 基线：HTTP {baseline.status}，正文 {baseline.typical_length} 字节，"
            f"软 404：{'是' if baseline.soft_404 else '否'}"
        )
        lines.append(f"- 已测 {result.tested} 条路径，命中 {len(result.hits)} 条")
        lines.append("")
        if result.hits:
            lines.append("| 等级 | 路径 | 状态 | 类型 | 标题 |")
            lines.append("|---|---|---|---|---|")
            for hit in result.hits:
                title = hit.title.replace("|", "/")
                lines.append(
                    f"| {hit.severity} | `{hit.path}` | {hit.status} | {hit.kind} | {title} |"
                )
        else:
            lines.append("未发现可确认存在的路径（软 404 基线已排除错误页）。")
        Path(out).write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
        typer.echo(f"[OK] 已写入 {out}")

    if json_out:
        _write_json(json_out, result.to_dict())


@probe_app.command("auth")
def auth(
    url: str = typer.Option(..., "--url", "-u", help="登录页 URL"),
    data: str = typer.Option(
        ..., "--data", "-d",
        help="表单模板，如 'username={username}&password={password}'",
    ),
    authorized: bool = typer.Option(False, "--i-have-authorization", help="声明已获授权"),
    username: str = typer.Option("admin", "--username", help="用于错误口令探测的账号名"),
    password: Optional[str] = typer.Option(
        None, "--password", help="有效口令（仅用于会话固定检查，可选）"
    ),
    attempts: int = typer.Option(3, "--attempts", help="错误口令尝试次数（超过 3 次需 --accept-lockout-risk）"),
    accept_lockout_risk: bool = typer.Option(
        False, "--accept-lockout-risk", help="确认接受账号被锁定的风险"
    ),
    delay: float = typer.Option(0.5, "--delay", help="请求间隔秒数"),
    out: Optional[str] = typer.Option(None, "--out", help="Markdown 结论输出路径"),
    json_out: Optional[str] = typer.Option(None, "--out-json", help="JSON 输出路径"),
    insecure: bool = typer.Option(False, "--insecure", help="跳过 TLS 证书校验"),
) -> None:
    """认证类黑盒检查：口令次数限制、验证码、账号锁定、会话固定。"""
    _guard(authorized)

    fixation_client = None
    try:
        with _probe(url, timeout=10.0, delay=delay, max_requests=40, insecure=insecure) as client:
            if password:
                fixation_client = HttpProbe(
                    timeout=10.0, delay=delay, max_requests=10, verify_tls=not insecure
                )
            tester = AuthProbe(client, fixation_probe=fixation_client)
            try:
                result = tester.run(
                    url, data,
                    username=username,
                    password=password,
                    attempts=attempts,
                    accept_lockout_risk=accept_lockout_risk,
                )
            except ValueError as exc:
                typer.echo(f"[FAIL] {exc}")
                raise typer.Exit(1)
            made = client.requests_made
    finally:
        if fixation_client is not None:
            fixation_client.close()

    typer.echo(
        f"[INFO] 表单：{'检出' if result.login_form.has_password_field else '未检出'}；"
        f"验证码：{'有' if result.login_form.captcha_present else '无'}；"
        f"错误口令 {result.rate_limit.attempts} 次；判定 {result.rate_limit.verdict}"
    )
    for item in result.findings:
        typer.echo(f"  [{item.severity:6}] {item.title} —— {item.evidence[:90]}")

    text = render_probe_markdown(
        url=url,
        header_findings=result.findings,
        requests_made=made,
        notes=(
            "本检查只用错误口令，出现锁定信号即停手。",
            "验证码若为服务端校验且一次性，则频次压测无意义（已单独标注）。",
        ),
    )
    if out:
        Path(out).write_text(text, encoding="utf-8")
        typer.echo(f"[OK] 已写入 {out}")
    else:
        typer.echo("")
        typer.echo(text)

    if json_out:
        _write_json(json_out, result.to_dict())


@probe_app.command("logic-plan")
def logic_plan(
    url: str = typer.Option("", "--url", "-u", help="站点根 URL（写入用例上下文，可选）"),
    endpoint: str = typer.Option("", "--endpoint", "-e", help="关注的业务接口（可选）"),
    param: str = typer.Option("", "--param", "-p", help="关注的参数名（可选）"),
    kinds: str = typer.Option("", "--kinds", help="只生成指定用例，逗号分隔（如 L-01,L-04）"),
    out: Optional[str] = typer.Option(None, "--out", help="Markdown 输出路径"),
) -> None:
    """生成业务逻辑人工验证计划（完全离线，不联网、不需授权）。"""
    selected = [item.strip() for item in kinds.split(",") if item.strip()] if kinds else None
    cases = build_logic_plan(base_url=url, endpoint=endpoint, param=param, kinds=selected)
    text = render_plan(cases)
    if out:
        Path(out).write_text(text, encoding="utf-8")
        typer.echo(f"[OK] 已生成 {len(cases)} 组用例 → {out}")
    else:
        typer.echo(text)


__all__ = ["probe_app"]
