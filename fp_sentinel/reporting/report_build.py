"""报告构建（v6.4）：把静态结果 + 主题聚合 + 动态探针焊成一份可直接交付的 HTML。

第三轮遗留项「报告 DOCX/HTML 专业版，现在还是 Markdown 合规报告」。
选择 HTML 而不是 DOCX 的理由：
- DOCX 需要额外依赖（本机未装 python-docx），且渲染链路长；
- HTML 单文件可直接打印成 PDF，排版可控，也便于贴进工单系统。

内容顺序（固定）：
    结论摘要 → ① 硬编码 → ② 弱加密 → ③ 构造链 → 主题详情
    → 动态探针 → 人工验证计划 → 覆盖率与免责 → 附录明细
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence

from ..reporting.categorize import SECTION_ORDER, SECTION_TITLES, group_findings
from ..reporting.themes import build_themes

_SEVERITY_CLASS = {
    "CRITICAL": "sev-crit",
    "HIGH": "sev-high",
    "MEDIUM": "sev-med",
    "LOW": "sev-low",
    "INFO": "sev-info",
}

_CSS = """
:root{
  --bg:#f4f5f7; --surface:#ffffff; --surface-2:#fafbfc;
  --ink:#1b2430; --ink-2:#4a5563; --ink-3:#78828f;
  --line:#dfe3e8; --line-strong:#c3cad3;
  --brand:#1f4e79; --brand-soft:#e8eff6;
  --sev-crit:#8f1d18; --sev-high:#a1500a; --sev-med:#7a5c00;
  --sev-low:#3d6316; --sev-info:#4a5563;
  --radius:6px; --mono:"Cascadia Mono","Consolas","SFMono-Regular",monospace;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
  font-family:-apple-system,"Segoe UI","Noto Sans SC","Microsoft YaHei",sans-serif;
  font-size:14px;line-height:1.7}
.page{max-width:980px;margin:0 auto;padding:40px 32px 80px;background:var(--surface)}
h1{font-size:26px;margin:0 0 6px;letter-spacing:.2px}
h2{font-size:19px;margin:38px 0 12px;padding-bottom:8px;border-bottom:2px solid var(--brand)}
h3{font-size:15px;margin:24px 0 8px;color:var(--brand)}
h4{font-size:13px;margin:16px 0 6px;color:var(--ink-2)}
p{margin:8px 0}
.meta{color:var(--ink-2);font-size:12.5px}
.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px 24px;
  margin:18px 0 0;padding:16px;background:var(--surface-2);border:1px solid var(--line);border-radius:var(--radius)}
.meta-grid div{font-size:12.5px;color:var(--ink-2)}
.meta-grid b{display:block;color:var(--ink);font-size:12px;font-weight:600;margin-bottom:2px}
table{width:100%;border-collapse:collapse;margin:12px 0;font-size:12.5px}
th{text-align:left;background:var(--surface-2);color:var(--ink-2);font-weight:600;
  border-bottom:1px solid var(--line-strong);padding:8px 10px;white-space:nowrap}
td{border-bottom:1px solid var(--line);padding:8px 10px;vertical-align:top}
tr:last-child td{border-bottom:none}
code,.mono{font-family:var(--mono);font-size:12px}
td code{background:var(--surface-2);padding:1px 5px;border-radius:3px;word-break:break-all}
.badge{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;
  font-weight:600;letter-spacing:.3px;border:1px solid currentColor}
.sev-crit{color:var(--sev-crit)} .sev-high{color:var(--sev-high)}
.sev-med{color:var(--sev-med)} .sev-low{color:var(--sev-low)} .sev-info{color:var(--sev-info)}
.kpi{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
.kpi div{flex:1 1 150px;border:1px solid var(--line);border-radius:var(--radius);
  padding:12px 14px;background:var(--surface-2)}
.kpi span{display:block;font-size:11.5px;color:var(--ink-3);margin-bottom:4px}
.kpi b{font-size:20px;font-weight:650}
.theme{border:1px solid var(--line);border-left:3px solid var(--brand);border-radius:var(--radius);
  padding:14px 18px;margin:14px 0;background:var(--surface)}
.theme h3{margin-top:0}
.theme dl{margin:0}
.theme dt{font-size:11.5px;color:var(--ink-3);margin-top:10px;text-transform:uppercase;letter-spacing:.6px}
.theme dd{margin:2px 0 0}
ol,ul{margin:8px 0 8px 20px;padding:0}
li{margin:3px 0}
.empty{color:var(--ink-3);font-style:normal;background:var(--surface-2);
  border:1px dashed var(--line-strong);border-radius:var(--radius);padding:10px 14px;font-size:12.5px}
.note{border-left:3px solid var(--line-strong);background:var(--surface-2);
  padding:10px 14px;margin:12px 0;font-size:12.5px;color:var(--ink-2)}
.footer{margin-top:44px;padding-top:14px;border-top:1px solid var(--line);
  color:var(--ink-3);font-size:11.5px}
.page-break{page-break-before:always}
@media print{
  body{background:var(--surface);font-size:11.5px}
  .page{max-width:none;padding:0}
  h2{page-break-after:avoid}
  table{page-break-inside:auto}
  tr{page-break-inside:avoid}
}
"""


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _sev(value: str) -> str:
    return _SEVERITY_CLASS.get(str(value).upper(), "sev-info")


def _field(finding: Any, name: str) -> str:
    if isinstance(finding, dict):
        value = finding.get(name)
    else:
        value = getattr(finding, name, None)
    return "" if value is None else str(value)


def _severity(finding: Any) -> str:
    raw = finding.get("severity") if isinstance(finding, dict) else getattr(finding, "severity", "")
    return str(getattr(raw, "value", raw) or "INFO").upper()


def _location(finding: Any) -> str:
    path = _field(finding, "file_path") or _field(finding, "file")
    line = _field(finding, "line_start") or _field(finding, "line")
    name = path.replace("\\", "/").rsplit("/", 1)[-1] if path else "-"
    return f"{name}:{line}" if line and line not in ("0", "None") else name


def _load_findings(results_file: Optional[str]) -> List[Any]:
    if not results_file:
        return []
    with open(results_file, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if isinstance(payload, dict):
        return list(payload.get("findings", []) or [])
    return list(payload or [])


def _load_json(path: Optional[str]) -> Dict[str, Any]:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, dict) else {}


@dataclass
class ReportBundle:
    """一次报告构建所需的全部输入。"""

    title: str = "代码审计报告"
    target: str = ""
    project: str = ""
    generated_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"))
    tool_version: str = ""
    findings: List[Any] = field(default_factory=list)
    probe: Dict[str, Any] = field(default_factory=dict)
    manifest: Dict[str, Any] = field(default_factory=dict)
    logic_markdown: str = ""
    extra_notes: List[str] = field(default_factory=list)


def _render_meta(bundle: ReportBundle) -> str:
    rows = [
        ("项目", bundle.project or bundle.target or "未命名"),
        ("审计对象", bundle.target or "—"),
        ("生成时间", bundle.generated_at),
        ("工具版本", bundle.tool_version or "—"),
        ("规则哈希", str(bundle.manifest.get("execution_manifest", {}).get("rules_hash", "—"))[:16]),
        ("执行清单", str(bundle.manifest.get("execution_manifest", {}).get("run_id", "—"))[:18]),
    ]
    cells = "".join(f"<div><b>{_esc(k)}</b>{_esc(v)}</div>" for k, v in rows)
    return f'<div class="meta-grid">{cells}</div>'


def _render_findings_table(findings: Sequence[Any]) -> str:
    if not findings:
        return '<div class="empty">本节未发现。</div>'
    rows = []
    for item in findings:
        rows.append(
            "<tr>"
            f'<td><span class="badge {_sev(_severity(item))}">{_esc(_severity(item))}</span></td>'
            f"<td><code>{_esc(_field(item, 'rule_id'))}</code></td>"
            f"<td>{_esc(_location(item))}</td>"
            f"<td>{_esc(_field(item, 'message'))}</td>"
            "</tr>"
        )
    return (
        "<table><thead><tr><th>等级</th><th>规则</th><th>位置</th><th>说明</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_themes(themes_report) -> str:
    blocks: List[str] = []
    for theme in themes_report.nonempty:
        locations = "".join(f"<li><code>{_esc(loc)}</code></li>" for loc in theme.locations)
        verifies = "".join(f"<li>{_esc(step)}</li>" for step in theme.verify)
        blocks.append(
            f'<div class="theme"><h3>{_esc(theme.title)}'
            f' <span class="badge {_sev(theme.severity)}">{_esc(theme.severity)}</span>'
            f" <span class=\"meta\">{theme.count} 处</span></h3>"
            f"<dl><dt>结论</dt><dd>{_esc(theme.conclusion)}</dd>"
            f"<dt>影响</dt><dd>{_esc(theme.why)}</dd>"
            f"<dt>命中位置</dt><dd><ul>{locations}</ul></dd>"
            f"<dt>黑盒验证动作</dt><dd><ol>{verifies}</ol></dd></dl></div>"
        )
    if not blocks:
        return '<div class="empty">未形成问题主题（0 命中不等于安全，须按检查单人工确认）。</div>'
    return "".join(blocks)


def _render_probe(probe: Dict[str, Any]) -> str:
    if not probe:
        return '<div class="empty">本次未执行动态探针（需显式 --url 且声明授权）。</div>'
    parts: List[str] = []
    findings = probe.get("findings") or []
    if findings:
        rows = []
        for item in findings:
            rows.append(
                "<tr>"
                f'<td><span class="badge {_sev(item.get("severity", "INFO"))}">'
                f'{_esc(item.get("severity", "INFO"))}</span></td>'
                f"<td>{_esc(item.get('title', ''))}</td>"
                f"<td><code>{_esc(item.get('evidence', ''))}</code></td>"
                f"<td>{_esc(item.get('advice', ''))}</td>"
                "</tr>"
            )
        parts.append(
            "<table><thead><tr><th>等级</th><th>结论</th><th>证据</th><th>修复建议</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
    else:
        parts.append('<div class="empty">响应头/资源类检查未发现问题。</div>')

    traversal = probe.get("traversal") or {}
    if traversal:
        if traversal.get("hits"):
            rows = []
            for hit in traversal["hits"]:
                rows.append(
                    "<tr>"
                    f"<td><code>{_esc(hit.get('target', ''))}</code></td>"
                    f"<td>{_esc(hit.get('status', ''))}</td>"
                    f"<td>{_esc(hit.get('marker_desc', ''))}</td>"
                    f"<td><code>{_esc(hit.get('payload', ''))}</code></td>"
                    "</tr>"
                )
            parts.append("<h4>路径遍历（确认可读取）</h4>")
            parts.append(
                "<table><thead><tr><th>目标文件</th><th>状态</th><th>命中特征</th><th>载荷</th></tr></thead>"
                f"<tbody>{''.join(rows)}</tbody></table>"
            )
        else:
            parts.append(
                f'<div class="note">路径遍历：未命中（已测 {_esc(traversal.get("tested", 0))} 条载荷，'
                f'{_esc(traversal.get("stopped_reason", ""))}）。'
                "未命中不等于不可遍历。</div>"
            )

    dirs = probe.get("dirs") or {}
    if dirs:
        baseline = dirs.get("baseline") or {}
        head = (
            f"基线 HTTP {_esc(baseline.get('status', '?'))}，"
            f"正文 {_esc(baseline.get('typical_length', '?'))} 字节，"
            f"软 404：{'是' if baseline.get('soft_404') else '否'}；"
            f"已测 {_esc(dirs.get('tested', 0))} 条路径"
        )
        parts.append(f"<h4>目录/接口探测</h4><div class=\"meta\">{head}</div>")
        hits = dirs.get("hits") or []
        if hits:
            rows = []
            for hit in hits:
                rows.append(
                    "<tr>"
                    f'<td><span class="badge {_sev(hit.get("severity", "INFO"))}">'
                    f'{_esc(hit.get("severity", "INFO"))}</span></td>'
                    f"<td><code>{_esc(hit.get('path', ''))}</code></td>"
                    f"<td>{_esc(hit.get('status', ''))}</td>"
                    f"<td>{_esc(hit.get('kind', ''))}</td>"
                    f"<td>{_esc(hit.get('title', ''))}</td>"
                    "</tr>"
                )
            parts.append(
                "<table><thead><tr><th>等级</th><th>路径</th><th>状态</th><th>类型</th><th>标题</th></tr></thead>"
                f"<tbody>{''.join(rows)}</tbody></table>"
            )
        else:
            parts.append('<div class="empty">未发现可确认存在的路径。</div>')

    auth = probe.get("auth") or {}
    if auth:
        rate = auth.get("rate_limit") or {}
        form = auth.get("login_form") or {}
        parts.append("<h4>认证类检查</h4>")
        parts.append(
            '<div class="meta">'
            f"表单：{'检出' if form.get('has_password_field') else '未检出'}；"
            f"验证码：{'有' if (form.get('captcha_field') or form.get('captcha_image')) else '无'}；"
            f"错误口令尝试 {_esc(rate.get('attempts', 0))} 次；"
            f"判定 {_esc(rate.get('verdict', 'unknown'))}</div>"
        )
        for item in (auth.get("findings") or []):
            parts.append(
                f'<div class="note"><b>{_esc(item.get("title", ""))}</b>'
                f'（{_esc(item.get("severity", ""))}）：{_esc(item.get("evidence", ""))}</div>'
            )
        fixation = auth.get("session_fixation") or {}
        if fixation:
            parts.append(
                '<div class="meta">会话固定：'
                f"{'未更换会话标识（存在风险）' if fixation.get('vulnerable') else '登录后会话标识已更换或未取到可比对值'}"
                "</div>"
            )
    return "".join(parts)


def build_html_report(bundle: ReportBundle) -> str:
    """生成单文件 HTML 报告。"""
    themes_report = build_themes(bundle.findings)
    sectioned = group_findings(bundle.findings)

    counts: Dict[str, int] = {}
    for item in bundle.findings:
        counts[_severity(item)] = counts.get(_severity(item), 0) + 1

    kpi = (
        '<div class="kpi">'
        f"<div><span>机检命中（独立位置）</span><b>{themes_report.total_findings}</b></div>"
        f"<div><span>问题主题</span><b>{len(themes_report.nonempty)}</b></div>"
        f"<div><span>CRITICAL</span><b class=\"sev-crit\">{counts.get('CRITICAL', 0)}</b></div>"
        f"<div><span>HIGH</span><b class=\"sev-high\">{counts.get('HIGH', 0)}</b></div>"
        f"<div><span>MEDIUM</span><b class=\"sev-med\">{counts.get('MEDIUM', 0)}</b></div>"
        "</div>"
    )

    summary_rows = "".join(
        "<tr>"
        f'<td><span class="badge {_sev(theme.severity)}">{_esc(theme.severity)}</span></td>'
        f"<td>{_esc(theme.title)}</td>"
        f"<td>{theme.count}</td>"
        f"<td>{_esc(theme.conclusion)}</td>"
        "</tr>"
        for theme in themes_report.nonempty
    )
    summary = (
        "<table><thead><tr><th>等级</th><th>问题主题</th><th>处数</th><th>结论</th></tr></thead>"
        f"<tbody>{summary_rows}</tbody></table>"
        if summary_rows
        else '<div class="empty">本次机检未命中任何规则。0 命中不等于安全。</div>'
    )

    sections_html: List[str] = []
    for key in SECTION_ORDER:
        items = sectioned.sections[key]
        sections_html.append(f"<h2>{_esc(SECTION_TITLES[key])}</h2>")
        sections_html.append(_render_findings_table(items))

    coverage = bundle.manifest.get("coverage") or {}
    coverage_html = '<div class="empty">未提供覆盖率信息（缺少 sidecar manifest）。</div>'
    if coverage:
        uncovered = coverage.get("uncovered") or []
        libs = coverage.get("vendor_libraries") or []
        rows = "".join(
            f"<li>{_esc(item)}</li>" for item in uncovered
        ) or "<li>无</li>"
        lib_rows = "".join(
            f"<li>{_esc(lib.get('library'))}@{_esc(lib.get('version') or '版本未知')}</li>" for lib in libs
        ) or "<li>无</li>"
        coverage_html = (
            '<div class="meta">'
            f"业务文件 {_esc(coverage.get('business_files', 0))} 个；"
            f"分离库文件 {_esc(coverage.get('vendor_files', 0))} 个；"
            f"HTML 内联页 {_esc(coverage.get('html_files', 0))} 个；"
            f"压缩产物 {_esc(coverage.get('minified_files', 0))} 个</div>"
            f"<h4>识别到的第三方组件</h4><ul>{lib_rows}</ul>"
            f"<h4>未覆盖 / 须人工确认</h4><ul>{rows}</ul>"
        )

    notes = "".join(f"<li>{_esc(note)}</li>" for note in bundle.extra_notes)
    notes_html = f"<ul>{notes}</ul>" if notes else ""

    logic_html = (
        f'<pre class="mono" style="white-space:pre-wrap">{_esc(bundle.logic_markdown)}</pre>'
        if bundle.logic_markdown
        else '<div class="empty">未生成人工验证计划（probe logic-plan 可生成）。</div>'
    )

    title = _esc(bundle.title)
    return f"""<!DOCTYPE html>
<html lang="zh-CN"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>{_CSS}</style>
</head><body><div class="page">
<h1>{title}</h1>
<div class="meta">玄鉴 fp_sentinel · 静态审计 + 动态确认 · 本报告由工具生成，结论须经人工复核</div>
{_render_meta(bundle)}

<h2>一、结论摘要</h2>
{kpi}
<p class="meta">命中条数按「独立位置」统计：同一行被多条规则命中只计一次，全部规则 ID 保留在附录。</p>
{summary}

<h2 class="page-break">二、分层明细（硬编码 → 弱加密 → 构造链）</h2>
{''.join(sections_html)}

<h2 class="page-break">三、问题主题详情</h2>
<p class="meta">逐条命中收敛为主题，每条附黑盒验证动作——静态结论必须能落到可执行确认。</p>
{_render_themes(themes_report)}

<h2 class="page-break">四、动态探针（在线确认项）</h2>
<p class="meta">仅在显式授权下执行；只发只读请求，已限速。</p>
{_render_probe(bundle.probe)}

<h2 class="page-break">五、人工验证计划（不可机检项）</h2>
{logic_html}

<h2 class="page-break">六、覆盖率与免责</h2>
{coverage_html}
<div class="note">
本报告的「未发现」只代表当前规则集 + 当前技术栈下未命中，
不构成「不存在漏洞」的结论。前端场景机检信息量有限，动态项与业务逻辑项须人工确认。
</div>
{notes_html}

<h2>附录：全部命中明细</h2>
{_render_findings_table(bundle.findings)}

<div class="footer">
生成于 {_esc(bundle.generated_at)} · 玄鉴 fp_sentinel {_esc(bundle.tool_version or '')}<br>
本文件为自包含 HTML，可直接浏览器打印为 PDF（A4，建议开启「背景图形」）。
</div>
</div></body></html>
"""


def build_markdown_report(bundle: ReportBundle) -> str:
    """纯 Markdown 版（便于贴工单/进 Git）。"""
    themes_report = build_themes(bundle.findings)
    sectioned = group_findings(bundle.findings)
    lines: List[str] = [f"# {bundle.title}", ""]
    lines.append(f"- 审计对象：`{bundle.target or '—'}`")
    lines.append(f"- 生成时间：{bundle.generated_at}")
    lines.append(f"- 工具版本：{bundle.tool_version or '—'}")
    lines.append("")
    lines.append("## 一、结论摘要")
    lines.append("")
    lines.append(themes_report.render_markdown())
    for key in SECTION_ORDER:
        lines.append(f"## {SECTION_TITLES[key]}")
        lines.append("")
        items = sectioned.sections[key]
        if not items:
            lines.append("（本节未发现）")
            lines.append("")
            continue
        lines.append("| 等级 | 规则 | 位置 | 说明 |")
        lines.append("|---|---|---|---|")
        for item in items:
            lines.append(
                f"| {_severity(item)} | `{_field(item, 'rule_id')}` | `{_location(item)}` | "
                f"{_field(item, 'message').replace('|', '/')} |"
            )
        lines.append("")
    if bundle.logic_markdown:
        lines.append(bundle.logic_markdown)
    for note in bundle.extra_notes:
        lines.append(f"> {note}")
    return "\n".join(lines).rstrip() + "\n"


def write_report(path: str, bundle: ReportBundle, *, fmt: str = "html") -> str:
    text = build_html_report(bundle) if fmt == "html" else build_markdown_report(bundle)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return path


__all__ = [
    "ReportBundle",
    "build_html_report",
    "build_markdown_report",
    "write_report",
]
