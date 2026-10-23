"""探针结果渲染（v6.3）：把动态结论落成报告可直接引用的段落。

原则：动态结论必须可复述——每条都带「请求了什么 → 返回了什么」，
禁止只写「疑似存在 XX 风险」而没有证据行。
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence

from .headers_check import ProbeFinding

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _sorted_findings(findings: Sequence[ProbeFinding]) -> List[ProbeFinding]:
    return sorted(
        findings,
        key=lambda item: (_SEVERITY_ORDER.get(item.severity.upper(), 9), item.id),
    )


def _count_line(findings: Sequence[ProbeFinding]) -> str:
    counts: Dict[str, int] = {}
    for item in findings:
        counts[item.severity.upper()] = counts.get(item.severity.upper(), 0) + 1
    if not counts:
        return "无"
    ordered = sorted(counts.items(), key=lambda kv: _SEVERITY_ORDER.get(kv[0], 9))
    return " / ".join(f"{sev} {num}" for sev, num in ordered)


def render_probe_markdown(
    *,
    url: str,
    header_findings: Optional[Sequence[ProbeFinding]] = None,
    asset_findings: Optional[Sequence[ProbeFinding]] = None,
    traversal_result=None,
    requests_made: int = 0,
    notes: Optional[Sequence[str]] = None,
) -> str:
    """渲染动态探针 Markdown 段落。"""
    header_findings = list(header_findings or [])
    asset_findings = list(asset_findings or [])
    lines: List[str] = []

    lines.append("## 动态探针（在线确认项）")
    lines.append("")
    lines.append(f"- 目标：`{url}`")
    lines.append(f"- 实际请求数：{requests_made}（只读 GET，已限速）")
    lines.append(
        f"- 响应头/Cookie：{_count_line(header_findings)}；"
        f"外链资源/sourcemap：{_count_line(asset_findings)}"
    )
    lines.append("")

    all_findings = _sorted_findings([*header_findings, *asset_findings])
    if all_findings:
        lines.append("| 等级 | 结论 | 证据 |")
        lines.append("|---|---|---|")
        for item in all_findings:
            evidence = (item.evidence or "").replace("|", "/").replace("\n", " ")[:160]
            lines.append(f"| {item.severity} | {item.title} | `{evidence}` |")
        lines.append("")
        lines.append("修复建议：")
        for item in all_findings:
            if item.severity.upper() in ("CRITICAL", "HIGH", "MEDIUM"):
                lines.append(f"- **{item.title}**：{item.advice}")
        lines.append("")
    else:
        lines.append("本组检查未发现可确认的响应头/Cookie/资源类问题。")
        lines.append("")

    # ── 路径遍历 ──
    if traversal_result is not None:
        lines.append("### 路径遍历验证")
        lines.append("")
        tested = getattr(traversal_result, "tested", 0)
        hits = list(getattr(traversal_result, "hits", []) or [])
        baseline_status = getattr(traversal_result, "baseline_status", 0)
        baseline_len = getattr(traversal_result, "baseline_len", 0)
        lines.append(
            f"- 基线：HTTP {baseline_status}，正文 {baseline_len} 字节；已测载荷 {tested} 条"
        )
        if hits:
            lines.append(f"- 结论：**确认可读取目标文件（{len(hits)} 项）**")
            lines.append("")
            lines.append("| 目标文件 | 状态 | 命中特征 | 载荷 |")
            lines.append("|---|---|---|---|")
            for hit in hits:
                payload = hit.payload.replace("|", "/")[:120]
                lines.append(
                    f"| `{hit.target}` | {hit.status} | {hit.marker_desc} | `{payload}` |"
                )
            lines.append("")
            lines.append("证据片段：")
            for hit in hits[:3]:
                lines.append(f"- `{hit.evidence}`")
            lines.append("")
            lines.append(
                "修复建议：对用户可控的文件路径参数做白名单校验（禁止 `..`、"
                "禁止绝对路径），解析后用 `realpath` 确认仍在允许根目录内；"
                "禁止把原始异常与文件系统路径回显给前端。"
            )
        else:
            reason = getattr(traversal_result, "stopped_reason", "") or "未命中"
            lines.append(f"- 结论：本次未确认可遍历（{reason}）")
            lines.append(
                "- 注意：未命中 ≠ 不可遍历。只证明了「这 %d 条载荷在这个参数上无效」，"
                "参数名、入口路径、WAF 拦截都可能让结果失真。" % tested
            )
        lines.append("")

    if notes:
        lines.append("### 探针边界说明")
        lines.append("")
        for note in notes:
            lines.append(f"- {note}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def probe_report_to_dict(
    *,
    url: str,
    header_findings: Optional[Sequence[ProbeFinding]] = None,
    asset_findings: Optional[Sequence[ProbeFinding]] = None,
    traversal_result=None,
    requests_made: int = 0,
) -> Dict[str, object]:
    """JSON 版探针结果（供 Web/MCP 消费）。"""
    header_findings = list(header_findings or [])
    asset_findings = list(asset_findings or [])
    payload: Dict[str, object] = {
        "target": url,
        "requests_made": requests_made,
        "findings": [item.to_dict() for item in _sorted_findings([*header_findings, *asset_findings])],
        "counts": {
            "header": len(header_findings),
            "assets": len(asset_findings),
            "traversal_hits": len(getattr(traversal_result, "hits", []) or []) if traversal_result else 0,
        },
    }
    if traversal_result is not None:
        payload["traversal"] = traversal_result.to_dict()
    return payload


__all__ = [
    "probe_report_to_dict",
    "render_probe_markdown",
]
