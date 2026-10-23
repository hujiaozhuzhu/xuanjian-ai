"""外链资源与 sourcemap 检查（v6.3）：SRI 缺失 / 源映射暴露 / 混合内容。

第三轮复盘的痛点之一：报告里写「第三方 CDN 需确认 SRI 与 CSP 有效性」，
但没有工具能给出确定结论。这里把「能判的」判掉，把「判不了」的明确标出来。
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from .headers_check import ProbeFinding

_SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE)
_LINK_TAG_RE = re.compile(r"<link\b([^>]*)>", re.IGNORECASE)
_ATTR_RE = re.compile(r"([\w:-]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))")
_SOURCEMAP_RE = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*([^\s*'\"<>]+)")


def _attrs(tag_body: str) -> dict:
    attrs: dict = {}
    for match in _ATTR_RE.finditer(tag_body or ""):
        name = match.group(1).lower()
        value = next((g for g in match.groups()[1:] if g is not None), "")
        attrs[name] = value
    return attrs


def find_sourcemap_refs(text: str) -> List[str]:
    """从 JS 正文提取 sourceMappingURL 引用（去重保序）。"""
    seen: dict = {}
    for match in _SOURCEMAP_RE.finditer(text or ""):
        ref = match.group(1).strip()
        if ref and not ref.startswith("data:"):
            seen.setdefault(ref, None)
    return list(seen)


def _same_host(base: str, target: str) -> bool:
    return urlsplit(base).netloc.lower() == urlsplit(target).netloc.lower()


def analyze_assets(
    response,
    probe: Optional[object] = None,
    *,
    probe_sourcemaps: bool = True,
    max_sourcemap_probes: int = 8,
) -> List[ProbeFinding]:
    """检查 HTML 的外链脚本、SRI、内联脚本与 sourcemap 暴露。

    Args:
        response: ProbeResponse（已取到的页面）
        probe: HttpProbe 实例；给出时才会实际请求 .map 文件（否则只报线索）
    """
    findings: List[ProbeFinding] = []
    html = getattr(response, "body", "") or ""
    page_url = getattr(response, "url", "") or ""
    if not html:
        return findings

    external: List[Tuple[str, dict]] = []
    inline_count = 0

    for match in _SCRIPT_TAG_RE.finditer(html):
        attrs = _attrs(match.group(1))
        src = attrs.get("src", "").strip()
        if not src:
            inline_count += 1
            continue
        absolute = urljoin(page_url, src)
        external.append((absolute, attrs))

    # ── SRI ──
    missing_integrity = [url for url, attrs in external if "integrity" not in attrs]
    cross_origin_missing = [
        url for url in missing_integrity if not _same_host(page_url, url)
    ]
    if cross_origin_missing:
        findings.append(ProbeFinding(
            id="probe.sri.missing-cross-origin",
            severity="HIGH",
            title="跨域外链脚本缺少 SRI 校验",
            evidence="; ".join(cross_origin_missing[:5]),
            advice="为每个跨域 script/link 增加 integrity + crossorigin 属性；"
                   "或把资源收敛到自有可控域名并配合 CSP。",
            cwe="CWE-353",
            category="ASSETS",
            extra={"count": str(len(cross_origin_missing))},
        ))
    same_origin_missing = [u for u in missing_integrity if _same_host(page_url, u)]
    if same_origin_missing and not cross_origin_missing:
        findings.append(ProbeFinding(
            id="probe.sri.missing-same-origin",
            severity="LOW",
            title="同源外链脚本未做 SRI（风险较低，但无法发现被替换）",
            evidence="; ".join(same_origin_missing[:5]),
            advice="关键脚本建议加 SRI；至少保证发布链路可校验（构建产物哈希）。",
            cwe="CWE-353",
            category="ASSETS",
            extra={"count": str(len(same_origin_missing))},
        ))

    # ── 混合内容 ──
    insecure = [u for u, _ in external if u.lower().startswith("http://")]
    for match in _LINK_TAG_RE.finditer(html):
        attrs = _attrs(match.group(1))
        href = attrs.get("href", "")
        if href.lower().startswith("http://"):
            insecure.append(urljoin(page_url, href))
    if insecure:
        findings.append(ProbeFinding(
            id="probe.mixed-content",
            severity="HIGH",
            title="页面引用了 http:// 明文资源（混合内容）",
            evidence="; ".join(insecure[:5]),
            advice="全部改为 https，并开启 HSTS 阻止降级。",
            cwe="CWE-319",
            category="ASSETS",
            extra={"count": str(len(insecure))},
        ))

    # ── 内联脚本（与 CSP 联动） ──
    if inline_count:
        findings.append(ProbeFinding(
            id="probe.inline-script.count",
            severity="INFO",
            title=f"页面含 {inline_count} 段内联脚本",
            evidence=f"共 {len(external)} 个外链脚本 / {inline_count} 段内联脚本",
            advice="若启用 CSP 需为内联脚本提供 nonce/hash，否则只能保留 unsafe-inline。",
            cwe="CWE-79",
            category="ASSETS",
            extra={"inline_scripts": str(inline_count)},
        ))

    # ── sourcemap ──
    refs = find_sourcemap_refs(html)
    if refs:
        findings.append(ProbeFinding(
            id="probe.sourcemap.referenced",
            severity="LOW",
            title="页面/脚本声明了 sourceMappingURL（源码可能可还原）",
            evidence="; ".join(refs[:5]),
            advice="生产环境移除 sourceMappingURL 注释或禁止 .map 公开访问。",
            cwe="CWE-540",
            category="SOURCE_MAP",
        ))

    if probe is not None and probe_sourcemaps:
        exposed = _probe_sourcemaps(probe, page_url, html, refs, max_sourcemap_probes)
        if exposed:
            findings.append(ProbeFinding(
                id="probe.sourcemap.exposed",
                severity="HIGH",
                title="sourcemap 文件可公开下载（前端源码泄露）",
                evidence="; ".join(exposed[:5]),
                advice="禁止 .map 对外访问（403/404），或仅在内网/鉴权后提供。",
                cwe="CWE-540",
                category="SOURCE_MAP",
                extra={"count": str(len(exposed))},
            ))

    return findings


def _probe_sourcemaps(
    probe, page_url: str, html: str, refs: List[str], limit: int
) -> List[str]:
    """实际请求 .map，返回确实可下载的 URL。"""
    candidates: List[str] = []
    for ref in refs:
        candidates.append(urljoin(page_url, ref))
    # 常见约定：xxx.js -> xxx.js.map
    for match in _SCRIPT_TAG_RE.finditer(html):
        attrs = _attrs(match.group(1))
        src = attrs.get("src", "").strip()
        if src and not src.startswith("data:"):
            absolute = urljoin(page_url, src)
            if absolute.lower().endswith(".js"):
                candidates.append(absolute + ".map")

    exposed: List[str] = []
    seen: dict = {}
    for url in candidates:
        if url in seen:
            continue
        seen[url] = None
        if len(exposed) >= limit or getattr(probe, "budget_left", 1) <= 0:
            break
        resp = probe.get(url, allow_redirects=False)
        if resp.error or resp.status != 200:
            continue
        head = (resp.body or "")[:200].lstrip()
        if head.startswith("{") and '"mappings"' in resp.body[:4096]:
            exposed.append(url)
    return exposed


__all__ = [
    "analyze_assets",
    "find_sourcemap_refs",
]
