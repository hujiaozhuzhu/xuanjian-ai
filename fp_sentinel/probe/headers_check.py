"""响应头与 Cookie 属性检查（v6.3）：静态 JS 判不了的那一半。

对应第三轮复盘「还差」清单里「CSP/SRI、Secure/HttpOnly/SameSite 要读响应头」。
本模块只看一次响应，不做任何攻击性动作。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

CREDENTIAL_COOKIE_TOKENS = (
    "pass", "pwd", "dlmm", "jzmm", "mm", "token", "auth", "sid", "sess",
    "jwt", "credential", "login", "uid", "user",
)

_VERSION_DISCLOSURE_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")


@dataclass
class ProbeFinding:
    """动态探针的单项结论。

    与静态 ScanResult 区分开：这类结论来自「这次响应确实返回了什么」，
    证据必须是可复述的响应头原文，不能靠推断。
    """

    id: str
    severity: str
    title: str
    evidence: str
    advice: str
    cwe: str = ""
    category: str = ""
    extra: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, str]:
        payload = {
            "id": self.id,
            "severity": self.severity,
            "title": self.title,
            "evidence": self.evidence,
            "advice": self.advice,
            "cwe": self.cwe,
            "category": self.category,
        }
        payload.update(self.extra)
        return payload


def parse_csp(value: str) -> Dict[str, List[str]]:
    """把 CSP 拆成 {directive: [sources]}，全部小写。"""
    directives: Dict[str, List[str]] = {}
    for part in (value or "").split(";"):
        part = part.strip()
        if not part:
            continue
        pieces = part.split()
        name = pieces[0].lower()
        directives[name] = [p.lower() for p in pieces[1:]]
    return directives


def _script_sources(directives: Dict[str, List[str]]) -> List[str]:
    return directives.get("script-src", directives.get("default-src", []))


def parse_set_cookie(raw: str) -> Tuple[str, Dict[str, str]]:
    """解析单条 Set-Cookie → (name, {value, secure, httponly, samesite, domain, path})。"""
    parts = [p.strip() for p in (raw or "").split(";") if p.strip()]
    if not parts:
        return "", {}
    name, _, value = parts[0].partition("=")
    attrs: Dict[str, str] = {"value": value}
    for attr in parts[1:]:
        key, _, val = attr.partition("=")
        attrs[key.strip().lower()] = val.strip() or "true"
    return name.strip(), attrs


def _looks_like_credential(name: str) -> bool:
    low = (name or "").lower()
    return any(token in low for token in CREDENTIAL_COOKIE_TOKENS)


def analyze_headers(response) -> List[ProbeFinding]:
    """基于一次响应给出头部/Cookie 类结论。"""
    findings: List[ProbeFinding] = []
    url = getattr(response, "url", "") or ""
    is_https = urlsplit(url).scheme.lower() == "https"
    header = getattr(response, "header", lambda _n, _d="": "")

    # ── CSP ──
    csp = header("content-security-policy")
    if not csp:
        findings.append(ProbeFinding(
            id="probe.csp.missing",
            severity="MEDIUM",
            title="未配置 CSP（Content-Security-Policy）",
            evidence="响应头中无 content-security-policy",
            advice="至少配置 default-src 'self'；script-src 不使用 unsafe-inline/unsafe-eval；"
                   "加入 frame-ancestors 'none' 与 base-uri 'self'。",
            cwe="CWE-693",
            category="HEADERS",
        ))
    else:
        directives = parse_csp(csp)
        sources = _script_sources(directives)
        if "'unsafe-inline'" in sources:
            findings.append(ProbeFinding(
                id="probe.csp.unsafe-inline",
                severity="MEDIUM",
                title="CSP 允许 unsafe-inline（内联脚本可执行）",
                evidence=f"script-src {' '.join(sources) or '(空)'}",
                advice="改用 nonce/hash 放行必要内联脚本，移除 'unsafe-inline'。",
                cwe="CWE-79",
                category="HEADERS",
            ))
        if "'unsafe-eval'" in sources:
            findings.append(ProbeFinding(
                id="probe.csp.unsafe-eval",
                severity="MEDIUM",
                title="CSP 允许 unsafe-eval（字符串代码可执行）",
                evidence=f"script-src {' '.join(sources) or '(空)'}",
                advice="移除 'unsafe-eval'；确需动态求值的组件改用沙箱或编译期生成。",
                cwe="CWE-95",
                category="HEADERS",
            ))
        if any(s in {"*", "http:", "https:", "data:"} for s in sources):
            risky = [s for s in sources if s in {"*", "http:", "https:", "data:"}]
            findings.append(ProbeFinding(
                id="probe.csp.wildcard-script",
                severity="HIGH",
                title="CSP script-src 使用通配/协议级来源",
                evidence=f"script-src 含 {', '.join(risky)}",
                advice="收敛到明确域名；尤其禁止 http: 与 data: 作为脚本来源。",
                cwe="CWE-829",
                category="HEADERS",
            ))
        if "object-src" not in directives:
            findings.append(ProbeFinding(
                id="probe.csp.no-object-src",
                severity="LOW",
                title="CSP 未限制 object-src",
                evidence="缺少 object-src 指令",
                advice="追加 object-src 'none'，阻断插件类内容。",
                cwe="CWE-693",
                category="HEADERS",
            ))
        if "base-uri" not in directives:
            findings.append(ProbeFinding(
                id="probe.csp.no-base-uri",
                severity="LOW",
                title="CSP 未限制 base-uri",
                evidence="缺少 base-uri 指令",
                advice="追加 base-uri 'self'，防止 <base> 劫持相对路径。",
                cwe="CWE-79",
                category="HEADERS",
            ))
        if "frame-ancestors" not in directives and not header("x-frame-options"):
            findings.append(ProbeFinding(
                id="probe.clickjacking.no-frame-ancestors",
                severity="MEDIUM",
                title="未限制页面被嵌套（缺 frame-ancestors 且无 X-Frame-Options）",
                evidence="CSP 无 frame-ancestors；响应头无 x-frame-options",
                advice="CSP 加 frame-ancestors 'none'（或保留 X-Frame-Options: DENY）。",
                cwe="CWE-1021",
                category="HEADERS",
            ))

    # ── 其余基线头 ──
    if not header("x-content-type-options").lower().startswith("nosniff"):
        findings.append(ProbeFinding(
            id="probe.header.no-nosniff",
            severity="LOW",
            title="缺少 X-Content-Type-Options: nosniff",
            evidence=f"x-content-type-options={header('x-content-type-options') or '(缺失)'}",
            advice="统一返回 X-Content-Type-Options: nosniff，避免 MIME 嗅探导致的脚本执行。",
            cwe="CWE-693",
            category="HEADERS",
        ))
    if not header("referrer-policy"):
        findings.append(ProbeFinding(
            id="probe.header.no-referrer-policy",
            severity="LOW",
            title="缺少 Referrer-Policy",
            evidence="响应头无 referrer-policy",
            advice="建议 strict-origin-when-cross-origin 或 no-referrer，防止路径/参数外泄。",
            cwe="CWE-200",
            category="HEADERS",
        ))
    if is_https and not header("strict-transport-security"):
        findings.append(ProbeFinding(
            id="probe.hsts.missing",
            severity="MEDIUM",
            title="HTTPS 站点未启用 HSTS",
            evidence="响应头无 strict-transport-security",
            advice="返回 Strict-Transport-Security: max-age=31536000; includeSubDomains。",
            cwe="CWE-319",
            category="HEADERS",
        ))

    # ── 版本泄漏 ──
    for banner in ("server", "x-powered-by", "x-aspnet-version"):
        value = header(banner)
        if value and _VERSION_DISCLOSURE_RE.search(value):
            findings.append(ProbeFinding(
                id=f"probe.banner.{banner}",
                severity="LOW",
                title=f"响应头泄露组件版本（{banner}）",
                evidence=f"{banner}: {value}",
                advice="移除或模糊化版本号，减少已公开 CVE 的定向利用。",
                cwe="CWE-200",
                category="HEADERS",
            ))

    # ── Cookie 属性 ──
    seen: set = set()
    for raw in getattr(response, "set_cookie", []) or []:
        name, attrs = parse_set_cookie(raw)
        if not name or name in seen:
            continue
        seen.add(name)
        credential = _looks_like_credential(name)

        if is_https and "secure" not in attrs:
            findings.append(ProbeFinding(
                id="probe.cookie.no-secure",
                severity="HIGH" if credential else "MEDIUM",
                title=f"Cookie {name} 缺少 Secure",
                evidence=raw[:160],
                advice="HTTPS 站点所有 Cookie 加 Secure，杜绝明文信道回传。",
                cwe="CWE-614",
                category="COOKIE",
                extra={"cookie": name},
            ))
        if "httponly" not in attrs:
            findings.append(ProbeFinding(
                id="probe.cookie.no-httponly",
                severity="HIGH" if credential else "MEDIUM",
                title=f"Cookie {name} 缺少 HttpOnly",
                evidence=raw[:160],
                advice="承载登录态/口令的 Cookie 必须加 HttpOnly，杜绝脚本读取。",
                cwe="CWE-1004",
                category="COOKIE",
                extra={"cookie": name},
            ))
        samesite = attrs.get("samesite", "").lower()
        if not samesite:
            findings.append(ProbeFinding(
                id="probe.cookie.no-samesite",
                severity="MEDIUM" if credential else "LOW",
                title=f"Cookie {name} 未声明 SameSite",
                evidence=raw[:160],
                advice="显式声明 SameSite=Lax 或 Strict；None 必须同时带 Secure。",
                cwe="CWE-1275",
                category="COOKIE",
                extra={"cookie": name},
            ))
        elif samesite == "none" and "secure" not in attrs:
            findings.append(ProbeFinding(
                id="probe.cookie.samesite-none-without-secure",
                severity="MEDIUM",
                title=f"Cookie {name} 为 SameSite=None 但缺 Secure",
                evidence=raw[:160],
                advice="SameSite=None 必须搭配 Secure，否则将被浏览器丢弃或被降级窃取。",
                cwe="CWE-614",
                category="COOKIE",
                extra={"cookie": name},
            ))
    return findings


def summarize(findings: List[ProbeFinding]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    return counts


__all__ = [
    "CREDENTIAL_COOKIE_TOKENS",
    "ProbeFinding",
    "analyze_headers",
    "parse_csp",
    "parse_set_cookie",
    "summarize",
]
