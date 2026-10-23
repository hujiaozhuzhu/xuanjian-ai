"""报告级语义聚合：把逐条命中收敛为「主题 → 结论 → 验证动作」。

位置级去重（categorize.dedupe_by_location）解决的是「同一行被几条规则重复计数」，
但报告读者真正要的是「这个登录口到底有几个问题」。第三轮复盘给的期望是
22 条 → 3 条主题，本模块就是这一步。

设计约束：
- 纯静态、无 I/O、不依赖 CLI / 持久化层，可被报告、MCP、Web 复用；
- 每个 finding 必须**恰好**落到一个主题（兜底 `unclassified` 必须存在），
  禁止静默丢弃——「没归类」和「没问题」是两件事；
- 主题顺序固定：凭据暴露 → 前端保护失效 → 硬编码 → 门禁 → 注入链
  → 组件治理 → 信息暴露 → 传输/浏览器策略 → 未归类；
- 每条主题必须带「黑盒验证动作」，静态结论不落到可执行动作就是废纸。
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .categorize import dedupe_by_location

THEME_CREDENTIAL = "t01_credential_exposure"
THEME_FRONTEND_CRYPTO = "t02_frontend_only_crypto"
THEME_HARDCODED = "t03_hardcoded_secret"
THEME_GATE = "t04_client_side_gate"
THEME_INJECTION = "t05_dom_injection_chain"
THEME_COMPONENTS = "t06_legacy_components"
THEME_ENDPOINTS = "t07_endpoint_exposure"
THEME_TRANSPORT = "t08_transport_and_policy"
THEME_UNCLASSIFIED = "t99_unclassified"

_SEVERITY_RANK = {
    "CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4,
}


@dataclass(frozen=True)
class ThemeSpec:
    """一个主题的定义：命中规则（精确 ID / 前缀）+ 结论话术 + 验证动作。"""

    key: str
    title: str
    # 精确规则 ID
    rule_ids: Tuple[str, ...] = ()
    # 规则 ID 前缀（如 "js.secrets."）
    rule_prefixes: Tuple[str, ...] = ()
    # CWE 命中（仅在规则 ID 未命中时作为补充判据）
    cwes: Tuple[str, ...] = ()
    # 一句话结论：报告「主题结论」段直接引用
    conclusion: str = ""
    # 为什么这是问题（业务/技术后果）
    why: str = ""
    # 黑盒验证动作：静态结论必须能落到可执行动作
    verify: Tuple[str, ...] = ()

    def matches(self, finding: Any) -> bool:
        rule_id = _field(finding, "rule_id")
        if rule_id:
            if rule_id in self.rule_ids:
                return True
            for prefix in self.rule_prefixes:
                if rule_id.startswith(prefix):
                    return True
        if self.cwes:
            cwe_text = _field(finding, "cwe").upper()
            if cwe_text:
                for cwe in self.cwes:
                    if cwe.upper() in cwe_text:
                        return True
        return False


# 顺序即优先级：先解析「凭据是否已被拿到」，再谈「保护强不强」。
THEME_SPECS: Tuple[ThemeSpec, ...] = (
    ThemeSpec(
        key=THEME_CREDENTIAL,
        title="凭据在客户端明文可取（含可逆编码冒充加密）",
        rule_ids=(
            "js.authfront.credential-in-cookie",
            "js.authfront.credential-in-storage",
            "js.authfront.base64-password",
            "js.authfront.key-echo",
            "js.secrets.jwt-in-localstorage",
            "js.secrets.url-credential-leak",
            "js.unsafe.localstorage-sensitive",
            "js.aigc.llm-token-in-url",
        ),
        rule_prefixes=("js.secrets.jwt-in-",),
        conclusion=(
            "口令/凭据在浏览器侧以明文或可直接还原的形式存在，"
            "任何能读本地存储的人（同机、XSS、恶意扩展）都能直接取到原始口令。"
        ),
        why=(
            "Base64/URL 编码不是加密，一条 btoa/atob 就还原；"
            "Cookie 明文口令还会随请求上行、进日志、进代理缓存，"
            "泄露面从「单台终端」扩大到「整条链路」。"
        ),
        verify=(
            "F12 → Application → Cookies / Local Storage，确认是否存在"
            " pass/pwd/dlmm/mm/token 等命名字段，值是否为明文或可被 atob 直接还原。",
            "「记住密码」勾选后重登，抓包确认口令是否随 Cookie 上行。",
        ),
    ),
    ThemeSpec(
        key=THEME_FRONTEND_CRYPTO,
        title="口令保护只在前端，且实现可离线破解或可绕过",
        rule_ids=(
            "js.authfront.md5-password",
            "js.authfront.rsa-no-padding",
            "js.authfront.math-random-token",
            "js.crypto.md5",
            "js.crypto.sha1",
            "js.crypto.des",
            "js.crypto.ecb-mode",
            "js.authfront.literal-iv",
            "js.crypto.math-random",
        ),
        rule_prefixes=("js.crypto.",),
        cwes=("CWE-916", "CWE-780", "CWE-327", "CWE-328", "CWE-329", "CWE-338"),
        conclusion=(
            "口令在浏览器侧用 MD5/无填充 RSA/ECB 等方式处理，"
            "这类「加密」只能挡住肉眼，挡不住离线爆破与重放。"
        ),
        why=(
            "MD5(口令) 等价于一个无盐弱散列口令，彩虹表秒破；"
            "教科书式 RSA（无 OAEP）是确定性加密，同一口令恒定密文，"
            "抓一次包即可重放登录；ECB 模式下相同明文块产生相同密文块，可做块级分析。"
        ),
        verify=(
            "抓登录包，对同一口令连续提交两次：密文完全一致 → 确定性加密，可直接重放。",
            "取密文字段做长度/字符集判断：32 位十六进制 ≈ MD5；"
            "同长度且不含 '@' 的 Base64 ≈ 直接编码。",
            "若为 RSA：尝试把公钥 exponent/modulus 取出，确认是否为 65537 短指数 + 无填充。",
        ),
    ),
    ThemeSpec(
        key=THEME_HARDCODED,
        title="硬编码密钥与内部凭据（可被离线提取并复用）",
        rule_ids=(
            "js.authfront.hardcoded-crypto-key",
            "js.authfront.fixed-key-iv",
            "js.authfront.credentials-in-comment",
        ),
        rule_prefixes=("js.secrets.", "js.aigc.llm-api-key"),
        cwes=("CWE-798", "CWE-259", "CWE-321", "CWE-615", "CWE-547"),
        conclusion=(
            "前端代码里存在字面量密钥/凭据，任何人下载 JS 即可拿到，"
            "等同把通信保护与部分鉴权的钥匙公开发布。"
        ),
        why=(
            "前端产物无法保密：压缩、混淆只是提高阅读成本，不改变「值在客户端」的事实。"
            "固定对称密钥一旦泄露，历史流量可被离线解密；"
            "注释里的密钥危害同等——注释同样随文件下发。"
        ),
        verify=(
            "对目标站所有 JS 做全文搜索：key/secret/iv/password/AKID 等关键字，"
            "确认命中是否为真实字面量而非 placeholder。",
            "取到密钥后离线复算一次已知密文，能对上即确认可解密（不要对生产系统做写入）。",
        ),
    ),
    ThemeSpec(
        key=THEME_GATE,
        title="客户端门禁与信任边界错位（服务端是否校验未知）",
        rule_ids=(
            "js.authfront.client-only-gate",
            "js.authfront.hidden-field-trust",
            "js.authfront.commented-validation",
            "js.authfront.postmessage-nocheck",
            "js.unsafe.postmessage-wildcard",
        ),
        cwes=("CWE-602", "CWE-346"),
        conclusion=(
            "「能不能登录/能不能通过校验」由前端 JS 决定，"
            "一旦服务端没有同源校验，删掉这段判断即可绕过。"
        ),
        why=(
            "客户端判断只是体验优化，不构成安全控制；"
            "被注释掉的校验代码往往是「曾经有、后来为了联调关掉」的直接证据。"
        ),
        verify=(
            "定位前端判断所在函数，在控制台直接改写返回值（如把 false 改成 true）后提交，"
            "观察是否仍被服务端拒绝——被拒说明服务端有校验，放行即确认缺陷。",
            "对 postMessage 监听：用 window.postMessage 构造 origin 任意、"
            "数据为敏感操作的消息，看是否被无条件执行。",
        ),
    ),
    ThemeSpec(
        key=THEME_INJECTION,
        title="DOM 型注入可组合链（XSS / 代码执行）",
        rule_ids=(
            "js.authfront.dom-taint-sink",
            "js.injection.eval",
            "js.injection.function-constructor",
            "js.injection.indirect-eval",
            "js.injection.settimeout-string",
            "js.injection.script-src",
            "js.injection.win-location-js",
            "js.injection.createElement-script",
            "js.unsafe.document-write-external",
            "js.unsafe.worker-user-input",
        ),
        rule_prefixes=(
            "js.xss.", "react.xss.", "react.sec.", "js.proto.",
            "js.aigc.llm-output-", "js.node.", "probe.traversal.",
        ),
        cwes=("CWE-79", "CWE-95", "CWE-1321", "CWE-918", "CWE-22"),
        conclusion=(
            "输入值经 DOM sink（html/append/location/eval/innerHTML）直接进入文档或执行流，"
            "可组合成脚本执行链。"
        ),
        why=(
            "登录口一旦存在 DOM XSS，攻击者可在可信域内窃取凭据、"
            "劫持登录表单提交目标，比钓鱼更难识别。"
        ),
        verify=(
            "对每个 sink 追到输入源：能否被 URL 参数、hash、referrer 或跨窗口消息控制。",
            "构造最小 PoC（如 ?x=<img src=x onerror=alert(1)>）确认是否执行；"
            "只做弹窗级验证，不写入、不外带数据。",
        ),
    ),
    ThemeSpec(
        key=THEME_COMPONENTS,
        title="老旧组件与第三方依赖治理缺失",
        rule_ids=(
            "js.legacy.activex",
            "js.authfront.thirdparty-baseurl",
            "js.minified.aggregated",
        ),
        rule_prefixes=(
            "sca.", "vendor.", "js.aigc.hallucination-import",
            "probe.sri.", "probe.sourcemap.", "probe.mixed-content",
        ),
        cwes=("CWE-1104", "CWE-829", "CWE-353"),
        conclusion=(
            "页面依赖老旧或版本不可知的第三方组件（含已停用的 ActiveX/IE 专有栈），"
            "组件级漏洞与供应链风险无法被排除。"
        ),
        why=(
            "ActiveX/IE 专有栈意味着客户端长期停留在无补丁环境；"
            "版本被抹除或压缩的库无法判定 CVE 可达性，"
            "报告里只能写「未知」——「未知」不能当「安全」。"
        ),
        verify=(
            "取每个外链 JS 的响应体首屏注释，核对组件名与版本；版本缺失则用"
            "函数指纹（如 jsencrypt 的 JSEncrypt 构造器）反推版本区间。",
            "确认是否存在 SRI（integrity 属性）与 CSP 白名单，缺失即可被替换投毒。",
        ),
    ),
    ThemeSpec(
        key=THEME_ENDPOINTS,
        title="接口与内部信息暴露",
        rule_ids=(
            "js.authfront.sensitive-endpoint",
            "js.authfront.commented-endpoint",
            "js.authfront.double-login-path",
            "js.authfront.console-sensitive",
            "js.secrets.console-sensitive",
            "js.secrets.error-stack-leak",
            "js.secrets.document-referrer-leak",
            "js.unsafe.document-referrer-leak",
            "js.aigc.system-prompt-leak",
        ),
        rule_prefixes=("js.endpoint.", "react.sec.console-sensitive"),
        cwes=("CWE-1059", "CWE-532", "CWE-209", "CWE-200", "CWE-615"),
        conclusion=(
            "前端代码与注释暴露了内部接口、备用登录路径与调试输出，"
            "为攻击者直接提供攻击面清单。"
        ),
        why=(
            "备用/遗留登录路径往往比主入口更薄（无验证码、无锁定），"
            "是渗透中最常见的突破口；console 与错误堆栈会泄露内部结构。"
        ),
        verify=(
            "对每个暴露路径发起未认证请求，比对返回码与主入口差异"
            "（是否绕过验证码/风控/锁定）。",
            "检查响应头与前端 console 是否输出栈信息、内部 IP、框架版本。",
        ),
    ),
    ThemeSpec(
        key=THEME_TRANSPORT,
        title="传输与浏览器安全策略缺陷",
        rule_ids=(
            "js.transport.http-request",
            "js.transport.insecure-fetch",
            "js.unsafe.cookie-no-httponly",
            "js.unsafe.override-promise",
            "js.unsafe.window-open",
            "js.unsafe.name-window-leak",
            "js.xss.document-domain",
        ),
        rule_prefixes=(
            "js.transport.", "js.unsafe.",
            "probe.csp.", "probe.header.", "probe.hsts.",
            "probe.cookie.", "probe.clickjacking.", "probe.banner.",
        ),
        cwes=("CWE-319", "CWE-295", "CWE-1004", "CWE-1021", "CWE-693", "CWE-614", "CWE-1275"),
        conclusion=(
            "存在明文 HTTP 调用、Cookie 缺 HttpOnly/Secure 或过宽的浏览器策略，"
            "凭据可在链路或脚本层被截取。"
        ),
        why=(
            "同域内任意脚本都能读非 HttpOnly Cookie；"
            "document.domain 放宽会让子域缺陷直接波及主域登录态。"
        ),
        verify=(
            "查响应头：CSP 是否含 unsafe-inline/unsafe-eval、是否缺 frame-ancestors；"
            "Set-Cookie 是否缺 Secure/HttpOnly/SameSite。",
            "确认所有表单与 XHR 目标均为 https，且无混合内容告警。",
        ),
    ),
)

THEME_UNCLASSIFIED_SPEC = ThemeSpec(
    key=THEME_UNCLASSIFIED,
    title="未归类命中（需人工判定归属）",
    conclusion="以下命中未匹配任何既定主题，必须人工判定归属，不得直接忽略。",
    why="未归类不等于无效：可能是新场景规则命中，也可能是规则库缺少对应主题。",
    verify=("逐条对照代码上下文判定真伪；确认后补入对应主题或转为误报登记。",),
)

THEME_ORDER: Tuple[str, ...] = tuple(spec.key for spec in THEME_SPECS) + (THEME_UNCLASSIFIED,)
THEME_TITLES: "OrderedDict[str, str]" = OrderedDict(
    (spec.key, spec.title) for spec in (*THEME_SPECS, THEME_UNCLASSIFIED_SPEC)
)


def theme_spec(key: str) -> ThemeSpec:
    for spec in (*THEME_SPECS, THEME_UNCLASSIFIED_SPEC):
        if spec.key == key:
            return spec
    raise KeyError(f"未知主题: {key}")


def classify_theme(finding: Any) -> str:
    """把单条 finding 归到一个主题（首个命中优先，兜底 unclassified）。"""
    for spec in THEME_SPECS:
        if spec.matches(finding):
            return spec.key
    return THEME_UNCLASSIFIED


def _field(finding: Any, name: str) -> str:
    if isinstance(finding, Mapping):
        value = finding.get(name)
    else:
        value = getattr(finding, name, None)
    return "" if value is None else str(value)


def _severity(finding: Any) -> str:
    raw = finding.get("severity") if isinstance(finding, Mapping) else getattr(finding, "severity", None)
    value = getattr(raw, "value", raw)
    return str(value or "INFO").upper()


def _location(finding: Any) -> str:
    loc = _field(finding, "file_path") or _field(finding, "file")
    if not loc:
        return "-"
    line = _field(finding, "line_start") or _field(finding, "line")
    name = loc.replace("\\", "/").rsplit("/", 1)[-1]
    if line and line not in ("0", "None"):
        return f"{name}:{line}"
    return name


@dataclass
class Theme:
    """一个已聚合的主题。"""

    key: str
    title: str
    conclusion: str
    why: str
    verify: Tuple[str, ...]
    members: List[Any] = field(default_factory=list)

    @property
    def severity(self) -> str:
        if not self.members:
            return "INFO"
        worst = min(self.members, key=lambda f: _SEVERITY_RANK.get(_severity(f), 9))
        return _severity(worst)

    @property
    def count(self) -> int:
        return len(self.members)

    @property
    def rule_ids(self) -> List[str]:
        seen: "OrderedDict[str, None]" = OrderedDict()
        for item in self.members:
            rid = _field(item, "rule_id")
            if rid:
                seen.setdefault(rid, None)
        return list(seen)

    @property
    def locations(self) -> List[str]:
        seen: "OrderedDict[str, None]" = OrderedDict()
        for item in self.members:
            seen.setdefault(_location(item), None)
        return list(seen)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key": self.key,
            "title": self.title,
            "severity": self.severity,
            "count": self.count,
            "conclusion": self.conclusion,
            "why": self.why,
            "verify": list(self.verify),
            "rule_ids": self.rule_ids,
            "locations": self.locations,
            "members": [
                {
                    "rule_id": _field(item, "rule_id"),
                    "severity": _severity(item),
                    "location": _location(item),
                    "message": _field(item, "message"),
                }
                for item in self.members
            ],
        }


@dataclass
class ThemeReport:
    """全部主题的聚合结果。"""

    themes: List[Theme] = field(default_factory=list)
    total_findings: int = 0

    def get(self, key: str) -> Theme:
        for theme in self.themes:
            if theme.key == key:
                return theme
        raise KeyError(key)

    @property
    def nonempty(self) -> List[Theme]:
        return [theme for theme in self.themes if theme.count > 0]

    def counts(self) -> Dict[str, int]:
        return {theme.key: theme.count for theme in self.themes}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "principle": "逐条命中必须收敛为主题结论；未归类项必须显式列出，禁止静默丢弃",
            "total_findings": self.total_findings,
            "theme_count": len(self.nonempty),
            "ordering": list(THEME_ORDER),
            "themes": [theme.to_dict() for theme in self.themes],
        }

    def render_markdown(self) -> str:
        """渲染为主题结论段（可直接贴进报告「问题总览」）。"""
        lines: List[str] = []
        lines.append(
            f"共 {self.total_findings} 条机检命中，收敛为 {len(self.nonempty)} 个问题主题："
        )
        lines.append("")
        lines.append("| 主题 | 等级 | 条数 | 结论 |")
        lines.append("|---|---|---|---|")
        for theme in self.nonempty:
            conclusion = theme.conclusion.replace("|", "/").replace("\n", " ")
            lines.append(
                f"| {theme.title} | {theme.severity} | {theme.count} | {conclusion} |"
            )
        lines.append("")

        for idx, theme in enumerate(self.nonempty, 1):
            lines.append(f"### {idx}. {theme.title}（{theme.severity}，{theme.count} 条）")
            lines.append("")
            lines.append(f"**结论**：{theme.conclusion}")
            lines.append("")
            lines.append(f"**影响**：{theme.why}")
            lines.append("")
            lines.append("**命中位置**：")
            for loc in theme.locations:
                lines.append(f"- `{loc}`（{', '.join(theme.rule_ids[:4])}）")
            lines.append("")
            if theme.verify:
                lines.append("**黑盒验证动作**：")
                for step_no, step in enumerate(theme.verify, 1):
                    lines.append(f"{step_no}. {step}")
                lines.append("")
        return "\n".join(lines).rstrip() + "\n"


def build_themes(
    findings: Optional[Iterable[Any]],
    *,
    dedupe_locations: bool = True,
) -> ThemeReport:
    """把 findings 聚合为固定顺序的主题集合。

    Args:
        findings: ScanResult / dict 混合序列
        dedupe_locations: 先按 (file, line) 去重，使「条数」等于独立位置数。
            同位置多规则会被合并为一条（默认开启），避免 22 条实际只有 16 处的错觉。
    """
    items = [item for item in (findings or []) if item is not None]
    if dedupe_locations:
        items = dedupe_by_location(items)

    buckets: "OrderedDict[str, List[Any]]" = OrderedDict((key, []) for key in THEME_ORDER)
    for item in items:
        buckets[classify_theme(item)].append(item)

    themes: List[Theme] = []
    for key in THEME_ORDER:
        spec = theme_spec(key)
        themes.append(
            Theme(
                key=key,
                title=spec.title,
                conclusion=spec.conclusion,
                why=spec.why,
                verify=spec.verify,
                members=list(buckets[key]),
            )
        )
    return ThemeReport(themes=themes, total_findings=len(items))


def theme_summary_line(report: ThemeReport) -> str:
    """单行摘要，供 CLI 输出。"""
    if not report.nonempty:
        return "0 条命中，0 个主题（0 命中不等于安全，须走检查单人工确认）"
    parts = [f"{theme.title.split('（')[0]}×{theme.count}" for theme in report.nonempty]
    return (
        f"{report.total_findings} 条 → {len(report.nonempty)} 个主题："
        + "；".join(parts)
    )


__all__ = [
    "THEME_CREDENTIAL",
    "THEME_FRONTEND_CRYPTO",
    "THEME_HARDCODED",
    "THEME_GATE",
    "THEME_INJECTION",
    "THEME_COMPONENTS",
    "THEME_ENDPOINTS",
    "THEME_TRANSPORT",
    "THEME_UNCLASSIFIED",
    "THEME_ORDER",
    "THEME_TITLES",
    "Theme",
    "ThemeReport",
    "ThemeSpec",
    "THEME_SPECS",
    "build_themes",
    "classify_theme",
    "theme_spec",
    "theme_summary_line",
]
