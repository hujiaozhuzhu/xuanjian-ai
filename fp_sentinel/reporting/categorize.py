"""审计报告分组：硬编码 / 弱加密 必须先单独成节，之后才是构造链。

用户约定（2026-10-16 起长期生效）：
「所有硬编码和弱加密，需要单独拿出来写，然后才是构造链。」

落地为确定性分组，供报告渲染器按固定顺序输出：

    ① 硬编码凭据（密钥 / 口令 / token / 凭据 / 密钥回传）
    ② 弱加密与弱散列（MD5/SHA1、ECB、固定/空 IV、不安全随机数、弱散列口令）
    ③ 构造链与其余漏洞（可组合成攻击链的注入 / XSS / 授权缺陷等）

约束：
- 顺序固定，禁止把硬编码/弱加密混进构造链里零散描述；
- 三节必须都出现（即使为空），空节显式写「本次未发现」，避免被当成漏查；
- 纯静态、确定性，不依赖 CLI / MCP / 持久化层。
"""

from __future__ import annotations

import re
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

SECTION_HARDCODED = "hardcoded_credentials"
SECTION_WEAK_CRYPTO = "weak_crypto"
SECTION_CHAIN = "attack_chain"

SECTION_TITLES: "OrderedDict[str, str]" = OrderedDict([
    (SECTION_HARDCODED, "① 硬编码凭据与硬编码依赖（密钥/口令/token/凭据/密钥回传/第三方地址）"),
    (SECTION_WEAK_CRYPTO, "② 弱加密与弱散列（MD5/SHA1、ECB、固定 IV、不安全随机数）"),
    (SECTION_CHAIN, "③ 构造链与其余漏洞（注入/XSS/授权缺陷等可组合项）"),
])

SECTION_ORDER: Tuple[str, ...] = tuple(SECTION_TITLES.keys())

# ── ① 硬编码信号：聚焦"内嵌的字面量凭据/密钥"，不吞并算法类问题 ──
# 注意：不包含裸 "password"/"token"，否则会把 js.authfront.md5-password 之类
# 的"弱加密"误分到硬编码节。
_HARDCODED_RULE_TOKENS = (
    "hardcoded", "secret", "secrets", "credential", "credentials",
    "key-echo", "private-key", "private_key", "apikey", "api-key", "api_key",
    "fixed-key", "fixed_key", "comment.hardcoded",
)
_HARDCODED_CATEGORIES = {"secrets", "hardcoded"}
_HARDCODED_CWES = {"CWE-798", "CWE-259", "CWE-321", "CWE-615", "CWE-540", "CWE-547"}
_HARDCODED_TEXT_TOKENS = ("硬编码", "密钥回传", "明文密钥", "凭据")

# ── ② 弱加密信号：算法/模式/参数层面的弱点 ──
_WEAK_CRYPTO_RULE_TOKENS = (
    "crypto", "md5", "sha1", "sha-1", "ecb", "literal-iv", "iv",
    "rc4", "random", "pbkdf",
    # v6.2: Base64/编码冒充口令保护属于"弱实现"，归入弱加密节
    "base64", "btoa",
)
_WEAK_CRYPTO_CWES = {
    "CWE-327", "CWE-328", "CWE-326", "CWE-329", "CWE-330",
    "CWE-338", "CWE-916", "CWE-1240", "CWE-1204",
}
_WEAK_CRYPTO_TEXT_TOKENS = ("弱加密", "弱散列", "ECB", "固定 IV", "空 IV", "随机数", "无盐")


def _field(finding: Any, name: str) -> str:
    """从 dict 或对象读取字段，统一返回字符串。"""
    value: Any
    if isinstance(finding, Mapping):
        value = finding.get(name)
    else:
        value = getattr(finding, name, None)
    if value is None:
        return ""
    return str(value)


_TOKEN_RE_CACHE: Dict[str, Any] = {}


def _has_token(text: str, tokens: Iterable[str]) -> bool:
    """按「词边界」匹配规则 ID 片段，避免 "iv" 命中 "sens-it-ive" 之类子串误判。

    规则 ID 形如 js.authfront.literal-iv，各片段由 . _ - 分隔，故按
    非字母数字边界匹配（"iv" 只认独立的 iv 段）。
    """
    if not text:
        return False
    lowered = text.lower()
    for token in tokens:
        pattern = _TOKEN_RE_CACHE.get(token)
        if pattern is None:
            pattern = re.compile(r"(?<![a-z0-9])" + re.escape(token) + r"(?![a-z0-9])")
            _TOKEN_RE_CACHE[token] = pattern
        if pattern.search(lowered):
            return True
    return False


def _cwe_tokens(finding: Any) -> str:
    """提取 CWE 文本（可能是 str 或 list）。"""
    if isinstance(finding, Mapping):
        value = finding.get("cwe")
    else:
        value = getattr(finding, "cwe", None)
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        return " ".join(str(v) for v in value)
    return str(value)


def classify(finding: Any) -> str:
    """把单条 finding 归入三节之一。

    优先级：硬编码（内嵌字面量凭据/密钥）> 弱加密（算法/模式/参数弱点）> 构造链。
    """
    rule_id = _field(finding, "rule_id").lower()
    category = _field(finding, "category").lower()
    message = _field(finding, "message")
    # CWE 可能落在 cwe 字段，也可能直接写进 rule_id（如 js.sca.CWE-327）
    cwe = (_cwe_tokens(finding) + " " + _field(finding, "rule_id")).upper()

    # ① 硬编码：规则名/类别/CWE/文案明确指向"内嵌字面量凭据"
    if category in _HARDCODED_CATEGORIES:
        return SECTION_HARDCODED
    if _has_token(rule_id, _HARDCODED_RULE_TOKENS):
        return SECTION_HARDCODED
    if any(code in cwe for code in _HARDCODED_CWES):
        return SECTION_HARDCODED
    if any(tok in message for tok in _HARDCODED_TEXT_TOKENS):
        return SECTION_HARDCODED

    # ② 弱加密
    if _has_token(rule_id, _WEAK_CRYPTO_RULE_TOKENS):
        return SECTION_WEAK_CRYPTO
    if any(code in cwe for code in _WEAK_CRYPTO_CWES):
        return SECTION_WEAK_CRYPTO
    if any(tok in message for tok in _WEAK_CRYPTO_TEXT_TOKENS):
        return SECTION_WEAK_CRYPTO

    # ③ 构造链与其余
    return SECTION_CHAIN


_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _sort_key(finding: Any):
    """节内排序：严重度降序，再按文件/行号稳定排序。"""
    sev = _field(finding, "severity").upper()
    line = _field(finding, "line_start") or _field(finding, "line")
    try:
        line_no = int(line)
    except ValueError:
        line_no = 0
    return (_SEVERITY_RANK.get(sev, 9), _field(finding, "file_path") or _field(finding, "file"), line_no)


@dataclass
class SectionedFindings:
    """按约定顺序分好组的 findings。"""

    sections: "OrderedDict[str, List[Any]]" = field(
        default_factory=lambda: OrderedDict((key, []) for key in SECTION_ORDER)
    )

    @property
    def total(self) -> int:
        return sum(len(items) for items in self.sections.values())

    def counts(self) -> Dict[str, int]:
        return {key: len(items) for key, items in self.sections.items()}

    def to_dict(self) -> Dict[str, Any]:
        """输出 JSON 兼容结构，节顺序固定（硬编码 → 弱加密 → 构造链）。"""
        return {
            "ordering": list(SECTION_ORDER),
            "principle": "硬编码与弱加密必须单独成节，排在构造链之前",
            "sections": [
                {
                    "key": key,
                    "title": SECTION_TITLES[key],
                    "count": len(self.sections[key]),
                    "empty": len(self.sections[key]) == 0,
                    "findings": [_summary(item) for item in self.sections[key]],
                }
                for key in SECTION_ORDER
            ],
            "total": self.total,
        }

    def render_outline(self) -> str:
        """渲染纯文本大纲，可直接贴进报告。"""
        lines: List[str] = []
        for key in SECTION_ORDER:
            items = self.sections[key]
            lines.append(f"{SECTION_TITLES[key]} — 共 {len(items)} 项")
            if not items:
                lines.append("    （本次未发现）")
                continue
            for item in items:
                sev = _field(item, "severity") or "-"
                rid = _field(item, "rule_id") or "-"
                loc = _field(item, "file_path") or _field(item, "file") or "-"
                line = _field(item, "line_start") or _field(item, "line")
                loc = f"{loc}:{line}" if line and line != "0" else loc
                msg = _field(item, "message")
                lines.append(f"    [{sev}] {rid} | {loc} | {msg[:80]}")
        return "\n".join(lines)


def _summary(finding: Any) -> Dict[str, Any]:
    return {
        "rule_id": _field(finding, "rule_id"),
        "severity": _field(finding, "severity"),
        "file_path": _field(finding, "file_path") or _field(finding, "file"),
        "line": _field(finding, "line_start") or _field(finding, "line"),
        "message": _field(finding, "message"),
        "cwe": _cwe_tokens(finding),
    }


def _meta(finding: Any) -> Dict[str, Any]:
    """读取条目的 metadata（dict 或对象），非 Mapping 时返回空 dict。"""
    if isinstance(finding, Mapping):
        value = finding.get("metadata")
    else:
        value = getattr(finding, "metadata", None)
    return value if isinstance(value, Mapping) else {}


def _with_same_location_rules(finding: Any, rule_ids: List[str]) -> Any:
    """把同位置规则列表写入条目（dict 复制 / 对象浅改 metadata）。"""
    if isinstance(finding, Mapping):
        copy = dict(finding)
        meta = dict(copy.get("metadata") or {})
        meta["same_location_rules"] = rule_ids
        copy["metadata"] = meta
        return copy
    try:
        meta = dict(getattr(finding, "metadata", None) or {})
        meta["same_location_rules"] = rule_ids
        finding.metadata = meta
    except Exception:  # pragma: no cover - 不可变对象兜底
        pass
    return finding


def dedupe_by_location(findings: List[Any]) -> List[Any]:
    """同位置多规则只保留主条目，并把同位置规则并入主条目（v6.1）。

    第二轮复盘要求「同文件同行多规则去重/合并」；扫描层改为**非破坏性标注**
    （保留全部条目，见 ``JSScanner._annotate_same_location``），去重放在报告
    渲染这一层：既得到"独立位置数"，也不让只认 rule_id 的自动化丢规则。
    """
    groups: Dict[str, List[Any]] = {}
    order: List[str] = []
    passthrough: List[Any] = []

    for finding in findings:
        group = _meta(finding).get("location_group_id")
        if not group:
            passthrough.append(finding)
            continue
        key = str(group)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(finding)

    output: List[Any] = []
    for key in order:
        items = groups[key]
        if len(items) == 1:
            output.append(items[0])
            continue
        primary = next(
            (i for i in items if _meta(i).get("is_location_primary")), items[0]
        )
        rule_ids = sorted({_field(i, "rule_id") for i in items if _field(i, "rule_id")})
        output.append(_with_same_location_rules(primary, rule_ids))
    return output + passthrough


def group_findings(
    findings: Optional[Iterable[Any]], dedupe_locations: bool = True
) -> SectionedFindings:
    """按「硬编码 → 弱加密 → 构造链」固定顺序分组。

    三节始终存在；空节保留并由渲染层显式写「本次未发现」。
    ``dedupe_locations`` 开启时同位置多规则只计一次（保留最高等级条目，
    并把该位置的全部规则写入 ``metadata.same_location_rules``）。
    """
    result = SectionedFindings()
    if not findings:
        return result
    items = list(findings)
    if dedupe_locations:
        items = dedupe_by_location(items)
    for finding in items:
        section = classify(finding)
        result.sections[section].append(finding)
    for key in SECTION_ORDER:
        result.sections[key] = sorted(result.sections[key], key=_sort_key)
    return result


def section_order() -> Tuple[str, ...]:
    """返回固定的节顺序。"""
    return SECTION_ORDER


__all__ = [
    "SECTION_CHAIN",
    "dedupe_by_location",
    "SECTION_HARDCODED",
    "SECTION_ORDER",
    "SECTION_TITLES",
    "SECTION_WEAK_CRYPTO",
    "SectionedFindings",
    "classify",
    "group_findings",
    "section_order",
]
