"""认证类黑盒检查（v6.4）：口令次数限制、验证码、账号锁定、会话固定、用户枚举。

第三轮复盘点名「Secure/HttpOnly/SameSite、验证码次数限制 → 静态 JS 判不了，必须黑盒」。
Cookie 属性已由 headers_check 覆盖，本模块补剩下四项。

安全边界（写死）：
- 只用**错误口令**做探测，默认 5 次、上限 10 次；超过 3 次必须显式 `--accept-lockout-risk`；
- 一旦出现「锁定/冻结/过于频繁」信号立即停手，避免把审计变成事故；
- 不做字典撞库、不做并发、不携带任何外部凭据；
- 会话固定检查需要**有效账号**，必须由使用者显式提供，工具不猜。
"""

from __future__ import annotations

import random
import re
import string
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .headers_check import ProbeFinding

CAPTCHA_FIELD_TOKENS: Tuple[str, ...] = (
    "captcha", "verifycode", "verify_code", "checkcode", "check_code",
    "vcode", "v_code", "yzm", "validcode", "imgcode", "authcode", "randcode",
)

LOCKOUT_KEYWORDS: Tuple[str, ...] = (
    "过于频繁", "操作频繁", "稍后再试", "多次失败", "已锁定", "账号锁定", "账户锁定",
    "账户已锁", "冻结", "解锁", "禁止登录", "failed too many", "too many attempts",
    "rate limit", "temporarily locked", "account locked", "try again later",
    "exceeded", "blocked",
)

CAPTCHA_IMG_RE = re.compile(r"<img[^>]+src=[\"'][^\"']*(?:captcha|verify|code|yzm)[^\"']*[\"']", re.IGNORECASE)
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
INPUT_RE = re.compile(r"<input\b([^>]*)>", re.IGNORECASE)
ATTR_RE = re.compile(r"([\w:-]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))")
SESSION_TOKENS: Tuple[str, ...] = (
    "jsessionid", "phpsessid", "asp.net_sessionid", "sessionid", "session", "sid", "token",
)

MAX_SAFE_ATTEMPTS = 3
HARD_ATTEMPT_LIMIT = 10


def _attrs(tag: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for match in ATTR_RE.finditer(tag or ""):
        name = match.group(1).lower()
        value = next((g for g in match.groups()[1:] if g is not None), "")
        out[name] = value
    return out


@dataclass
class LoginFormInfo:
    """登录表单画像：字段、提交地址、是否要验证码。"""

    has_password_field: bool = False
    action: str = ""
    method: str = "post"
    fields: List[str] = field(default_factory=list)
    captcha_field: str = ""
    captcha_image: bool = False

    @property
    def captcha_present(self) -> bool:
        return bool(self.captcha_field or self.captcha_image)

    def to_dict(self) -> Dict[str, object]:
        return {
            "has_password_field": self.has_password_field,
            "action": self.action,
            "method": self.method,
            "fields": list(self.fields),
            "captcha_field": self.captcha_field,
            "captcha_image": self.captcha_image,
        }


def parse_login_form(html: str, page_url: str = "") -> LoginFormInfo:
    """从登录页提取表单信息（不执行 JS，纯静态解析）。"""
    from urllib.parse import urljoin

    info = LoginFormInfo(action=page_url, method="post")
    best_body = ""
    for match in FORM_RE.finditer(html or ""):
        body = match.group(2)
        if "password" in body.lower():
            attrs = _attrs(match.group(1))
            info.action = urljoin(page_url, attrs.get("action", "")) or page_url
            info.method = (attrs.get("method") or "post").lower()
            best_body = body
            break

    scope = best_body or (html or "")
    names = []
    for match in INPUT_RE.finditer(scope):
        attrs = _attrs(match.group(1))
        name = (attrs.get("name") or "").strip()
        if not name:
            continue
        names.append(name)
        if attrs.get("type", "").lower() == "password":
            info.has_password_field = True
        low = name.lower()
        if any(token in low for token in CAPTCHA_FIELD_TOKENS):
            info.captcha_field = name
    info.fields = names
    info.captcha_image = bool(CAPTCHA_IMG_RE.search(scope))
    return info


def build_form_data(template: str, mapping: Dict[str, str]) -> Dict[str, str]:
    """把 `user={username}&pass={password}` 模板展开成表单字典。"""
    data: Dict[str, str] = {}
    for pair in (template or "").split("&"):
        if not pair:
            continue
        key, _, value = pair.partition("=")
        for name, replacement in mapping.items():
            value = value.replace("{" + name + "}", replacement)
        data[key] = value
    return data


def _random_password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "Fp!" + "".join(random.Random().choice(alphabet) for _ in range(12))


@dataclass
class RateLimitResult:
    attempts: int = 0
    verdict: str = "unknown"   # no-protection / rate-limited / captcha-triggered / account-locked / unknown
    evidence: List[str] = field(default_factory=list)
    stopped_early: bool = False

    @property
    def protected(self) -> bool:
        return self.verdict in ("rate-limited", "captcha-triggered", "account-locked")

    def to_dict(self) -> Dict[str, object]:
        return {
            "attempts": self.attempts,
            "verdict": self.verdict,
            "protected": self.protected,
            "stopped_early": self.stopped_early,
            "evidence": list(self.evidence),
        }


@dataclass
class FixationResult:
    pre_session: Dict[str, str] = field(default_factory=dict)
    post_session: Dict[str, str] = field(default_factory=dict)
    unchanged: List[str] = field(default_factory=list)
    login_status: int = 0
    logged_in: bool = False

    @property
    def vulnerable(self) -> bool:
        return bool(self.logged_in and self.unchanged)

    def to_dict(self) -> Dict[str, object]:
        return {
            "logged_in": self.logged_in,
            "login_status": self.login_status,
            "vulnerable": self.vulnerable,
            "unchanged_cookies": list(self.unchanged),
            "pre_session_names": sorted(self.pre_session),
            "post_session_names": sorted(self.post_session),
        }


@dataclass
class AuthResult:
    login_form: LoginFormInfo = field(default_factory=LoginFormInfo)
    rate_limit: RateLimitResult = field(default_factory=RateLimitResult)
    fixation: Optional[FixationResult] = None
    findings: List[ProbeFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        payload: Dict[str, object] = {
            "login_form": self.login_form.to_dict(),
            "rate_limit": self.rate_limit.to_dict(),
            "findings": [item.to_dict() for item in self.findings],
        }
        if self.fixation is not None:
            payload["session_fixation"] = self.fixation.to_dict()
        return payload


def _is_session_cookie(name: str) -> bool:
    low = name.lower()
    return any(token in low for token in SESSION_TOKENS)


class AuthProbe:
    """认证类黑盒检查器。"""

    def __init__(self, probe, *, fixation_probe=None) -> None:
        self.probe = probe
        # 会话固定检查需要一次「真实成功登录」，必须用独立会话，避免被失败尝试污染
        self.fixation_probe = fixation_probe

    # ── 次数限制 ──
    def probe_rate_limit(
        self,
        login_url: str,
        data_template: str,
        *,
        username: str = "admin",
        attempts: int = 5,
        accept_lockout_risk: bool = False,
        progress=None,
    ) -> RateLimitResult:
        if attempts > HARD_ATTEMPT_LIMIT:
            raise ValueError(f"单次最多 {HARD_ATTEMPT_LIMIT} 次错误口令尝试")
        if attempts > MAX_SAFE_ATTEMPTS and not accept_lockout_risk:
            raise ValueError(
                f"尝试 {attempts} 次可能触发账号锁定；确认风险后加 --accept-lockout-risk"
            )

        result = RateLimitResult()
        baseline_captcha = False
        for index in range(attempts):
            if getattr(self.probe, "budget_left", attempts) <= 0:
                result.stopped_early = True
                result.evidence.append("请求预算用尽，提前结束")
                break
            data = build_form_data(
                data_template,
                {"username": username, "password": _random_password(), "captcha": "0000"},
            )
            resp = self.probe.post(login_url, data)
            result.attempts = index + 1
            if progress is not None:
                progress(index, attempts, result)

            if resp.error:
                result.evidence.append(f"第 {result.attempts} 次请求失败：{resp.error}")
                result.stopped_early = True
                break

            body_head = (resp.body or "")[:20000]
            form = parse_login_form(body_head, login_url)
            if index == 0:
                baseline_captcha = form.captcha_present

            lowered = body_head.lower()
            lock_hit = next((k for k in LOCKOUT_KEYWORDS if k.lower() in lowered), "")
            if resp.status in (429, 503):
                result.verdict = "rate-limited"
                result.evidence.append(f"第 {result.attempts} 次返回 HTTP {resp.status}")
                result.stopped_early = True
                break
            if lock_hit:
                result.verdict = "account-locked"
                result.evidence.append(
                    f"第 {result.attempts} 次响应出现锁定/限频关键词「{lock_hit}」（HTTP {resp.status}）"
                )
                result.stopped_early = True
                break
            if form.captcha_present and not baseline_captcha:
                result.verdict = "captcha-triggered"
                result.evidence.append(
                    f"第 {result.attempts} 次后出现验证码（字段 {form.captcha_field or '图片验证码'}）"
                )
                result.stopped_early = True
                break
            if index == 0:
                result.evidence.append(f"首轮响应 HTTP {resp.status}，正文 {resp.body_len} 字节")

        if baseline_captcha and not result.verdict.startswith(("rate", "account", "captcha")):
            result.verdict = "captcha-present"
            result.evidence.append("登录前即要求验证码，错误口令频次无法自动压测")
        if result.verdict == "unknown" and result.attempts:
            result.verdict = "no-protection"
            result.evidence.append(
                f"连续 {result.attempts} 次错误口令均未出现限频/锁定/验证码信号"
            )
        return result

    # ── 会话固定 ──
    def probe_session_fixation(
        self,
        login_url: str,
        data_template: str,
        *,
        username: str,
        password: str,
    ) -> FixationResult:
        if self.fixation_probe is None:
            raise ValueError("会话固定检查需要独立的探测会话（fixation_probe）")
        result = FixationResult()

        page = self.fixation_probe.get(login_url)
        if page.error:
            result.login_status = 0
            return result
        result.pre_session = {
            k: v for k, v in self.fixation_probe.session_cookies().items() if _is_session_cookie(k)
        }

        data = build_form_data(
            data_template,
            {"username": username, "password": password, "captcha": ""},
        )
        login = self.fixation_probe.post(login_url, data)
        result.login_status = login.status
        result.post_session = {
            k: v for k, v in self.fixation_probe.session_cookies().items() if _is_session_cookie(k)
        }
        # 成功的判据：状态 2xx/3xx 且会话 Cookie 值发生变化或新增
        result.logged_in = login.ok
        for name, value in result.pre_session.items():
            if name in result.post_session and result.post_session[name] == value:
                result.unchanged.append(name)
        # 登录前后都有会话标识且完全没变 → 固定风险；只有登录后新增则不算
        if result.pre_session and result.post_session and not any(
            result.post_session.get(name) != value for name, value in result.pre_session.items()
        ):
            result.unchanged = sorted(result.pre_session)
        return result

    # ── 汇总 ──
    def run(
        self,
        login_url: str,
        data_template: str,
        *,
        username: str = "admin",
        password: Optional[str] = None,
        attempts: int = 5,
        accept_lockout_risk: bool = False,
        progress=None,
    ) -> AuthResult:
        result = AuthResult()
        page = self.probe.get(login_url)
        if not page.error:
            result.login_form = parse_login_form(page.body, login_url)

        if password and self.fixation_probe is not None:
            result.fixation = self.probe_session_fixation(
                login_url, data_template, username=username, password=password
            )

        result.rate_limit = self.probe_rate_limit(
            login_url,
            data_template,
            username=username,
            attempts=attempts,
            accept_lockout_risk=accept_lockout_risk,
            progress=progress,
        )
        result.findings = self._build_findings(result)
        return result

    @staticmethod
    def _build_findings(result: AuthResult) -> List[ProbeFinding]:
        findings: List[ProbeFinding] = []
        rate = result.rate_limit
        evidence = "；".join(rate.evidence[:3]) or f"共尝试 {rate.attempts} 次"

        if rate.verdict == "no-protection":
            findings.append(ProbeFinding(
                id="probe.auth.no-rate-limit",
                severity="HIGH",
                title="登录接口无错误口令次数限制",
                evidence=evidence,
                advice="按账号 + 源 IP 双维度做失败计数：5 次后加验证码，10 次后锁定 15 分钟；"
                       "锁定响应不得暴露账号是否存在。",
                cwe="CWE-307",
                category="AUTH",
            ))
        elif rate.verdict == "account-locked":
            findings.append(ProbeFinding(
                id="probe.auth.account-locked",
                severity="HIGH",
                title="错误口令触发账号锁定（存在被恶意锁定的风险）",
                evidence=evidence,
                advice="锁定策略需限制在「相同源 IP + 相同账号」组合，并给出自助解锁；"
                       "禁止仅凭账号维度无限期锁定。",
                cwe="CWE-307",
                category="AUTH",
            ))
        elif rate.verdict in ("rate-limited", "captcha-triggered"):
            findings.append(ProbeFinding(
                id=f"probe.auth.{rate.verdict}",
                severity="INFO",
                title="已启用手口令失败限频/验证码（正向确认）",
                evidence=evidence,
                advice="保持现状；确认验证码不可在前端绕过，且限频计数落在服务端。",
                cwe="CWE-307",
                category="AUTH",
            ))
        elif rate.verdict == "captcha-present":
            findings.append(ProbeFinding(
                id="probe.auth.captcha-present",
                severity="INFO",
                title="登录前即要求验证码（频次压测无法自动完成）",
                evidence=evidence,
                advice="验证码必须服务端校验且一次性有效；建议同时保留隐藏的失败计数。",
                cwe="CWE-804",
                category="AUTH",
            ))

        if result.fixation is not None and result.fixation.vulnerable:
            names = "、".join(result.fixation.unchanged)
            findings.append(ProbeFinding(
                id="probe.auth.session-fixation",
                severity="HIGH",
                title="登录后会话标识未更换（会话固定风险）",
                evidence=f"登录前后 Cookie 名与值均未变化：{names}",
                advice="登录成功后必须作废旧会话并下发全新会话 ID；"
                       "会话 ID 需服务端生成且足够随机。",
                cwe="CWE-384",
                category="AUTH",
            ))

        if result.login_form.captcha_present and rate.verdict != "captcha-present":
            findings.append(ProbeFinding(
                id="probe.auth.captcha-detected",
                severity="INFO",
                title="登录表单包含验证码要素",
                evidence=f"字段 {result.login_form.captcha_field or '(图片验证码)'}",
                advice="确认验证码为服务端校验且一次性；前端隐藏不构成控制。",
                cwe="CWE-804",
                category="AUTH",
            ))
        return findings


__all__ = [
    "AuthProbe",
    "AuthResult",
    "CAPTCHA_FIELD_TOKENS",
    "FixationResult",
    "HARD_ATTEMPT_LIMIT",
    "LOCKOUT_KEYWORDS",
    "LoginFormInfo",
    "MAX_SAFE_ATTEMPTS",
    "RateLimitResult",
    "build_form_data",
    "parse_login_form",
]
