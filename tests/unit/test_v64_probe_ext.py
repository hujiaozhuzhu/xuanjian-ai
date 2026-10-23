"""v6.4 测试：目录探测（软 404）、认证检查、人工计划、HTML 报告。

全部离线：用 FakeProbe 模拟远端响应，CI 不对外发请求。
"""

from __future__ import annotations

from typing import Dict, List, Optional

import pytest

from fp_sentinel.probe.auth import (
    HARD_ATTEMPT_LIMIT,
    AuthProbe,
    build_form_data,
    parse_login_form,
)
from fp_sentinel.probe.dirs import (
    BACKUP_EXTENSIONS,
    DirectoryScanner,
    body_similarity,
    build_paths,
    normalize_body,
)
from fp_sentinel.probe.http import ProbeResponse
from fp_sentinel.probe.logic_plan import build_logic_plan, render_plan
from fp_sentinel.reporting.report_build import (
    ReportBundle,
    build_html_report,
    build_markdown_report,
)

# ════════════════════ 目录探测 ════════════════════


class RouteProbe:
    """按路径路由的假探针；未命中路由走 default 处理器。"""

    def __init__(self, routes: Dict[str, ProbeResponse], default, max_requests: int = 500):
        self.routes = routes
        self.default = default
        self.max_requests = max_requests
        self.requests_made = 0
        self.calls: List[str] = []

    @property
    def budget_left(self) -> int:
        return max(0, self.max_requests - self.requests_made)

    def get(self, url: str, **kwargs) -> ProbeResponse:
        self.calls.append(url)
        self.requests_made += 1
        for token, resp in self.routes.items():
            if token in url:
                return resp
        return self.default(url)

    def post(self, url: str, data=None, **kwargs) -> ProbeResponse:
        return self.get(url)


def _resp(url: str, status: int = 200, body: str = "", headers: Optional[Dict[str, str]] = None) -> ProbeResponse:
    return ProbeResponse(
        url=url, status=status, body=body, body_len=len(body), headers=headers or {}
    )


def _soft404_default(url: str) -> ProbeResponse:
    return _resp(url, 200, "<html><title>系统提示</title><p>页面不存在或已删除</p></html>")


def test_build_paths_dedup_and_extensions():
    paths = build_paths(["admin/", "/admin/", "login"], extensions=[".bak"])
    assert paths.count("admin/") == 1
    assert "login.bak" in paths
    assert "admin/.bak" not in paths, "目录路径不应追加文件后缀"


def test_build_paths_external_wordlist_replaces_builtin():
    paths = build_paths(["custom/a", "custom/b"])
    assert paths == ["custom/a", "custom/b"]


def test_normalize_body_and_similarity():
    a = normalize_body("<html>  token-abc  页面不存在 </html>", "token-abc")
    b = normalize_body("<html>  token-xyz  页面不存在 </html>", "token-xyz")
    assert "token-abc" not in a and "token-xyz" not in b
    assert "{{token}}" in a
    assert body_similarity(a, b) > 0.95


def test_soft_404_environment_reports_nothing():
    """关键回归：任意路径都返回同一张错误页时，不得报任何命中。"""
    probe = RouteProbe({}, _soft404_default)
    result = DirectoryScanner(probe).run("https://a/", build_paths()[:30])
    assert result.baseline.soft_404 is True
    assert result.hits == [], [h.path for h in result.hits]


def test_hard_404_environment_finds_real_paths():
    routes = {
        "/admin/": _resp("https://a/admin/", 200, "<html><title>后台管理</title>ok</html>"),
        "/.git/config": _resp("https://a/.git/config", 200, "[core]\n\trepositoryformatversion = 0"),
        "/actuator/env": _resp("https://a/actuator/env", 403, "Forbidden"),
    }
    probe = RouteProbe(routes, lambda url: _resp(url, 404, "not found"))
    result = DirectoryScanner(probe).run("https://a/", build_paths()[:80])

    found = {hit.path: hit for hit in result.hits}
    assert "admin/" in found
    assert "admin/" in found and found["admin/"].kind == "confirmed"
    assert found[".git/config"].severity == "HIGH"
    assert found["actuator/env"].kind == "protected"
    assert result.baseline.soft_404 is False


def test_directory_listing_is_detected():
    routes = {
        "/upload/": _resp(
            "https://a/upload/", 200, "<html><title>Index of /upload</title>Parent Directory</html>"
        )
    }
    probe = RouteProbe(routes, lambda url: _resp(url, 404, "nf"))
    result = DirectoryScanner(probe).run("https://a/", ["upload/"])
    hit = result.hits[0]
    assert hit.kind == "directory-listing"
    assert hit.severity == "HIGH"


def test_dirs_respect_request_budget():
    probe = RouteProbe({}, lambda url: _resp(url, 404, "nf"), max_requests=10)
    result = DirectoryScanner(probe).run(
        "https://a/", build_paths()[:50], max_requests=10
    )
    assert result.tested <= 10
    assert result.stopped_reason


# ════════════════════ 认证检查 ════════════════════

LOGIN_HTML = """<html><body>
<form action="/login" method="post">
  <input name="username" type="text">
  <input name="password" type="password">
  <input name="captcha" type="text">
  <img src="/captcha.jpg">
</form></body></html>"""


def test_parse_login_form_detects_captcha_and_method():
    form = parse_login_form(LOGIN_HTML, "https://a/login")
    assert form.has_password_field
    assert form.method == "post"
    assert form.captcha_field == "captcha"
    assert form.captcha_image is True
    assert "username" in form.fields


def test_parse_login_form_without_password():
    form = parse_login_form("<html><form><input name=q></form></html>", "https://a/")
    assert not form.has_password_field
    assert not form.captcha_present


def test_build_form_data_substitutes_placeholders():
    data = build_form_data("u={username}&p={password}&c={captcha}", {
        "username": "admin", "password": "x", "captcha": "1234",
    })
    assert data == {"u": "admin", "p": "x", "c": "1234"}


class AuthProbeStub:
    """按调用次数返回不同响应的认证探测假探针。"""

    def __init__(self, responses: List[ProbeResponse], *, page: Optional[ProbeResponse] = None,
                 cookies: Optional[Dict[str, str]] = None):
        self.responses = responses
        self.page = page or _resp("https://a/login", 200, "<html><body><form><input name=password type=password></form></body></html>")
        self.cookies = cookies or {}
        self.requests_made = 0
        self.max_requests = 100
        self.posted: List[Dict[str, str]] = []

    @property
    def budget_left(self) -> int:
        return self.max_requests - self.requests_made

    def get(self, url: str, **kwargs) -> ProbeResponse:
        self.requests_made += 1
        return self.page

    def post(self, url: str, data=None, **kwargs) -> ProbeResponse:
        self.requests_made += 1
        self.posted.append(dict(data or {}))
        index = min(len(self.posted) - 1, len(self.responses) - 1)
        return self.responses[index]

    def session_cookies(self) -> Dict[str, str]:
        return dict(self.cookies)


def test_rate_limit_absent_is_high():
    probe = AuthProbeStub([
        _resp("https://a/login", 200, "用户名或密码错误") for _ in range(5)
    ])
    result = AuthProbe(probe).run(
        "https://a/login", "u={username}&p={password}",
        attempts=5, accept_lockout_risk=True,
    )
    assert result.rate_limit.verdict == "no-protection"
    ids = {f.id: f for f in result.findings}
    assert ids["probe.auth.no-rate-limit"].severity == "HIGH"


def test_rate_limit_429_is_positive():
    probe = AuthProbeStub([
        _resp("https://a/login", 200, "错误"),
        _resp("https://a/login", 429, "Too Many Requests"),
    ])
    result = AuthProbe(probe).run("https://a/login", "u={username}&p={password}",
                                 attempts=5, accept_lockout_risk=True)
    assert result.rate_limit.verdict == "rate-limited"
    assert result.rate_limit.stopped_early is True
    assert result.rate_limit.attempts == 2


def test_lockout_keyword_stops_immediately():
    probe = AuthProbeStub([
        _resp("https://a/login", 200, "密码错误"),
        _resp("https://a/login", 200, "账号已锁定，请稍后再试"),
    ])
    result = AuthProbe(probe).run("https://a/login", "u={username}&p={password}",
                                 attempts=5, accept_lockout_risk=True)
    assert result.rate_limit.verdict == "account-locked"
    assert result.rate_limit.attempts == 2, "出现锁定信号必须立刻停手"


def test_captcha_appears_after_failures():
    probe = AuthProbeStub([
        _resp("https://a/login", 200, "密码错误"),
        _resp("https://a/login", 200, LOGIN_HTML),
    ])
    result = AuthProbe(probe).run("https://a/login", "u={username}&p={password}",
                                 attempts=5, accept_lockout_risk=True)
    assert result.rate_limit.verdict == "captcha-triggered"


def test_attempts_over_safe_threshold_requires_flag():
    probe = AuthProbeStub([_resp("https://a/login", 200, "x")])
    with pytest.raises(ValueError):
        AuthProbe(probe).run("https://a/login", "u={username}&p={password}", attempts=5)


def test_attempts_hard_limit():
    probe = AuthProbeStub([_resp("https://a/login", 200, "x")])
    with pytest.raises(ValueError):
        AuthProbe(probe).run(
            "https://a/login", "u={username}&p={password}",
            attempts=HARD_ATTEMPT_LIMIT + 1, accept_lockout_risk=True,
        )


def test_session_fixation_detected_when_cookie_unchanged():
    main = AuthProbeStub([_resp("https://a/login", 200, "ok")])
    fixation = AuthProbeStub(
        [_resp("https://a/login", 302, "")],
        cookies={"JSESSIONID": "abc123"},
    )
    result = AuthProbe(main, fixation_probe=fixation).run(
        "https://a/login", "u={username}&p={password}", password="right", attempts=1,
    )
    assert result.fixation is not None
    assert result.fixation.vulnerable is True
    assert "JSESSIONID" in result.fixation.unchanged


def test_session_fixation_not_flagged_when_cookie_rotated():
    main = AuthProbeStub([_resp("https://a/login", 200, "ok")])

    class RotatingProbe(AuthProbeStub):
        def __init__(self):
            super().__init__([_resp("https://a/login", 302, "")], cookies={"JSESSIONID": "old"})
            self.first = True

        def post(self, url, data=None, **kwargs):
            self.cookies = {"JSESSIONID": "new"}
            return super().post(url, data, **kwargs)

    result = AuthProbe(main, fixation_probe=RotatingProbe()).run(
        "https://a/login", "u={username}&p={password}", password="right", attempts=1,
    )
    assert result.fixation.vulnerable is False


# ════════════════════ 人工计划 ════════════════════


def test_logic_plan_default_has_all_cases():
    cases = build_logic_plan()
    assert len(cases) >= 8
    assert {c.id for c in cases} >= {"L-01", "L-02", "L-04"}


def test_logic_plan_kind_filter_and_context():
    cases = build_logic_plan(base_url="https://a", endpoint="/api/order", param="amount",
                            kinds=["L-01"])
    assert len(cases) == 1
    assert cases[0].id == "L-01"
    assert any("/api/order" in step for step in cases[0].steps)


def test_logic_plan_render_contains_discipline():
    text = render_plan(build_logic_plan())
    assert "业务逻辑人工验证计划" in text
    assert "无法机检" in text
    assert "执行纪律" in text


# ════════════════════ HTML 报告 ════════════════════


def _findings():
    return [
        {
            "rule_id": "js.authfront.hardcoded-crypto-key",
            "severity": "HIGH",
            "file_path": "C:/x/ase.js",
            "line_start": 7,
            "message": "字面量 AES 密钥",
        },
        {
            "rule_id": "js.authfront.dom-taint-sink",
            "severity": "HIGH",
            "file_path": "C:/x/publicLogin.js",
            "line_start": 93,
            "message": "DOM 型 XSS <script>alert(1)</script>",
        },
        {
            "rule_id": "js.crypto.md5",
            "severity": "MEDIUM",
            "file_path": "C:/x/publicLogin.js",
            "line_start": 14,
            "message": "MD5",
        },
    ]


def test_html_report_sections_and_escaping():
    bundle = ReportBundle(target="https://example.com", findings=_findings(), tool_version="6.4.0")
    html = build_html_report(bundle)
    for marker in ("结论摘要", "硬编码", "弱加密", "构造链", "问题主题详情", "动态探针", "覆盖率与免责"):
        assert marker in html, marker
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "sev-high" in html


def test_html_report_uses_no_emoji_and_no_gradient():
    html = build_html_report(ReportBundle(findings=_findings()))
    assert "linear-gradient" not in html
    for char in ("🚀", "✅", "⚠️", "🔒"):
        assert char not in html


def test_html_report_renders_themes_and_probe():
    probe = {
        "findings": [
            {"id": "probe.csp.missing", "severity": "MEDIUM", "title": "未配置 CSP",
             "evidence": "无 content-security-policy", "advice": "加 CSP"},
        ],
        "traversal": {
            "tested": 3,
            "stopped_reason": "已命中",
            "hits": [{"target": "/etc/passwd", "status": 200, "marker_desc": "passwd",
                      "payload": "../../etc/passwd"}],
        },
        "dirs": {
            "tested": 12,
            "baseline": {"status": 404, "typical_length": 0, "soft_404": False},
            "hits": [{"path": ".git/config", "status": 200, "kind": "confirmed",
                      "severity": "HIGH", "title": "git"}],
        },
        "auth": {
            "login_form": {"has_password_field": True, "captcha_field": ""},
            "rate_limit": {"attempts": 5, "verdict": "no-protection"},
            "findings": [{"title": "无限频", "severity": "HIGH", "evidence": "5 次无变化"}],
        },
    }
    html = build_html_report(ReportBundle(findings=_findings(), probe=probe))
    assert "凭据在客户端明文可取" in html or "硬编码密钥" in html
    assert "未配置 CSP" in html
    assert "/etc/passwd" in html
    assert ".git/config" in html
    assert "无限频" in html


def test_html_report_empty_findings_is_honest():
    html = build_html_report(ReportBundle(findings=[]))
    assert "0 命中不等于安全" in html


def test_markdown_report_has_three_sections():
    md = build_markdown_report(ReportBundle(findings=_findings()))
    assert "① " in md and "② " in md and "③ " in md
    assert "js.authfront.hardcoded-crypto-key" in md


def test_severity_counts_in_kpi():
    html = build_html_report(ReportBundle(findings=_findings()))
    assert ">2</b>" in html  # 两条 HIGH
