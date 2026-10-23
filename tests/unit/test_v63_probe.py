"""v6.3 动态探针测试：字典规模/质量、特征识别、限速预算、授权门禁。

这些测试全部离线——用 FakeProbe 替代真实网络，保证 CI 不对外发请求。
"""

from __future__ import annotations

from typing import Dict, List, Optional

import pytest

from fp_sentinel.probe import assets_check, headers_check, traversal
from fp_sentinel.probe.guard import (
    AUTHORIZATION_ENV,
    AuthorizationError,
    is_authorized,
    require_authorization,
)
from fp_sentinel.probe.headers_check import ProbeFinding, analyze_headers, parse_csp
from fp_sentinel.probe.assets_check import analyze_assets, find_sourcemap_refs
from fp_sentinel.probe.http import ProbeResponse
from fp_sentinel.probe.report import probe_report_to_dict, render_probe_markdown
from fp_sentinel.probe.traversal import (
    TraversalTester,
    _join,
    _set_param,
    build_traversal_wordlist,
    detect_leak,
    iter_traversal_payloads,
    load_wordlist,
    shipped_wordlist_path,
    wordlist_stats,
)

# ════════════════════ 字典 ════════════════════


def test_wordlist_size_in_requested_range():
    """用户要求 1~2 万条：这里钉死区间，防止后续改动把它做小或做爆炸。"""
    total = wordlist_stats().total
    assert 10_000 <= total <= 20_000, f"字典规模 {total} 超出 1~2 万区间"


def test_wordlist_is_unique():
    words = build_traversal_wordlist()
    assert len(words) == len(set(words))


def test_wordlist_covers_required_encodings():
    words = build_traversal_wordlist()
    joined = "\n".join(words)
    for token in ("../", "%2e%2e%2f", "%252e%252e%252f", "%c0%ae", "..\\", "..;/"):
        assert token in joined, f"缺少编码形态 {token}"


def test_wordlist_covers_linux_and_windows_targets():
    words = build_traversal_wordlist()
    joined = "\n".join(words)
    assert "/etc/passwd" in joined
    assert "/etc/shadow" in joined
    assert "win.ini" in joined
    assert "boot.ini" in joined


def test_join_does_not_double_separator():
    """`../` + `/etc/passwd` 不能拼成 `..//etc/passwd`（拼接噪音，不是有效载荷）。"""
    assert _join("../", "/etc/passwd") == "../etc/passwd"
    assert _join("..\\", "\\windows\\win.ini") == "..\\windows\\win.ini"


def test_standard_encodings_have_no_join_artifacts():
    """标准编码族不应出现 `..//` 拼接痕；`....//` 属过滤绕过技巧，另行保留。"""
    words = [
        item.word
        for item in iter_traversal_payloads(
            encodings=["raw_slash", "url_lower"], levels=[3],
            include_prefixes=False, include_deep=False,
        )
    ]
    assert words
    assert all("..//" not in w and "..\\\\" not in w for w in words)


def test_wordlist_filters_work():
    linux_only = wordlist_stats(os_filter="linux")
    windows_only = wordlist_stats(os_filter="windows")
    assert linux_only.total > 0 and windows_only.total > 0
    assert linux_only.total + windows_only.total == wordlist_stats().total

    shallow = wordlist_stats(levels=[1, 2])
    assert shallow.total < wordlist_stats().total
    assert set(shallow.by_level) <= {"1", "2"}


def test_payload_carries_provenance():
    item = next(iter_traversal_payloads(levels=[1], encodings=["raw_slash"], targets=["/etc/passwd"]))
    assert item.word == "../etc/passwd"
    assert item.encoding == "raw_slash"
    assert item.level == 1
    assert item.target == "/etc/passwd"
    assert item.marker_key == "etc_passwd"


def test_shipped_wordlist_matches_generator():
    """随包 gz 字典必须与生成器逐条一致——否则发布出去的就是「另一份字典」。"""
    path = shipped_wordlist_path()
    assert path, "随包字典缺失，请运行 export_shipped_wordlist()"
    assert load_wordlist() == build_traversal_wordlist()


def test_load_wordlist_from_explicit_path(tmp_path):
    target = tmp_path / "custom.txt"
    target.write_text(chr(10).join(["../a", "../b"]) + chr(10), encoding="utf-8")
    assert load_wordlist(str(target)) == ["../a", "../b"]


# ════════════════════ 特征识别 ════════════════════


@pytest.mark.parametrize(
    "body,expected_key",
    [
        ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:...", "etc_passwd"),
        ("root:$6$abc123$hash:19000:0:99999:7:::", "etc_shadow"),
        ("[fonts]\n[extensions]\n", "win_ini"),
        ("[boot loader]\ntimeout=30\n", "boot_ini"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIEpA", "ssh_key"),
        ("PATH=/usr/local/sbin:/usr/bin\nPWD=/var/www", "proc_environ"),
        ("Linux version 5.10.0-8-amd64 (gcc version 10.2.1)", "proc_version"),
        ('<?xml version="1.0"?><configuration><system.web>', "web_config"),
    ],
)
def test_detect_leak_positive(body, expected_key):
    hit = detect_leak(body)
    assert hit is not None
    assert hit[0] == expected_key


@pytest.mark.parametrize(
    "body",
    [
        "<html><body>用户名或密码错误</body></html>",
        '{"code":500,"message":"系统繁忙"}',
        "404 Not Found",
        "",
    ],
)
def test_detect_leak_negative_on_normal_pages(body):
    assert detect_leak(body) is None


# ════════════════════ URL 构造 ════════════════════


def test_set_param_preserves_other_params_and_does_not_rencode():
    url = "https://a/b?file=x&lang=zh"
    out = _set_param(url, "file", "../../etc/passwd")
    assert out == "https://a/b?file=../../etc/passwd&lang=zh"
    encoded = _set_param(url, "file", "%2e%2e%2fetc/passwd")
    assert "%252e" not in encoded, "载荷已被二次编码，等于白测"


def test_set_param_appends_missing_param():
    assert _set_param("https://a/b", "f", "../x") == "https://a/b?f=../x"


# ════════════════════ 在线验证（FakeProbe） ════════════════════


class FakeProbe:
    """按载荷内容返回预设响应，模拟一个真实的目录遍历漏洞点。"""

    def __init__(self, table: Dict[str, str], max_requests: int = 200, default: str = "<html>ok</html>"):
        self.table = table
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
        for token, body in self.table.items():
            if token in url:
                return ProbeResponse(url=url, status=200, body=body, body_len=len(body))
        return ProbeResponse(url=url, status=200, body=self.default, body_len=len(self.default))


def _payloads(words: List[str]):
    return [
        traversal.TraversalPayload(
            word=w, encoding="raw_slash", level=1, target="/etc/passwd", marker_key="etc_passwd"
        )
        for w in words
    ]


def test_tester_confirms_traversal_and_stops():
    probe = FakeProbe({"../etc/passwd": "root:x:0:0:root:/root:/bin/bash"})
    result = TraversalTester(probe).run(
        "https://a/down?file=a.txt", "file", _payloads(["../etc/passwd", "../../etc/passwd"])
    )
    assert result.hits, "应确认遍历"
    assert result.hits[0].marker == "etc_passwd"
    assert result.hits[0].target == "/etc/passwd"
    assert result.tested == 1, "命中即停，不应继续消耗请求"


def test_tester_reports_negative_with_explicit_boundary():
    probe = FakeProbe({})
    result = TraversalTester(probe).run("https://a/down?file=a.txt", "file", _payloads(["../x"]))
    assert not result.hits
    assert "未命中" in result.stopped_reason


def test_tester_respects_request_budget():
    probe = FakeProbe({}, max_requests=3)
    words = ["../a", "../b", "../c", "../d", "../e"]
    result = TraversalTester(probe).run(
        "https://a/down?file=x", "file", _payloads(words), max_requests=3
    )
    assert result.tested <= 3
    assert "上限" in result.stopped_reason or "预算" in result.stopped_reason


def test_tester_ignores_same_length_baseline_noise():
    """基线与响应长度一致时更可能是公共报错页，不算命中。"""
    body = "root:x:0:0:root:/root:/bin/bash"
    probe = FakeProbe({"../etc/passwd": body}, default=body)
    result = TraversalTester(probe).run(
        "https://a/down?file=x", "file", _payloads(["../etc/passwd"])
    )
    assert not result.hits


def test_tester_stops_when_baseline_leaks():
    probe = FakeProbe({}, default="root:x:0:0:root:/root:/bin/bash")
    result = TraversalTester(probe).run("https://a/down?file=x", "file", _payloads(["../x"]))
    assert not result.hits
    assert "基线" in result.stopped_reason


# ════════════════════ 授权门禁 ════════════════════


def test_authorization_required_by_default(monkeypatch):
    monkeypatch.delenv(AUTHORIZATION_ENV, raising=False)
    assert not is_authorized(False)
    with pytest.raises(AuthorizationError):
        require_authorization(False)
    require_authorization(True)  # 显式声明即通过


def test_authorization_env_var(monkeypatch):
    monkeypatch.setenv(AUTHORIZATION_ENV, "1")
    assert is_authorized(False)
    require_authorization(False)


# ════════════════════ 响应头 / Cookie ════════════════════


def make_response(url: str, headers: Dict[str, str], cookies: Optional[List[str]] = None) -> ProbeResponse:
    return ProbeResponse(
        url=url,
        status=200,
        headers={k.lower(): v for k, v in headers.items()},
        set_cookie=cookies or [],
        body="<html></html>",
        body_len=13,
    )


def test_csp_missing_is_reported():
    ids = {f.id for f in analyze_headers(make_response("https://a/", {}))}
    assert "probe.csp.missing" in ids
    assert "probe.hsts.missing" in ids


def test_csp_unsafe_inline_and_wildcard():
    resp = make_response(
        "https://a/",
        {"Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' http:"},
    )
    ids = {f.id for f in analyze_headers(resp)}
    assert "probe.csp.unsafe-inline" in ids
    assert "probe.csp.wildcard-script" in ids
    levels = {f.id: f.severity for f in analyze_headers(resp)}
    assert levels["probe.csp.wildcard-script"] == "HIGH"


def test_parse_csp_directives():
    parsed = parse_csp("default-src 'self'; script-src 'self' cdn.example.com")
    assert parsed["script-src"] == ["'self'", "cdn.example.com"]


def test_cookie_flags_all_missing_on_credential_cookie():
    resp = make_response(
        "https://a/",
        {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"},
        cookies=["ck_pw=123456; Path=/", "theme=dark; Secure; HttpOnly; SameSite=Lax"],
    )
    findings = {f.id: f for f in analyze_headers(resp)}
    assert findings["probe.cookie.no-httponly"].severity == "HIGH"
    assert findings["probe.cookie.no-secure"].severity == "HIGH"
    assert findings["probe.cookie.no-samesite"].severity == "MEDIUM"
    # 非凭据 Cookie 已带齐三项，不应再报
    assert sum(1 for f in analyze_headers(resp) if f.extra.get("cookie") == "theme") == 0


def test_samesite_none_without_secure():
    resp = make_response("https://a/", {}, cookies=["sid=1; SameSite=None"])
    ids = {f.id for f in analyze_headers(resp)}
    assert "probe.cookie.samesite-none-without-secure" in ids


def test_banner_version_disclosure():
    resp = make_response("https://a/", {"Server": "nginx/1.18.0", "X-Powered-By": "Express"})
    ids = {f.id for f in analyze_headers(resp)}
    assert "probe.banner.server" in ids
    assert "probe.banner.x-powered-by" not in ids, "无版本号不应报"


# ════════════════════ 外链资源 / sourcemap ════════════════════


def test_sri_missing_cross_origin_and_mixed_content():
    html = (
        '<html><head>'
        '<script src="https://cdn.example.com/jquery.min.js"></script>'
        '<link rel="stylesheet" href="http://cdn.example.com/a.css">'
        '<script>var a=1;</script>'
        "</head></html>"
    )
    resp = ProbeResponse(url="https://a/login", status=200, body=html, body_len=len(html))
    findings = {f.id: f for f in analyze_assets(resp, None)}
    assert "probe.sri.missing-cross-origin" in findings
    assert findings["probe.sri.missing-cross-origin"].severity == "HIGH"
    assert "probe.mixed-content" in findings
    assert "probe.inline-script.count" in findings


def test_sri_present_is_not_reported():
    html = (
        '<script src="https://cdn/a.js" '
        'integrity="sha384-abc" crossorigin="anonymous"></script>'
    )
    resp = ProbeResponse(url="https://a/", status=200, body=html, body_len=len(html))
    ids = {f.id for f in analyze_assets(resp, None)}
    assert "probe.sri.missing-cross-origin" not in ids


def test_sourcemap_reference_detected():
    refs = find_sourcemap_refs("var x=1;\n//# sourceMappingURL=app.js.map\n")
    assert refs == ["app.js.map"]


def test_sourcemap_probe_reports_exposed_file():
    class MapProbe:
        max_requests = 10

        def __init__(self):
            self.requests_made = 0

        @property
        def budget_left(self):
            return 10 - self.requests_made

        def get(self, url, **kwargs):
            self.requests_made += 1
            if url.endswith(".map"):
                return ProbeResponse(url=url, status=200, body='{"version":3,"mappings":"AAAA"}')
            return ProbeResponse(url=url, status=404, body="")

    html = '<script src="/static/app.js"></script>'
    resp = ProbeResponse(url="https://a/", status=200, body=html, body_len=len(html))
    findings = {f.id: f for f in analyze_assets(resp, MapProbe())}
    assert "probe.sourcemap.exposed" in findings
    assert findings["probe.sourcemap.exposed"].severity == "HIGH"


# ════════════════════ 渲染 ════════════════════


def test_report_render_contains_evidence_and_boundary():
    header_findings = [ProbeFinding(
        id="probe.cookie.no-httponly", severity="HIGH", title="Cookie 缺 HttpOnly",
        evidence="ck_pw=1", advice="加 HttpOnly", cwe="CWE-1004",
    )]
    probe = FakeProbe({"../etc/passwd": "root:x:0:0:root:/root:/bin/bash"})
    result = TraversalTester(probe).run(
        "https://a/d?f=x", "f", _payloads(["../etc/passwd"])
    )
    text = render_probe_markdown(
        url="https://a/d?f=x",
        header_findings=header_findings,
        traversal_result=result,
        requests_made=1,
    )
    assert "动态探针" in text
    assert "Cookie 缺 HttpOnly" in text
    assert "/etc/passwd" in text
    assert "确认可读取目标文件" in text
    assert "未命中 ≠ 不可遍历" not in text  # 命中了就不该出现否定话术


def test_dict_export_shape():
    payload = probe_report_to_dict(
        url="https://a/",
        header_findings=[ProbeFinding(
            id="probe.csp.missing", severity="MEDIUM", title="t", evidence="e", advice="a"
        )],
        requests_made=2,
    )
    assert payload["counts"]["header"] == 1
    assert payload["findings"][0]["id"] == "probe.csp.missing"
