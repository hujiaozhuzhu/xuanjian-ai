"""v6.2 工程与误报治理回归（第三轮实战/复测复盘 P0 项）。

覆盖：
- 管理器级看门狗：扫描器挂死不得拖垮主管线（第三轮复测唯一新引入 P0）
- 扫描器健康探活：进程启动即挂 → SKIP 而非无限等待
- `--scanner js` 别名：把"绕管线直调"合法化
- 置信度 → 严重度上限（P0-C）
- 通用 XSS sink 按是否见到可控来源调级
- 压缩产物聚合降噪（P0-A）
- hidden-field-trust 收窄 / cookie 只认写入 / 新增三类规则（P1-A）
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from fp_sentinel.models import ScanResult, ScanTool, Severity
from fp_sentinel.scanners.js_scanner import JSScanner
from fp_sentinel.scanners.manager import (
    SCANNER_ALIASES,
    ScannerManager,
    normalize_scanner_name,
)


# ── 测试替身 ──

class _FakeScanner:
    """可控行为的扫描器替身。"""

    def __init__(self, *, hang: float = 0.0, probe_result=None, result=None):
        self.hang = hang
        self.probe_result = probe_result
        self._result = result or []
        self.available = True
        self.unavailable_reason = None
        self.last_execution = {}

    async def probe(self):
        return self.probe_result if self.probe_result is not None else (True, "")

    async def scan(self, target_path, language=None, **kwargs):
        if self.hang:
            await asyncio.sleep(self.hang)
        return list(self._result)


def _result(rule_id="js.authfront.key-echo", severity=Severity.HIGH):
    return ScanResult(
        tool=ScanTool.JS_SCANNER,
        rule_id=rule_id,
        file="a.js",
        line=1,
        severity=severity,
        message="m",
    )


def _manager_with(scanner: _FakeScanner, timeout: float = 0.3) -> ScannerManager:
    manager = ScannerManager({"js_scanner": {"enabled": True}})
    manager.scanners = {ScanTool.JS_SCANNER: scanner}
    manager.scanner_timeout = timeout
    manager.health_probe_timeout = 0.3
    return manager


# ── 1. 看门狗 / 探活 / 降级 ──

def test_watchdog_kills_hanging_scanner_and_continues(tmp_path):
    """挂死扫描器必须被看门狗终止，主管线照常返回（扫描器损失 ≠ 扫描失败）。"""
    scanner = _FakeScanner(hang=10)
    manager = _manager_with(scanner, timeout=0.2)

    start = asyncio.get_event_loop_policy().new_event_loop().time()
    results = asyncio.run(manager.scan(str(tmp_path), language="javascript"))

    assert results == []
    state = manager.last_execution
    assert state["status"] in ("failed", "partial", "no_scanners") or state["error_code"]
    messages = manager.get_unavailable_scanner_messages()
    assert any("[SKIP]" in m and "js_scanner" in m for m in messages), messages
    assert any(f["error_code"] == "TIMEOUT" for f in state["failures"]), state["failures"]


def test_health_probe_failure_skips_scanner(tmp_path):
    """探活失败 → SKIP 并给出原因，不进入扫描。"""
    scanner = _FakeScanner(probe_result=(False, "semgrep --version 超过 8s 未返回"))
    manager = _manager_with(scanner)

    results = asyncio.run(manager.scan(str(tmp_path), language="javascript"))

    assert results == []
    assert scanner.last_execution == {}, "探活失败不应真的去扫描"
    messages = manager.get_unavailable_scanner_messages()
    assert any("超过 8s 未返回" in m for m in messages), messages
    failures = manager.last_execution["failures"]
    assert any(f["error_code"] == "TOOL_UNHEALTHY" for f in failures), failures


def test_health_probe_timeout_skips_scanner(tmp_path):
    """探活自身挂死也要被上限截断。"""
    class _HangProbe(_FakeScanner):
        async def probe(self):
            await asyncio.sleep(10)
            return True, ""

    manager = _manager_with(_HangProbe())
    results = asyncio.run(manager.scan(str(tmp_path), language="javascript"))
    assert results == []
    assert any("探活超时" in m for m in manager.get_unavailable_scanner_messages())


def test_healthy_scanner_still_returns_results(tmp_path):
    """探活通过时结果照常返回。"""
    manager = _manager_with(_FakeScanner(result=[_result()]))
    results = asyncio.run(manager.scan(str(tmp_path), language="javascript"))
    assert len(results) == 1


# ── 2. 扫描器别名 ──

@pytest.mark.parametrize("alias,expected", [
    ("js", "js_scanner"),
    ("javascript", "js_scanner"),
    ("js_scanner", "js_scanner"),
    ("py", "python_scanner"),
    ("go", "go_scanner"),
    ("golang", "go_scanner"),
    ("java", "findsecbugs"),
    ("semgrep", "semgrep"),
])
def test_scanner_aliases(alias, expected):
    assert normalize_scanner_name(alias) == expected


def test_alias_resolves_to_enum():
    assert ScanTool(normalize_scanner_name("js")) is ScanTool.JS_SCANNER
    assert "js" in SCANNER_ALIASES


# ── 3. 置信度 → 严重度上限 ──

@pytest.mark.parametrize("confidence,expected", [
    (1.0, Severity.CRITICAL),
    (0.9, Severity.CRITICAL),
    (0.7, Severity.CRITICAL),
    (0.6, Severity.MEDIUM),
    (0.55, Severity.MEDIUM),
    (0.4, Severity.LOW),
    (0.3, Severity.LOW),
])
def test_cap_severity_by_confidence(confidence, expected):
    assert JSScanner.cap_severity_by_confidence(Severity.CRITICAL, confidence) is expected


def test_cap_never_upgrades():
    """上限只降不升。"""
    assert JSScanner.cap_severity_by_confidence(Severity.LOW, 0.2) is Severity.LOW
    assert JSScanner.cap_severity_by_confidence(Severity.MEDIUM, 0.9) is Severity.MEDIUM


# ── 4. 通用 XSS sink 调级 ──

def test_sink_severity_downgraded_without_taint_source():
    scanner = JSScanner({})
    line = '$w(s2[i]).innerHTML=s1[i]+"已安装！";'
    assert scanner._refine_severity(
        "js.xss.innerhtml", line, Severity.HIGH
    ) is Severity.MEDIUM


def test_sink_severity_kept_with_taint_source():
    scanner = JSScanner({})
    line = "$('#x').innerHTML = $yhdm.val() + '<b>x</b>';"
    assert scanner._refine_severity(
        "js.xss.innerhtml", line, Severity.HIGH
    ) is Severity.HIGH


# ── 5. 压缩产物聚合降噪 ──

def _scan_dir(tmp_path: Path, filename: str, body: str):
    path = tmp_path / filename
    path.write_text(body, encoding="utf-8")
    scanner = JSScanner({})
    return asyncio.run(scanner.scan(str(tmp_path), language="javascript")), scanner


def test_minified_bundle_aggregated_to_single_info(tmp_path):
    """未命中指纹库的压缩产物：多条命中合并为 1 条 INFO，保留原始规则与最高等级。

    注意用 ``bundle.js``（不以 .min.js 结尾）——带 .min.js 的文件会先被判为
    第三方库而走 SCA 通道，见下一个用例。
    """
    bundle = (
        "var a=1;function f(){eval(x);document.write(y);"
        "new Function('a');el.innerHTML=z+'q';}\n" + "var pad='" + "x" * 600 + "';\n"
    )
    results, scanner = _scan_dir(tmp_path, "bundle.js", bundle)

    aggregated = [r for r in results if r.rule_id == "js.minified.aggregated"]
    assert aggregated, "压缩产物未被聚合"
    assert len(aggregated) == 1
    agg = aggregated[0]
    assert agg.severity is Severity.INFO
    assert agg.metadata["minified"] is True
    assert agg.metadata["original_count"] >= 2
    assert agg.metadata["aggregated_rule_ids"]
    assert agg.metadata["max_original_severity"] in ("CRITICAL", "HIGH", "MEDIUM")
    # 压缩文件不得再直出业务级高危
    offenders = [
        r for r in results
        if r.rule_id != "js.minified.aggregated"
        and getattr(r.severity, "value", "") in ("CRITICAL", "HIGH")
        and Path(str(r.file)).name == "bundle.js"
    ]
    assert not offenders, offenders
    # 位置信息必须保留（不得为了让数字好看而丢弃真信号）
    demoted = [
        r for r in results
        if Path(str(r.file)).name == "bundle.js"
        and r.rule_id != "js.minified.aggregated"
    ]
    assert len(demoted) >= 2, "压缩产物内的逐条命中不应被丢弃"
    assert all(r.severity is Severity.MEDIUM for r in demoted), (
        "压缩产物内命中应统一降到 MEDIUM 以内"
    )
    assert any(r.metadata.get("severity_was") for r in demoted), (
        "降级必须留痕（metadata.severity_was）"
    )


def test_dot_min_js_routed_to_vendor_not_aggregate(tmp_path):
    """`.min.js` 命中库指纹后走 SCA 通道，不再由业务规则扫描。"""
    body = "function f(){eval(x);}\n" + "var pad='" + "x" * 600 + "';\n"
    results, scanner = _scan_dir(tmp_path, "app.min.js", body)
    assert not any(r.rule_id.startswith("js.injection") for r in results)
    assert not any(r.rule_id == "js.minified.aggregated" for r in results)
    assert scanner.last_coverage["vendor_files"] == 1


def test_normal_file_not_aggregated(tmp_path):
    results, _ = _scan_dir(tmp_path, "app.js", "function f(){ eval(userInput); }\n")
    assert not any(r.rule_id == "js.minified.aggregated" for r in results)
    assert any(r.rule_id == "js.injection.eval" for r in results)


# ── 6. 误报收窄与新规则 ──

def _scan_one(tmp_path: Path, code: str, name: str = "login.js"):
    path = tmp_path / name
    path.write_text(code, encoding="utf-8")
    scanner = JSScanner({})
    results = asyncio.run(scanner.scan(str(path), language="javascript"))
    return {(r.rule_id, r.line) for r in results}, results


def test_hidden_field_only_named_fields(tmp_path):
    """普通输入框空值校验不报；安全命名字段才报。"""
    code = (
        "if ($yhdm.val() == '') { return false; }\n"
        "if ($('#pubexponent').val() == '') { return false; }\n"
    )
    hits, _ = _scan_one(tmp_path, code)
    rules = {rid for rid, _line in hits}
    assert "js.authfront.hidden-field-trust" in rules
    lines = [line for rid, line in hits if rid == "js.authfront.hidden-field-trust"]
    assert lines == [2], f"只应命中安全命名字段所在行，实际 {lines}"


@pytest.mark.parametrize("code,should_hit", [
    ("$.cookie('ck_pw', mm, {expires:7});", True),
    ("$.cookie('ck_pw');", False),
    ("if ($.cookie('ck_remember') == 'true') { x(); }", False),
    ("$.cookie('ck_pw', null);", False),
])
def test_credential_in_cookie_write_only(tmp_path, code, should_hit):
    hits, _ = _scan_one(tmp_path, code)
    assert ("js.authfront.credential-in-cookie" in {r for r, _ in hits}) is should_hit


def test_base64_password_rule(tmp_path):
    hits, _ = _scan_one(tmp_path, "mmVal = $ismd5 ? mmVal : base64encode(mmVal);\n")
    assert "js.authfront.base64-password" in {r for r, _ in hits}


def test_legacy_activex_rule(tmp_path):
    hits, _ = _scan_one(tmp_path, "var ct = new ActiveXObject(s[i]);\n")
    assert "js.legacy.activex" in {r for r, _ in hits}


def test_hardcoded_public_key_message_mentions_public_key(tmp_path):
    """P1-B：RSA 公钥不得套用"对称密钥可被离线破解"文案。"""
    code = (
        'var publicKey = "<PUBKEY-REDACTED>gKCAQEA0fBr2ddq5s9VbNAR";\n'
    )
    _, results = _scan_one(tmp_path, code)
    hit = [r for r in results if r.rule_id == "js.authfront.hardcoded-crypto-key"]
    assert hit, "未命中硬编码密钥"
    assert "公钥" in hit[0].message
    assert "离线破解" not in hit[0].message
