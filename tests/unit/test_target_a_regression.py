"""靶场回归：target-a 登录口（第三轮实战靶场 · 压缩 min 库 + HTML 内联脚本）。

来源：《玄鉴 v6.1 第三轮实战复盘（target-a 登录口）》四、P1-C：
「本轮靶场应新增进测试集的样本：_inline_login_extracted.js:149（公钥硬编码真阳）、
ew_login.js:157-173（cookie 凭据落盘，期望真阳）、jsencrypt.min.js（期望 13→≤1 条
聚合输出）、index.html:206（Base64 口令，期望真阳）、$yhdm.val()==""（期望不报）。」

本文件把这条要求固化为断言，并额外锁死：
- 压缩库不得产出业务级 CRITICAL/HIGH（severity 失真）
- vendor 指纹与版本提取（jsencrypt v2.3.1、jquery.cookie 与 jquery 区分）
- HTML 内联脚本必须参与扫描
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from fp_sentinel.scanners.js_scanner import JSScanner
from fp_sentinel.scanners.vendor_detector import detect_vendor_file, extract_header_banner

FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "target-a-login"
BASELINE_PATH = FIXTURE_DIR / "baseline.json"

# fixtures 因客户数据脱敏已于 2026-12 移除；保留测试骨架，样本就绪后自动恢复执行
if not FIXTURE_DIR.exists():
    pytest.skip("fixture removed (样本替换); awaiting sanitized samples", allow_module_level=True)



def _baseline() -> dict:
    return json.loads(BASELINE_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def scan_output():
    scanner = JSScanner({})
    results = asyncio.run(scanner.scan(str(FIXTURE_DIR), language="javascript"))
    return results, scanner.last_coverage


def _name(path) -> str:
    return str(path).replace("\\", "/").rsplit("/", 1)[-1]


@pytest.mark.parametrize(
    "entry",
    _baseline()["must_hit"],
    ids=[f"{e['rule_id']}@{e['file']}" for e in _baseline()["must_hit"]],
)
def test_must_hit(scan_output, entry):
    """第三轮点名的漏报项必须命中（带行号则精确到行）。"""
    results, _ = scan_output
    matched = [
        r for r in results
        if r.rule_id == entry["rule_id"] and _name(r.file) == entry["file"]
    ]
    assert matched, f"回归失败：{entry['rule_id']} 未在 {entry['file']} 命中 —— {entry['note']}"
    if entry.get("line"):
        assert any(r.line == entry["line"] for r in matched), (
            f"回归失败：{entry['rule_id']}@{entry['file']} 命中于 "
            f"{[r.line for r in matched]}，期望第 {entry['line']} 行"
        )


@pytest.mark.parametrize(
    "entry",
    _baseline()["must_not_hit"],
    ids=[f"no-{e['rule_id']}" + (f"@{e['file']}" if e["file"] else "") for e in _baseline()["must_not_hit"]],
)
def test_must_not_hit(scan_output, entry):
    """第三轮确认的误报样本必须不再命中。"""
    results, _ = scan_output
    offenders = [
        r for r in results
        if r.rule_id == entry["rule_id"]
        and (entry["file"] is None or _name(r.file) == entry["file"])
    ]
    assert not offenders, (
        f"误报回归：{entry['rule_id']} 仍命中 "
        f"{[(_name(r.file), r.line) for r in offenders]} —— {entry['note']}"
    )


def test_coverage_counts(scan_output):
    """业务/库/HTML 文件计数必须稳定。"""
    _, coverage = scan_output
    expected = _baseline()["expected"]
    assert coverage["business_files"] == expected["business_files"]
    assert coverage["vendor_files"] == expected["vendor_files"]
    assert coverage["html_files"] == expected["html_files"]


def test_finding_count_and_unique(scan_output):
    results, _ = scan_output
    expected = _baseline()["expected"]
    assert expected["min_findings"] <= len(results) <= expected["max_findings"], (
        f"发现总数 {len(results)} 超出基线区间"
    )
    assert JSScanner.unique_location_count(results) == expected["unique_locations"]


def test_minified_libraries_never_emit_business_severity(scan_output):
    """压缩/第三方库不得产出业务级 CRITICAL/HIGH（第三轮 severity 失真项）。"""
    results, coverage = scan_output
    minified_files = {
        v["file"] for v in coverage.get("vendor_libraries", []) if v.get("file")
    }
    offenders = [
        r for r in results
        if str(r.file) in minified_files
        and getattr(r.severity, "value", "") in ("CRITICAL", "HIGH")
    ]
    assert not offenders, (
        f"压缩/库文件直出高危：{[(_name(r.file), r.rule_id, r.severity.value) for r in offenders]}"
    )


def test_jsencrypt_identified_with_version():
    """jsencrypt 必须被识别为库并提到 2.3.1（第三轮最大遗憾）。"""
    path = FIXTURE_DIR / "jsencrypt.min.js"
    head = path.read_text(encoding="utf-8", errors="ignore")[:65536]
    info = detect_vendor_file(path, head)
    assert info.is_vendor, "jsencrypt.min.js 未被判定为第三方库"
    assert info.library == "jsencrypt"
    assert info.version == "2.3.1"


def test_jquery_cookie_not_confused_with_jquery():
    """jquery.cookie 必须独立成项，不得错归为 jquery。"""
    path = FIXTURE_DIR / "jquery.cookie-min.js"
    head = path.read_text(encoding="utf-8", errors="ignore")[:65536]
    info = detect_vendor_file(path, head)
    assert info.is_vendor
    assert info.library == "jquery-cookie"


def test_generic_banner_extraction():
    """通用 `/*! Name vX.Y.Z */` 横幅提取（含多行注释形态）。"""
    assert extract_header_banner('/*! JSEncrypt v2.3.1 | https://x */') == ("jsencrypt", "2.3.1")
    assert extract_header_banner(
        "/*!\n * Bootstrap v3.3.6 (http://getbootstrap.com)\n */"
    ) == ("bootstrap", "3.3.6")
    assert extract_header_banner("function x(){return 1}") == (None, None)


def test_html_inline_scripts_are_scanned(scan_output):
    """HTML 内联脚本必须参与扫描（否则 Base64 口令/ActiveX 全漏）。"""
    results, coverage = scan_output
    html_hits = [r for r in results if _name(r.file).endswith(".html")]
    assert html_hits, "HTML 内联脚本未被扫描"
    assert coverage["html_files"] >= 4


def test_external_script_tags_not_scanned():
    """外链 <script src=...> 不应被当内联脚本扫描。"""
    from fp_sentinel.scanners.js_scanner import mask_html_inline_scripts

    html = (
        '<html>\n'
        '<script src="/a/jquery.min.js"></script>\n'
        '<script type="text/javascript">\n'
        'var a = 1;\n'
        '</script>\n'
        '</html>\n'
    )
    masked = mask_html_inline_scripts(html)
    lines = masked.split("\n")
    assert lines[1].strip() == "", "外链脚本行不应保留"
    assert "var a = 1;" in lines[3], "内联脚本行应保留且行号不变"
