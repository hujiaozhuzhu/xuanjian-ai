"""靶场回归测试：IDC/ISP 登录口前端 JS（第二轮复测靶场）。

来源：《玄鉴 v6.0 第二轮复测复盘》六、急需改进 #1（最高优先）：
「把本次 10 个 JS 及人工 15 项基线固化为 tests/fixtures/target-idc-login/，
CI 中要求关键项必须命中、误报样本必须不命中。没有回归集的规则迭代，
下一轮还会把修好的再改坏。」

本文件把这些断言固化下来：
- must_hit：第二轮点名漏报的项（ase.js 密钥、ECB、DOM XSS、Math.random、anji 域名、RSA）
- must_not_hit：第二轮确认的误报样本（数字下标、img data:、CSS display、错误 CVE 映射）
- 结构约束：同文件同行不得重复计数（合并生效）、业务/库文件计数稳定
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from fp_sentinel.scanners.js_scanner import JSScanner

FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "target-idc-login"
BASELINE_PATH = FIXTURE_DIR / "baseline.json"

# fixtures 因客户数据脱敏已于 2026-12 移除；保留测试骨架，样本就绪后自动恢复执行
if not FIXTURE_DIR.exists():
    pytest.skip("fixture removed (样本替换); awaiting sanitized samples", allow_module_level=True)



def _baseline() -> dict:
    return json.loads(BASELINE_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def scan_output():
    """对靶场跑一次真实扫描，供本模块所有用例复用。"""
    scanner = JSScanner({})
    results = asyncio.run(scanner.scan(str(FIXTURE_DIR), language="javascript"))
    return results, scanner.last_coverage


def _name(path: str) -> str:
    return str(path).replace("\\", "/").rsplit("/", 1)[-1]


@pytest.mark.parametrize(
    "entry",
    _baseline()["must_hit"],
    ids=[f"{e['rule_id']}@{e['file']}" for e in _baseline()["must_hit"]],
)
def test_must_hit(scan_output, entry):
    """第二轮点名的漏报项必须命中（带行号则精确到行）。"""
    results, _ = scan_output
    matched = [
        r for r in results
        if r.rule_id == entry["rule_id"] and _name(r.file) == entry["file"]
    ]
    assert matched, (
        f"回归失败：{entry['rule_id']} 未在 {entry['file']} 命中 —— {entry['note']}"
    )
    if entry.get("line"):
        assert any(r.line == entry["line"] for r in matched), (
            f"回归失败：{entry['rule_id']} 在 {entry['file']} 命中于 "
            f"{[r.line for r in matched]}，期望第 {entry['line']} 行 —— {entry['note']}"
        )


@pytest.mark.parametrize(
    "entry",
    _baseline()["must_not_hit"],
    ids=[f"no-{e['rule_id']}" + (f"@{e['file']}" if e["file"] else "") for e in _baseline()["must_not_hit"]],
)
def test_must_not_hit(scan_output, entry):
    """第二轮确认的误报样本必须不再命中。"""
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


def test_business_and_vendor_split(scan_output):
    """库分流必须稳定：5 业务 + 5 第三方库。"""
    _, coverage = scan_output
    expected = _baseline()["expected"]
    assert coverage["business_files"] == expected["business_files"]
    assert coverage["vendor_files"] == expected["vendor_files"]


def test_finding_count_in_range(scan_output):
    """发现总数落在基线区间，防止规则改动导致数量级漂移。"""
    results, _ = scan_output
    expected = _baseline()["expected"]
    assert expected["min_findings"] <= len(results) <= expected["max_findings"], (
        f"发现总数 {len(results)} 超出基线区间 "
        f"[{expected['min_findings']}, {expected['max_findings']}]"
    )


def test_unique_location_count(scan_output):
    """独立位置数必须匹配第二轮复盘的「34 个独立点」口径。"""
    results, _ = scan_output
    expected = _baseline()["expected"]["unique_locations"]
    actual = JSScanner.unique_location_count(results)
    assert actual == expected, f"独立位置数 {actual} != 基线 {expected}"


def test_same_location_groups_are_annotated(scan_output):
    """同文件同行多规则必须被标注成组（非破坏性），供报告按位置去重。

    设计取舍：扫描层保留全部条目（不让只认 rule_id 的自动化丢规则），
    去重交给报告层按 location_group_id 处理。
    """
    results, _ = scan_output
    grouped = [
        r for r in results
        if (r.metadata or {}).get("location_group_id")
    ]
    assert grouped, "未发现任何同位置多规则分组——重复计数标注未生效"

    # 每个分组内至少两条命中，且恰好一条被标为主条目
    from collections import defaultdict

    by_group: dict[str, list] = defaultdict(list)
    for r in grouped:
        by_group[(r.metadata or {})["location_group_id"]].append(r)
    for group, items in by_group.items():
        assert len(items) >= 2, f"{group} 被标为分组却只有 {len(items)} 条"
        primaries = [i for i in items if (i.metadata or {}).get("is_location_primary")]
        assert len(primaries) == 1, f"{group} 主条目数量异常: {len(primaries)}"

    assert JSScanner.unique_location_count(results) < len(results), (
        "独立位置数应小于条目总数（存在同位置多规则）"
    )


def test_same_location_rules_recorded(scan_output):
    """被分组的同位置条目必须记录 same_location_rules，避免"重复计数"看不见全貌。"""
    results, _ = scan_output
    by_loc = {
        (r.file.replace("\\", "/").rsplit("/", 1)[-1], r.line): (r.metadata or {}).get(
            "same_location_rules"
        )
        for r in results
        if (r.metadata or {}).get("same_location_rules")
    }
    for pair in _baseline()["expected"]["merged_pairs"]:
        key = (pair["file"], pair["line"])
        rules = by_loc.get(key)
        assert rules, f"{key} 未记录 same_location_rules"
        for rule_id in pair["rules"]:
            assert rule_id in rules, f"{key} 的 same_location_rules 缺少 {rule_id}"


def test_group_findings_dedupes_by_location(scan_output):
    """报告分组层必须按位置去重，得到独立点数。"""
    from fp_sentinel.reporting.categorize import group_findings

    results, _ = scan_output
    deduped = group_findings(results)
    raw = group_findings(results, dedupe_locations=False)
    assert deduped.total < raw.total, "分组去重未生效"
    assert deduped.total == JSScanner.unique_location_count(results)


def test_asejs_headline_regressions(scan_output):
    """单点锁死第二轮最尖锐的两处漏报（ase.js 密钥 + ECB）。"""
    results, _ = scan_output
    ase = {r.rule_id for r in results if _name(r.file) == "ase.js"}
    assert "js.authfront.hardcoded-crypto-key" in ase, "ase.js 固定 AES 密钥又漏报了"
    assert "js.crypto.ecb-mode" in ase, "ase.js ECB 模式又漏报了"


def test_sca_knowledge_base_integrity():
    """SCA 知识库自检：同一 CVE 不得映射到多个组件（防张冠李戴）。"""
    from fp_sentinel.scanners.vendor_detector import KNOWN_LIB_VULNS

    cve_owner: dict[str, str] = {}
    clashes: list[str] = []
    for lib, entries in KNOWN_LIB_VULNS.items():
        for _spec, cve, _desc, _sev in entries:
            if not cve.startswith("CVE-"):
                continue
            owner = cve_owner.setdefault(cve, lib)
            if owner != lib:
                clashes.append(f"{cve} 同时属于 {owner} 与 {lib}")
    assert not clashes, f"SCA 知识库存在错误映射: {clashes}"


def test_language_alias_reaches_js_scanner():
    """回归：--lang js 必须路由到内置 JS 扫描器（第一轮根因）。"""
    from fp_sentinel.scanners.manager import ScannerManager, normalize_language
    from fp_sentinel.models import ScanTool

    manager = ScannerManager({"js_scanner": {"enabled": True}, "semgrep": {"enabled": True}})
    tools = manager._select_scanners(normalize_language("js"))
    assert ScanTool.JS_SCANNER in tools


def test_vendor_split_feeds_semgrep_business_targets():
    """回归：库分流必须传导到 semgrep（第二轮点名"库分流没有传导给 semgrep"）。

    实测 semgrep 的 --exclude 对显式文件目标不生效，因此必须改为只传业务文件。
    """
    from fp_sentinel.scanners.manager import ScannerManager
    from fp_sentinel.scanners.semgrep_scanner import SemgrepScanner

    manager = ScannerManager({"js_scanner": {"enabled": True}, "semgrep": {"enabled": True}})
    business, vendor = manager._vendor_split(str(FIXTURE_DIR))

    assert len(business) == 5 and len(vendor) == 5
    assert all("jquery" not in p and "crypto-js" not in p for p in business)

    scanner = SemgrepScanner({"timeout": 300})
    cmd = scanner._build_command(str(FIXTURE_DIR), "javascript", None, None, None, business)

    targets = [c for c in cmd if c.endswith(".js")]
    assert len(targets) == 5, f"semgrep 目标应只有 5 个业务文件，实际 {targets}"
    assert not any("jquery" in t or "crypto-js" in t for t in targets)
    assert str(FIXTURE_DIR) not in cmd, "显式目标模式下不应再传整个目录（会重新扫入库文件）"
    assert "--timeout" in cmd and "--max-target-bytes" in cmd
