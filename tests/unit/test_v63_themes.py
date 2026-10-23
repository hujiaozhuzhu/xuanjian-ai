"""v6.3 报告级语义聚合测试。

核心断言只有一条：**每个 finding 必须恰好落进一个主题**。
「没归类」和「没问题」是两件事，静默丢弃比误报更危险。
"""

from __future__ import annotations

from typing import Any, Dict, List

import pytest

from fp_sentinel.reporting.themes import (
    THEME_COMPONENTS,
    THEME_CREDENTIAL,
    THEME_FRONTEND_CRYPTO,
    THEME_GATE,
    THEME_HARDCODED,
    THEME_INJECTION,
    THEME_ORDER,
    THEME_TRANSPORT,
    THEME_UNCLASSIFIED,
    build_themes,
    classify_theme,
    theme_summary_line,
)


def F(rule_id: str, severity: str = "HIGH", **kwargs: Any) -> Dict[str, Any]:
    base = {
        "rule_id": rule_id,
        "severity": severity,
        "file_path": kwargs.pop("file_path", "app.js"),
        "line_start": kwargs.pop("line_start", 1),
        "message": "m",
        "cwe": kwargs.pop("cwe", ""),
    }
    base.update(kwargs)
    return base


@pytest.mark.parametrize(
    "rule_id,expected",
    [
        ("js.authfront.credential-in-cookie", THEME_CREDENTIAL),
        ("js.authfront.base64-password", THEME_CREDENTIAL),
        ("js.authfront.key-echo", THEME_CREDENTIAL),
        ("js.authfront.md5-password", THEME_FRONTEND_CRYPTO),
        ("js.authfront.rsa-no-padding", THEME_FRONTEND_CRYPTO),
        ("js.authfront.hardcoded-crypto-key", THEME_HARDCODED),
        ("js.authfront.fixed-key-iv", THEME_HARDCODED),
        ("js.authfront.client-only-gate", THEME_GATE),
        ("js.authfront.hidden-field-trust", THEME_GATE),
        ("js.authfront.dom-taint-sink", THEME_INJECTION),
        ("js.legacy.activex", THEME_COMPONENTS),
        ("js.authfront.thirdparty-baseurl", THEME_COMPONENTS),
        ("js.transport.http-request", THEME_TRANSPORT),
    ],
)
def test_rule_lands_in_expected_theme(rule_id, expected):
    assert classify_theme(F(rule_id)) == expected


def test_hardcoded_key_priority_over_crypto():
    """硬编码密钥同时命中 CRYPTO 与 SECRETS，报告里必须归到「硬编码」节。"""
    finding = F("js.authfront.hardcoded-crypto-key", cwe="CWE-798")
    assert classify_theme(finding) == THEME_HARDCODED


def test_probe_findings_are_not_unclassified():
    """动态探针结论必须复用同一套主题，不能全落到未归类。"""
    cases = {
        "probe.cookie.no-httponly": THEME_TRANSPORT,
        "probe.csp.unsafe-inline": THEME_TRANSPORT,
        "probe.sri.missing-cross-origin": THEME_COMPONENTS,
        "probe.sourcemap.exposed": THEME_COMPONENTS,
        "probe.traversal.confirmed": THEME_INJECTION,
    }
    for rule_id, expected in cases.items():
        assert classify_theme(F(rule_id, cwe="")) == expected, rule_id


def test_every_finding_lands_exactly_one_theme():
    findings = [
        F("js.authfront.credential-in-cookie"),
        F("js.authfront.md5-password"),
        F("js.authfront.hardcoded-crypto-key"),
        F("js.authfront.client-only-gate"),
        F("js.authfront.dom-taint-sink"),
        F("js.legacy.activex"),
        F("js.authfront.sensitive-endpoint", "LOW"),
        F("js.transport.http-request", "MEDIUM"),
        F("some.future.rule", "INFO"),
        F("", "INFO"),
    ]
    report = build_themes(findings)
    assert report.total_findings == len(findings)
    assert sum(report.counts().values()) == len(findings)


def test_unclassified_is_explicit_not_dropped():
    report = build_themes([F("some.future.rule")])
    unclassified = report.get(THEME_UNCLASSIFIED)
    assert unclassified.count == 1
    assert unclassified.rule_ids == ["some.future.rule"]


def test_theme_order_is_fixed():
    report = build_themes([F("js.legacy.activex")])
    assert [t.key for t in report.themes] == list(THEME_ORDER)


def test_dedupe_same_location_group():
    """同位置多规则只计一次，规则 ID 并入 same_location_rules。"""
    findings = [
        F("js.crypto.md5", file_path="a.js", line_start=14,
          metadata={"location_group_id": "a.js:14", "is_location_primary": True}),
        F("js.authfront.md5-password", file_path="a.js", line_start=14,
          metadata={"location_group_id": "a.js:14"}),
    ]
    report = build_themes(findings)
    assert report.total_findings == 1
    assert sum(report.counts().values()) == 1


def test_no_dedupe_keeps_both():
    findings = [
        F("js.crypto.md5", file_path="a.js", line_start=14,
          metadata={"location_group_id": "a.js:14"}),
        F("js.authfront.md5-password", file_path="a.js", line_start=14,
          metadata={"location_group_id": "a.js:14"}),
    ]
    report = build_themes(findings, dedupe_locations=False)
    assert report.total_findings == 2


def test_severity_is_worst_member():
    report = build_themes([
        F("js.authfront.dom-taint-sink", "HIGH"),
        F("js.injection.eval", "CRITICAL"),
    ])
    assert report.get(THEME_INJECTION).severity == "CRITICAL"


def test_locations_are_deduplicated_and_named():
    findings = [
        F("js.authfront.dom-taint-sink", file_path="C:/x/publicLogin.js", line_start=93),
        F("js.authfront.sensitive-endpoint", file_path="C:\\x\\publicLogin.js", line_start=93),
    ]
    theme = build_themes(findings, dedupe_locations=False).get(THEME_INJECTION)
    assert theme.locations == ["publicLogin.js:93"]


def test_render_markdown_contains_conclusion_and_actions():
    report = build_themes([F("js.authfront.credential-in-cookie")])
    text = report.render_markdown()
    assert "收敛为 1 个问题主题" in text
    assert "**结论**" in text
    assert "**黑盒验证动作**" in text
    assert "1. F12" in text


def test_zero_findings_is_not_safety_claim():
    report = build_themes([])
    assert report.nonempty == []
    text = report.render_markdown()
    assert "0 条机检命中" in text
    assert "0 命中不等于安全" in theme_summary_line(report)


def test_summary_line_lists_themes():
    report = build_themes([
        F("js.authfront.credential-in-cookie"),
        F("js.authfront.dom-taint-sink"),
    ])
    line = theme_summary_line(report)
    assert "2 条 → 2 个主题" in line


def test_dict_and_object_findings_mixed():
    class Obj:
        rule_id = "js.legacy.activex"
        severity = "MEDIUM"
        file_path = "b.js"
        line_start = 7
        message = "m"
        cwe = ""

    report = build_themes([Obj(), F("js.legacy.activex", file_path="c.js", line_start=9)])
    assert report.get(THEME_COMPONENTS).count == 2
