"""v6.0 审计能力增强测试。

覆盖《玄鉴使用复盘与改进建议》P0 四项：
- 语言别名路由（--lang js 必须命中内置 JS 扫描器）
- 第三方库分流 + 前端 SCA
- 登录口 auth-frontend 规则包（含注释感知）
- 覆盖率 / 0 命中免责块
- 24 项检查单强制门禁
"""

import asyncio
import json
from pathlib import Path

import pytest

from fp_sentinel.scanners.manager import ScannerManager, normalize_language
from fp_sentinel.scanners import vendor_detector as vd
from fp_sentinel.scanners.js_scanner import JSScanner
from fp_sentinel.models import ScanTool
from fp_sentinel.rules.js.auth_frontend_rules import (
    AUTH_FRONTEND_RULES,
    AUTH_FRONTEND_RULE_INDEX,
)
from fp_sentinel.execution.checklist import (
    ALLOWED_STATUSES,
    CHECKLIST_ITEMS,
    CHECKLIST_VERSION,
    STATUS_ABSENT,
    STATUS_FOUND,
    STATUS_NA,
    build_template,
    validate_checklist,
)
from fp_sentinel.reporting.categorize import (
    SECTION_CHAIN,
    SECTION_HARDCODED,
    SECTION_ORDER,
    SECTION_WEAK_CRYPTO,
    classify,
    group_findings,
    section_order,
)


# ── 1. 语言别名路由 ──

class TestLanguageAlias:
    @pytest.mark.parametrize("alias,canonical", [
        ("js", "javascript"),
        ("JS", "javascript"),
        ("jsx", "javascript"),
        ("mjs", "javascript"),
        ("ts", "typescript"),
        ("tsx", "typescript"),
        ("py", "python"),
        ("golang", "go"),
        ("jsp", "java"),
        ("javascript", "javascript"),
        ("auto", "auto"),
        ("", "auto"),
    ])
    def test_normalize_language(self, alias, canonical):
        assert normalize_language(alias) == canonical

    def test_unknown_language_passthrough(self):
        assert normalize_language("cobol") == "cobol"

    def test_js_alias_routes_to_js_scanner(self):
        """回归：旧实现 --lang js 落到 else 分支只选 semgrep，JSScanner 从不执行。"""
        manager = ScannerManager({
            "js_scanner": {"enabled": True},
            "semgrep": {"enabled": True},
        })
        selected = [t.value for t in manager._select_scanners(normalize_language("js"))]
        assert "js_scanner" in selected

    def test_scan_applies_alias(self, tmp_path):
        (tmp_path / "a.js").write_text("var x = 1;\n", encoding="utf-8")
        manager = ScannerManager({
            "js_scanner": {"enabled": True},
            "semgrep": {"enabled": False},
            "bandit": {"enabled": False},
            "findsecbugs": {"enabled": False},
        })
        asyncio.run(manager.scan(str(tmp_path), language="js"))
        assert "js_scanner" in manager.last_execution["executed_scanners"]


# ── 2. 库识别与 SCA ──

class TestVendorDetector:
    def test_version_lt(self):
        assert vd.version_lt("3.3.6", "4.3.1")
        assert not vd.version_lt("4.3.1", "4.3.1")
        assert not vd.version_lt(None, "4.3.1")

    def test_matches_range(self):
        assert vd._matches_range("3.3.6", "<4.3.1")
        assert not vd._matches_range("4.3.1", "<4.3.1")
        assert vd._matches_range("4.17.15", ">=4.0.0,<4.17.21")
        assert not vd._matches_range("4.17.21", ">=4.0.0,<4.17.21")

    def test_detect_minified_vendor_by_filename(self, tmp_path):
        f = tmp_path / "bootstrap.min.js"
        f.write_text("/*!\n * Bootstrap v3.3.6\n * Licensed under the MIT license\n */\n" + "x" * 600, encoding="utf-8")
        info = vd.detect_vendor_file(f, f.read_text(encoding="utf-8"))
        assert info.is_vendor
        assert info.library == "bootstrap"
        assert info.version == "3.3.6"

    def test_business_file_not_vendor(self, tmp_path):
        f = tmp_path / "publicLogin.js"
        body = "\n".join(
            "function f{0}() {{ return {0}; }}".format(i) for i in range(30)
        )
        f.write_text(body, encoding="utf-8")
        info = vd.detect_vendor_file(f, body)
        assert not info.is_vendor

    def test_known_vuln_bootstrap(self, tmp_path):
        findings = vd.scan_known_vulns("bootstrap", "3.3.6", "bootstrap.min.js")
        cves = {f.cve for f in findings}
        assert "CVE-2019-8331" in cves

    def test_version_unknown_advisory(self):
        findings = vd.scan_known_vulns("crypto-js", None, "crypto-js.js")
        assert any(f.cve == "ADVISORY-VERSION-UNKNOWN" for f in findings)

    def test_reachability(self):
        assert vd.assess_reachability("crypto-js", ["CryptoJS.AES.encrypt(a,b)"]) is True
        assert vd.assess_reachability("crypto-js", ["var x=1;"]) is False
        assert vd.assess_reachability("crypto-js", []) is None

    def test_split_files(self, tmp_path):
        lib = tmp_path / "jquery-3.7.1.js"
        lib.write_text("/*!\n * jQuery JavaScript Library v3.7.1\n */\n" + "y" * 600, encoding="utf-8")
        app = tmp_path / "app.js"
        app.write_text("var a=1;\n" * 40, encoding="utf-8")
        business, vendors = vd.split_files([lib, app])
        assert app in business
        assert any(v.library == "jquery" for v in vendors)


# ── 3. 登录口 auth-frontend 规则包 ──

class TestAuthFrontendRules:
    def test_rule_pack_non_empty(self):
        assert len(AUTH_FRONTEND_RULES) >= 12
        assert "js.authfront.commented-validation" in AUTH_FRONTEND_RULE_INDEX
        assert "js.authfront.hidden-field-trust" in AUTH_FRONTEND_RULE_INDEX

    def _scan(self, tmp_path, code: str):
        f = tmp_path / "login.js"
        f.write_text(code, encoding="utf-8")
        scanner = JSScanner({})
        results = asyncio.run(scanner.scan(str(f), language="javascript"))
        return {r.rule_id for r in results}

    def test_commented_validation_and_endpoint(self, tmp_path):
        code = (
            "function go(){\n"
            "// return false;\n"
            "// $('#loginForm').attr('action', ctx + '/login/deal_login_new').submit();\n"
            "// var u = '/password/update/no-login';\n"
            "}\n"
        )
        ids = self._scan(tmp_path, code)
        assert "js.authfront.commented-validation" in ids
        assert "js.authfront.commented-endpoint" in ids or "js.authfront.sensitive-endpoint" in ids

    def test_hardcoded_key_in_comment(self, tmp_path):
        """复盘中固定 AES 密钥就写在注释行，必须能命中。"""
        code = "// var aesKey = '<KEY-REDACTED>';\nfunction a(){}\n"
        ids = self._scan(tmp_path, code)
        assert "js.authfront.hardcoded-crypto-key" in ids or "js.comment.hardcoded_crypto_key" in ids

    def test_key_echo_and_hidden_field(self, tmp_path):
        code = "var publicKey = $('#publicKey').val();\nvar secretKey = res.repData.secretKey;\n"
        ids = self._scan(tmp_path, code)
        assert "js.authfront.key-echo" in ids

    def test_md5_password_rule(self, tmp_path):
        code = "$('#txtPsw').val(hex_md5($('#txtPsw').val()));\n"
        ids = self._scan(tmp_path, code)
        assert "js.authfront.md5-password" in ids

    def test_selector_not_treated_as_endpoint(self, tmp_path):
        """回归：double-login-path 不应命中 '#userPwdLoginBtn' 这类选择器。"""
        code = "$('#userPwdLoginBtn').attr('disabled','true');\n"
        ids = self._scan(tmp_path, code)
        assert "js.authfront.double-login-path" not in ids

    def test_eval_keyword_not_flagged(self, tmp_path):
        """回归：JS 关键字 function (e) 不应被 React eval 规则误报为 CRITICAL。"""
        code = "var React = 1;\n$('#b').click(function (e) { return e; });\n"
        f = tmp_path / "app.js"
        f.write_text(code, encoding="utf-8")
        scanner = JSScanner({})
        results = asyncio.run(scanner.scan(str(f), language="javascript"))
        assert not any(r.rule_id == "react.sec.eval-dynamic-exec" for r in results)


# ── 4. 覆盖率 / 免责块 ──

class TestCoverage:
    def test_zero_finding_has_disclaimers(self, tmp_path):
        f = tmp_path / "clean.js"
        f.write_text("var a = 1;\n", encoding="utf-8")
        scanner = JSScanner({})
        results = asyncio.run(scanner.scan(str(f), language="javascript"))
        assert results == []
        cov = scanner.last_coverage
        assert cov["findings"] == 0
        assert cov["disclaimers"]
        assert cov["uncovered"]

    def test_manager_collects_coverage(self, tmp_path):
        f = tmp_path / "clean.js"
        f.write_text("var a = 1;\n", encoding="utf-8")
        manager = ScannerManager({
            "js_scanner": {"enabled": True},
            "semgrep": {"enabled": False},
            "bandit": {"enabled": False},
            "findsecbugs": {"enabled": False},
        })
        asyncio.run(manager.scan(str(tmp_path), language="js"))
        cov = manager.last_execution.get("coverage")
        assert cov is not None
        assert cov["disclaimers"]


# ── 5. 检查单门禁 ──

class TestChecklistGate:
    def test_template_has_24_items(self):
        template = build_template()
        assert template["checklist_version"] == CHECKLIST_VERSION
        assert template["item_count"] == 24
        assert len(template["items"]) == 24
        assert len(CHECKLIST_ITEMS) == 24

    def test_empty_fails(self):
        ok, errors, missing = validate_checklist(build_template())
        assert not ok
        assert errors

    def test_all_absent_passes(self):
        template = build_template()
        for item in template["items"]:
            item["status"] = STATUS_ABSENT
        ok, errors, missing = validate_checklist(template)
        assert ok, errors
        assert not missing

    def test_found_requires_evidence(self):
        template = build_template()
        for item in template["items"]:
            item["status"] = STATUS_ABSENT
        template["items"][0]["status"] = STATUS_FOUND
        ok, errors, _ = validate_checklist(template)
        assert not ok
        assert any("evidence_ref" in e for e in errors)

    def test_na_requires_reason(self):
        template = build_template()
        for item in template["items"]:
            item["status"] = STATUS_ABSENT
        template["items"][0]["status"] = STATUS_NA
        ok, errors, _ = validate_checklist(template)
        assert not ok
        assert any("reason" in e for e in errors)
        template["items"][0]["reason"] = "纯后端目标，无前端"
        ok, _, _ = validate_checklist(template)
        assert ok

    def test_missing_item_detected(self):
        template = build_template()
        for item in template["items"]:
            item["status"] = STATUS_ABSENT
        template["items"].pop()
        ok, errors, missing = validate_checklist(template)
        assert not ok
        assert missing

    def test_invalid_status_rejected(self):
        template = build_template()
        for item in template["items"]:
            item["status"] = STATUS_ABSENT
        template["items"][0]["status"] = "大概是安全的"
        ok, errors, _ = validate_checklist(template)
        assert not ok


# ── 6. 报告分组：硬编码 → 弱加密 → 构造链 ──

class TestReportCategorize:
    def test_fixed_order(self):
        assert section_order() == (SECTION_HARDCODED, SECTION_WEAK_CRYPTO, SECTION_CHAIN)

    @pytest.mark.parametrize("rule_id,expected", [
        ("js.secrets.hardcoded-password", SECTION_HARDCODED),
        ("js.authfront.hardcoded-crypto-key", SECTION_HARDCODED),
        ("js.comment.hardcoded_crypto_key", SECTION_HARDCODED),
        ("js.authfront.key-echo", SECTION_HARDCODED),
        ("js.secrets.aws_key", SECTION_HARDCODED),
        ("js.authfront.md5-password", SECTION_WEAK_CRYPTO),
        ("js.crypto.md5", SECTION_WEAK_CRYPTO),
        ("js.crypto.ecb-mode", SECTION_WEAK_CRYPTO),
        ("js.authfront.literal-iv", SECTION_WEAK_CRYPTO),
        ("js.authfront.math-random-token", SECTION_WEAK_CRYPTO),
        ("js.sca.CWE-327", SECTION_WEAK_CRYPTO),
        # 反例：sensitive 含 "iv" 子串，必须按词边界排除
        ("js.authfront.sensitive-endpoint", SECTION_CHAIN),
        ("js.authfront.console-sensitive", SECTION_CHAIN),
        ("js.authfront.double-login-path", SECTION_CHAIN),
        ("js.sca.CVE-2019-8331", SECTION_CHAIN),
        ("js.authfront.hidden-field-trust", SECTION_CHAIN),
    ])
    def test_classify(self, rule_id, expected):
        assert classify({"rule_id": rule_id}) == expected

    def test_category_secrets_is_hardcoded(self):
        assert classify({"rule_id": "whatever", "category": "SECRETS"}) == SECTION_HARDCODED

    def test_cwe_only_weak_crypto(self):
        assert classify({"rule_id": "x.y", "cwe": "CWE-916"}) == SECTION_WEAK_CRYPTO

    def test_all_sections_present_even_when_empty(self):
        result = group_findings([{"rule_id": "js.xss.innerhtml"}])
        assert list(result.sections.keys()) == list(SECTION_ORDER)
        assert result.counts()[SECTION_HARDCODED] == 0
        assert result.counts()[SECTION_WEAK_CRYPTO] == 0
        assert result.counts()[SECTION_CHAIN] == 1

    def test_group_preserves_order_and_severity_sort(self):
        findings = [
            {"rule_id": "js.xss.innerhtml", "severity": "HIGH", "file_path": "b.js", "line_start": 5},
            {"rule_id": "js.crypto.md5", "severity": "MEDIUM", "file_path": "a.js", "line_start": 9},
            {"rule_id": "js.secrets.hardcoded-token", "severity": "HIGH", "file_path": "c.js", "line_start": 1},
        ]
        result = group_findings(findings)
        assert [f["rule_id"] for f in result.sections[SECTION_HARDCODED]] == ["js.secrets.hardcoded-token"]
        assert [f["rule_id"] for f in result.sections[SECTION_WEAK_CRYPTO]] == ["js.crypto.md5"]
        assert [f["rule_id"] for f in result.sections[SECTION_CHAIN]] == ["js.xss.innerhtml"]

    def test_empty_findings(self):
        result = group_findings([])
        assert result.total == 0
        assert result.to_dict()["ordering"] == list(SECTION_ORDER)
        assert "本次未发现" in result.render_outline()

    def test_to_dict_json_serializable(self):
        result = group_findings([
            {"rule_id": "js.secrets.hardcoded-token", "severity": "HIGH", "file_path": "a.js", "line_start": 1, "message": "m"},
        ])
        encoded = json.dumps(result.to_dict(), ensure_ascii=False)
        assert "硬编码" in encoded
