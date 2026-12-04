"""Tests for the NSFOCUS report builder.

Covers:
- XSS escaping (``<script>`` in finding fields must be escaped in HTML)
- Confidence tri-state labels all present (honest labeling, no promotion)
- Severity ordering (critical → info)
- Markdown rendering sanity
"""
from __future__ import annotations

import pytest

from xuanjian.core.contracts import Confidence, Finding, ScanContext, Severity, Target, TargetKind
from xuanjian.report import ReportBuilder


@pytest.fixture
def scan_ctx() -> ScanContext:
    return ScanContext(
        scan_id="scan-test-001",
        targets=[Target(kind=TargetKind.SOURCE, path="/workspace/<CLIENT>/app")],
        engines=["sast", "dast"],
    )


@pytest.fixture
def sample_findings() -> list[Finding]:
    """Findings covering all 3 confidence states + XSS payload + all severities."""
    return [
        Finding(
            id="F-001",
            engine="sast",
            rule_id="XSS-001",
            title="Reflected XSS in search <script>alert(1)</script>",
            severity=Severity.HIGH,
            confidence=Confidence.VERIFIED_LOCAL,
            file="/app/search.py",
            line=42,
            cwe="CWE-79",
            description="User input reflected without escaping: <script>alert('xss')</script>",
            evidence=["curl 'https://10.0.0.1/search?q=<script>'"],
            remediation="Encode output with html.escape()",
            poc="<script>alert(document.cookie)</script>",
        ),
        Finding(
            id="F-002",
            engine="dast",
            rule_id="SQLI-002",
            title="SQL Injection in login",
            severity=Severity.CRITICAL,
            confidence=Confidence.SIMULATED,
            file="/app/auth.py",
            line=15,
            cwe="CWE-89",
            description="String concatenation in SQL query",
            evidence=["POST /login with ' OR 1=1 --"],
            remediation="Use parameterized queries",
        ),
        Finding(
            id="F-003",
            engine="sast",
            rule_id="HARDCODE-003",
            title="Hardcoded API key",
            severity=Severity.MEDIUM,
            confidence=Confidence.MANUAL_REQUIRED,
            file="/app/config.py",
            line=8,
            cwe="CWE-798",
            description="Found key: sk-abcdefghijklmnopqrstuvwxyz0123456789",
            evidence=["api_key = 'sk-abcdefghijklmnopqrstuvwxyz0123456789'"],
            remediation="Move secrets to environment variables",
        ),
        Finding(
            id="F-004",
            engine="sast",
            rule_id="INFO-004",
            title="Informational: missing security header",
            severity=Severity.INFO,
            confidence=Confidence.VERIFIED_LOCAL,
            description="X-Frame-Options not set",
            remediation="Add X-Frame-Options: DENY",
        ),
    ]


@pytest.fixture
def builder(scan_ctx, sample_findings):
    return ReportBuilder(scan_ctx, sample_findings, client="<CLIENT>")


class TestRenderHTML:
    """HTML report rendering tests."""

    def test_renders_without_error(self, builder):
        html = builder.render_html()
        assert isinstance(html, str)
        assert len(html) > 100

    def test_xss_escaped(self, builder):
        """Red line #1: <script> tags must be escaped in HTML output."""
        html = builder.render_html()
        # The raw <script>alert(1)</script> from title must NOT appear
        assert "<script>alert(1)</script>" not in html
        # Escaped form should be present
        assert "&lt;script&gt;" in html

    def test_all_confidence_labels_present(self, builder):
        """Red line #7: all three confidence states must be labeled, no promotion."""
        html = builder.render_html()
        assert "已验证（本地）" in html
        assert "仿真推演" in html
        assert "需人工复核" in html

    def test_severity_ordering(self, builder):
        """Findings must be sorted by severity descending (critical first)."""
        html = builder.render_html()
        # CRITICAL finding (SQL Injection) should appear before HIGH (XSS)
        pos_critical = html.find("SQL Injection")
        pos_high = html.find("Reflected XSS")
        assert pos_critical != -1, "Critical finding not found in HTML"
        assert pos_high != -1, "High finding not found in HTML"
        assert pos_critical < pos_high, "Critical should come before High"

    def test_client_placeholder(self, builder):
        """Client name must use <CLIENT> placeholder."""
        html = builder.render_html()
        assert "<CLIENT>" in html

    def test_key_redaction(self, builder):
        """Red line #10: secrets in snippets should be masked."""
        html = builder.render_html()
        # The original long key should be redacted
        assert "sk-abcdefghijklmnopqrstuvwxyz0123456789" not in html
        # REDACTED placeholder present (may be HTML-escaped as &lt;REDACTED&gt;)
        assert "REDACTED" in html


class TestRenderMarkdown:
    """Markdown report rendering tests."""

    def test_renders_without_error(self, builder):
        md = builder.render_markdown()
        assert isinstance(md, str)
        assert len(md) > 50

    def test_all_confidence_labels_present(self, builder):
        """All three confidence states labeled in markdown too."""
        md = builder.render_markdown()
        assert "已验证（本地）" in md
        assert "仿真推演" in md
        assert "需人工复核" in md

    def test_severity_labels(self, builder):
        md = builder.render_markdown()
        assert "严重" in md or "高危" in md
        assert "中危" in md
        assert "信息" in md

    def test_key_redaction(self, builder):
        """Secrets masked in markdown too."""
        md = builder.render_markdown()
        assert "sk-abcdefghijklmnopqrstuvwxyz0123456789" not in md
        assert "REDACTED" in md


class TestStatsAndSorting:
    """Internal stats and sorting logic."""

    def test_sort_findings_severity_desc(self, builder):
        sorted_f = builder._sort_findings()
        sev_order = [f.severity for f in sorted_f]
        # CRITICAL should be first, INFO last
        assert sev_order[0] == Severity.CRITICAL
        assert sev_order[-1] == Severity.INFO

    def test_stats_counts(self, builder):
        findings = builder._sort_findings()
        stats = builder._stats(findings)
        assert stats["total"] == 4
        assert stats["severity_counts"]["critical"] == 1
        assert stats["severity_counts"]["high"] == 1
        assert stats["severity_counts"]["medium"] == 1
        assert stats["severity_counts"]["info"] == 1
        assert stats["verified"] == 2  # F-001 + F-004
        assert stats["simulated"] == 1  # F-002
        assert stats["manual_required"] == 1  # F-003

    def test_risk_score_bounded(self, builder):
        findings = builder._sort_findings()
        stats = builder._stats(findings)
        assert 0 <= stats["risk_score"] <= 100


class TestDOCX:
    """DOCX export tests (skipped if python-docx not installed)."""

    def test_docx_export_or_skip(self, builder, tmp_path):
        """Test DOCX export, skip if python-docx unavailable."""
        try:
            from docx import Document  # noqa: F401
        except ImportError:
            pytest.skip("python-docx not installed")

        out = builder.render_docx(tmp_path / "test_report.docx")
        assert out.exists()
        assert out.stat().st_size > 0
