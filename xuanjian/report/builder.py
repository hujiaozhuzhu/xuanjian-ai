"""NSFOCUS-style expert pentest report builder.

Produces HTML / Markdown / DOCX reports from :class:`~xuanjian.core.contracts.Finding`
lists. Honors the honest-labeling contract: confidence tri-state is rendered
with color + icon + text and **never promoted** upstream.

Security:
- All finding fields are HTML-escaped (``html.escape``) in HTML output.
- DOCX is built programmatically via ``python-docx`` — no HTML parsing, so
  injection is structurally impossible.
- Key-like patterns in snippets are masked in all output formats.
"""
from __future__ import annotations

import html
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from xuanjian.core.contracts import Confidence, Finding, ScanContext, Severity
from xuanjian.report.nsfocus_style import (
    BRAND_ACCENT,
    BRAND_BG_LIGHT,
    BRAND_BORDER,
    BRAND_PRIMARY,
    CONFIDENCE_BADGE,
    REDACTED_PLACEHOLDER,
    SEVERITY_ORDER,
    SEVERITY_STYLE,
    severity_label,
)

# ---- key redaction -------------------------------------------------------

# Match common secret patterns and mask them in report output.
_KEY_PATTERNS = [
    re.compile(r"(sk-[A-Za-z0-9_-]{16,})"),
    re.compile(r"(ghp_[A-Za-z0-9]{20,})"),
    re.compile(r"(github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(r"(tp-[a-z0-9]{20,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"),  # JWT
]

_TEMPLATES_DIR = Path(__file__).parent / "templates"


def _redact(text: str | None) -> str | None:
    """Mask secret-like patterns in *text*."""
    if not text:
        return text
    out = text
    for pat in _KEY_PATTERNS:
        out = pat.sub(REDACTED_PLACEHOLDER, out)
    return out


def _esc(text: str | None) -> str:
    """HTML-escape *text*, returning empty string for None."""
    if text is None:
        return ""
    return html.escape(str(text))


class ReportBuilder:
    """Build NSFOCUS-style reports from scan findings.

    Parameters
    ----------
    scan:
        Scan context providing scan_id, targets, engine list, workspace.
    findings:
        List of :class:`Finding` to render.
    client:
        Client code name (already redacted, e.g. ``<CLIENT>``).
    """

    def __init__(
        self,
        scan: ScanContext,
        findings: list[Finding],
        client: str = "<CLIENT>",
    ) -> None:
        self.scan = scan
        self.findings = list(findings)
        self.client = client
        self.generated_at = datetime.now(tz=UTC)
        self._env = Environment(
            loader=FileSystemLoader(str(_TEMPLATES_DIR)),
            autoescape=select_autoescape(["html", "xml"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self._env.filters["redact"] = _redact
        self._env.filters["esc"] = _esc
        self._env.filters["severity_label"] = severity_label
        self._env.filters["severity_color"] = lambda s: SEVERITY_STYLE[s]["color"]
        self._env.filters["confidence_label"] = lambda c: CONFIDENCE_BADGE[c]["label"]
        self._env.filters["confidence_icon"] = lambda c: CONFIDENCE_BADGE[c]["icon"]
        self._env.filters["confidence_color"] = lambda c: CONFIDENCE_BADGE[c]["color"]

    # -- public API --------------------------------------------------------

    def render_html(self) -> str:
        """Render a self-contained HTML report."""
        tmpl = self._env.get_template("nsfocus.html.j2")
        return tmpl.render(**self._context())

    def render_markdown(self) -> str:
        """Render a Markdown report."""
        tmpl = self._env.get_template("nsfocus.md.j2")
        # markdown template does its own escaping via filters
        return tmpl.render(**self._context())

    def render_docx(self, path: str | Path) -> Path:
        """Build a .docx report programmatically.

        Uses ``python-docx``. If the package is unavailable, raises
        :class:`ImportError` with a helpful message.
        """
        try:
            from docx import Document  # type: ignore[import-untyped]
            from docx.shared import Pt, RGBColor  # type: ignore[import-untyped]
        except ImportError as e:
            raise ImportError(
                "python-docx is required for DOCX export. "
                "Install it: pip install python-docx>=1.1"
            ) from e

        doc = Document()
        self._build_docx(doc, Pt, RGBColor)
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        doc.save(str(out))
        return out

    # -- context -----------------------------------------------------------

    def _context(self) -> dict[str, Any]:
        """Build Jinja2 render context."""
        sorted_findings = self._sort_findings()
        stats = self._stats(sorted_findings)
        return {
            "scan": self.scan,
            "findings": sorted_findings,
            "client": self.client,
            "generated_at": self.generated_at.strftime("%Y-%m-%d %H:%M UTC"),
            "stats": stats,
            "severity_style": SEVERITY_STYLE,
            "confidence_badge": CONFIDENCE_BADGE,
            "severity_order": SEVERITY_ORDER,
            "brand_primary": BRAND_PRIMARY,
            "brand_accent": BRAND_ACCENT,
            "brand_bg_light": BRAND_BG_LIGHT,
            "brand_border": BRAND_BORDER,
            "confidence_verified_local_key": Confidence.VERIFIED_LOCAL,
            "confidence_simulated_key": Confidence.SIMULATED,
            "confidence_manual_required_key": Confidence.MANUAL_REQUIRED,
        }

    def _sort_findings(self) -> list[Finding]:
        """Sort findings by severity descending, then by confidence."""
        sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
        conf_rank = {
            Confidence.VERIFIED_LOCAL: 0,
            Confidence.SIMULATED: 1,
            Confidence.MANUAL_REQUIRED: 2,
        }
        return sorted(
            self.findings,
            key=lambda f: (sev_rank.get(f.severity, 99), conf_rank.get(f.confidence, 99)),
        )

    def _stats(self, findings: list[Finding]) -> dict[str, Any]:
        """Compute severity counts and confidence distribution."""
        sev_counts: dict[str, int] = {s.value: 0 for s in SEVERITY_ORDER}
        conf_counts: dict[str, int] = {c.value: 0 for c in Confidence}
        for f in findings:
            sev_counts[f.severity.value] += 1
            conf_counts[f.confidence.value] += 1
        total = len(findings)
        verified = conf_counts[Confidence.VERIFIED_LOCAL.value]
        simulated = conf_counts[Confidence.SIMULATED.value]
        manual = conf_counts[Confidence.MANUAL_REQUIRED.value]
        return {
            "total": total,
            "severity_counts": sev_counts,
            "confidence_counts": conf_counts,
            "verified": verified,
            "simulated": simulated,
            "manual_required": manual,
            "risk_score": self._risk_score(sev_counts),
        }

    @staticmethod
    def _risk_score(sev_counts: dict[str, int]) -> int:
        """Weighted risk score (0-100 scale)."""
        weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
        score = sum(sev_counts.get(k, 0) * w for k, w in weights.items())
        return min(score, 100)

    # -- docx builder ------------------------------------------------------

    def _build_docx(self, doc: Any, Pt: Any, RGBColor: Any) -> None:
        """Programmatically build DOCX content — no HTML parsing."""
        from xuanjian.report.nsfocus_style import (
            FONT_BODY,
            REPORT_CLASSIFICATION,
            REPORT_VERSION,
        )

        # Set default font
        style = doc.styles["Normal"]
        style.font.name = FONT_BODY
        style.font.size = Pt(10.5)

        ctx = self._context()
        findings: list[Finding] = ctx["findings"]
        stats = ctx["stats"]

        # -- Cover --
        h = doc.add_heading("", level=0)
        run = h.add_run("安全审计报告")
        run.font.size = Pt(20)
        run.font.color.rgb = RGBColor(0x1F, 0x3A, 0x5F)

        doc.add_paragraph()
        meta = doc.add_paragraph()
        meta.add_run(f"客户：{self.client}\n")
        meta.add_run(f"报告日期：{ctx['generated_at']}\n")
        meta.add_run(f"版本：{REPORT_VERSION}\n")
        meta.add_run(f"密级：{REPORT_CLASSIFICATION}\n")
        meta.add_run(f"扫描编号：{self.scan.scan_id}")

        doc.add_page_break()

        # -- Executive Summary --
        doc.add_heading("一、执行摘要", level=1)
        p = doc.add_paragraph()
        p.add_run(
            f"本次审计共发现 {stats['total']} 个安全问题，"
            f"其中严重 {stats['severity_counts']['critical']} 个、"
            f"高危 {stats['severity_counts']['high']} 个、"
            f"中危 {stats['severity_counts']['medium']} 个、"
            f"低危 {stats['severity_counts']['low']} 个、"
            f"信息 {stats['severity_counts']['info']} 个。"
        )
        p2 = doc.add_paragraph()
        p2.add_run(
            f"验证状态分布：已验证（本地）{stats['verified']} 个、"
            f"仿真推演 {stats['simulated']} 个、"
            f"需人工复核 {stats['manual_required']} 个。"
        )
        p3 = doc.add_paragraph()
        r = p3.add_run(f"综合风险评分：{stats['risk_score']}/100")
        r.bold = True

        doc.add_page_break()

        # -- Methodology --
        doc.add_heading("二、测试方法论", level=1)
        doc.add_heading("2.1 审计范围", level=2)
        for t in self.scan.targets:
            loc = t.path or t.url or "(unspecified)"
            doc.add_paragraph(f"- 目标类型：{t.kind.value}，位置：{_redact(loc)}")
        doc.add_heading("2.2 工具与方法", level=2)
        doc.add_paragraph(f"使用引擎：{', '.join(self.scan.engines) if self.scan.engines else '(none)'}")
        doc.add_paragraph("方法：静态分析 + 动态测试 + 人工复核，三态诚实验证。")

        doc.add_page_break()

        # -- Findings Detail --
        doc.add_heading("三、发现详情", level=1)
        for idx, f in enumerate(findings, 1):
            sev = SEVERITY_STYLE[f.severity]
            conf = CONFIDENCE_BADGE[f.confidence]

            h2 = doc.add_heading("", level=2)
            run = h2.add_run(f"{idx}. [{sev['label']}] {_redact(f.title)}")
            run.font.color.rgb = RGBColor(*_hex_to_rgb(sev["color"]))

            # meta table
            tbl = doc.add_table(rows=5, cols=2)
            tbl.style = "Table Grid"
            _docx_cell(tbl, 0, 0, "严重度")
            _docx_cell(tbl, 0, 1, f"{sev['label']}")
            _docx_cell(tbl, 1, 0, "置信度")
            _docx_cell(tbl, 1, 1, f"{conf['icon']} {conf['label']}（{conf['description']}）")
            _docx_cell(tbl, 2, 0, "CWE")
            _docx_cell(tbl, 2, 1, f.cwe or "N/A")
            _docx_cell(tbl, 3, 0, "位置")
            loc = f.file or f.target or "N/A"
            if f.line:
                loc += f":{f.line}"
            _docx_cell(tbl, 3, 1, _redact(loc))
            _docx_cell(tbl, 4, 0, "规则ID")
            _docx_cell(tbl, 4, 1, f.rule_id)

            doc.add_paragraph()
            if f.description:
                doc.add_heading("描述", level=3)
                doc.add_paragraph(_redact(f.description))
            if f.evidence:
                doc.add_heading("证据", level=3)
                for ev in f.evidence:
                    doc.add_paragraph(_redact(ev), style="Intense Quote")
            if f.poc:
                doc.add_heading("PoC", level=3)
                doc.add_paragraph(_redact(f.poc))
            if f.remediation:
                doc.add_heading("修复建议", level=3)
                doc.add_paragraph(_redact(f.remediation))

        # -- Remediation Summary --
        doc.add_page_break()
        doc.add_heading("四、修复建议汇总（优先级矩阵）", level=1)
        for _idx, f in enumerate(findings, 1):
            if f.severity in (Severity.CRITICAL, Severity.HIGH):
                priority = "紧急"
            elif f.severity == Severity.MEDIUM:
                priority = "中"
            else:
                priority = "低"
            doc.add_paragraph(f"[{priority}] {_redact(f.title)} — {f.remediation or '(待补充)'}")

        # -- Appendix --
        doc.add_page_break()
        doc.add_heading("五、附录", level=1)
        doc.add_heading("5.1 工具清单", level=2)
        for eng in self.scan.engines:
            doc.add_paragraph(f"- {eng}")
        doc.add_heading("5.2 术语", level=2)
        doc.add_paragraph(
            "- 已验证（本地）：在本地环境实际复现或执行验证。\n"
            "- 仿真推演：基于推理仿真，未实际执行。\n"
            "- 需人工复核：需人工确认，尚未验证。"
        )


# ---- helpers -------------------------------------------------------------


def _docx_cell(table: Any, row: int, col: int, text: str) -> None:
    """Set cell text safely."""
    cell = table.rows[row].cells[col]
    cell.text = str(text)


def _hex_to_rgb(hex_color: str) -> tuple[int, int, int]:
    """Convert #RRGGBB to (R, G, B) ints for python-docx RGBColor."""
    h = hex_color.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


__all__ = ["ReportBuilder"]
