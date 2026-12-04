"""xuanjian report builders — NSFOCUS-template expert pentest reports.

Public API::

    from xuanjian.report import ReportBuilder

    builder = ReportBuilder(scan, findings)
    html = builder.render_html()
    md = builder.render_markdown()
    builder.render_docx("report.docx")
"""
from xuanjian.report.builder import ReportBuilder
from xuanjian.report.nsfocus_style import (
    CONFIDENCE_BADGE,
    SEVERITY_ORDER,
    SEVERITY_STYLE,
)

__all__ = [
    "ReportBuilder",
    "SEVERITY_STYLE",
    "SEVERITY_ORDER",
    "CONFIDENCE_BADGE",
]
