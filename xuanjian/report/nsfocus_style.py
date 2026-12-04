"""NSFOCUS (绿盟) brand style constants for report rendering.

Centralizes colors, fonts, severity labels, and honest-labeling confidence
badges so HTML / Markdown / DOCX builders stay consistent.
"""
from __future__ import annotations

from xuanjian.core.contracts import Confidence, Severity

# ---- brand colors --------------------------------------------------------

BRAND_PRIMARY = "#1F3A5F"       # 深蓝
BRAND_ACCENT = "#2E86C1"        # 亮蓝
BRAND_BG_LIGHT = "#F4F6F8"      # 浅灰底
BRAND_BORDER = "#D5DBDB"        # 分隔线

# ---- severity labels (Chinese + color) -----------------------------------

SEVERITY_STYLE: dict[Severity, dict[str, str]] = {
    Severity.CRITICAL: {"label": "严重", "color": "#7B0000", "bg": "#FADBD8"},
    Severity.HIGH:     {"label": "高危", "color": "#C00000", "bg": "#FADBD8"},
    Severity.MEDIUM:   {"label": "中危", "color": "#E07B00", "bg": "#FCF3CF"},
    Severity.LOW:      {"label": "低危", "color": "#2E7D32", "bg": "#E8F5E9"},
    Severity.INFO:     {"label": "信息", "color": "#606060", "bg": "#EEEEEE"},
}

# ordered high → low for rendering
SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]

# ---- confidence tri-state badges (honest labeling, never promoted) -------

CONFIDENCE_BADGE: dict[Confidence, dict[str, str]] = {
    Confidence.VERIFIED_LOCAL: {
        "label": "已验证（本地）",
        "icon": "✓",
        "color": "#2E7D32",
        "bg": "#E8F5E9",
        "description": "已在本地环境复现或执行验证",
    },
    Confidence.SIMULATED: {
        "label": "仿真推演",
        "icon": "△",
        "color": "#E07B00",
        "bg": "#FCF3CF",
        "description": "基于推理仿真，未实际执行",
    },
    Confidence.MANUAL_REQUIRED: {
        "label": "需人工复核",
        "icon": "!",
        "color": "#606060",
        "bg": "#EEEEEE",
        "description": "需人工确认，尚未验证",
    },
}

# ---- fonts ---------------------------------------------------------------

FONT_BODY = "微软雅黑"
FONT_MONO = "Consolas"
FONT_SIZE_BODY = "10.5pt"
FONT_SIZE_H1 = "20pt"
FONT_SIZE_H2 = "15pt"
FONT_SIZE_H3 = "12pt"
FONT_SIZE_SMALL = "9pt"

# ---- report meta ---------------------------------------------------------

REPORT_CLASSIFICATION = "机密"  # 密级
REPORT_VERSION = "v6.0.0"
REPORT_TEMPLATE = "nsfocus"  # template name

# ---- redaction -----------------------------------------------------------

REDACTED_PLACEHOLDER = "<REDACTED>"
CLIENT_PLACEHOLDER = "<CLIENT>"


def severity_label(sev: Severity) -> str:
    """Return Chinese severity label."""
    return SEVERITY_STYLE[sev]["label"]


def confidence_label(conf: Confidence) -> str:
    """Return Chinese confidence badge label."""
    return CONFIDENCE_BADGE[conf]["label"]


__all__ = [
    "BRAND_PRIMARY",
    "BRAND_ACCENT",
    "BRAND_BG_LIGHT",
    "BRAND_BORDER",
    "SEVERITY_STYLE",
    "SEVERITY_ORDER",
    "CONFIDENCE_BADGE",
    "FONT_BODY",
    "FONT_MONO",
    "FONT_SIZE_BODY",
    "FONT_SIZE_H1",
    "FONT_SIZE_H2",
    "FONT_SIZE_H3",
    "FONT_SIZE_SMALL",
    "REPORT_CLASSIFICATION",
    "REPORT_VERSION",
    "REPORT_TEMPLATE",
    "REDACTED_PLACEHOLDER",
    "CLIENT_PLACEHOLDER",
    "severity_label",
    "confidence_label",
]
