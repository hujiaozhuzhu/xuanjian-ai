"""
报告输出模块

支持 SARIF 2.1.0 等标准格式的结果导出
"""

from .sarif import to_sarif
from .categorize import (
    SECTION_CHAIN,
    SECTION_HARDCODED,
    SECTION_ORDER,
    SECTION_TITLES,
    SECTION_WEAK_CRYPTO,
    SectionedFindings,
    classify,
    group_findings,
    section_order,
)

__all__ = [
    "SECTION_CHAIN",
    "SECTION_HARDCODED",
    "SECTION_ORDER",
    "SECTION_TITLES",
    "SECTION_WEAK_CRYPTO",
    "SectionedFindings",
    "classify",
    "group_findings",
    "section_order",
    "to_sarif",
]
