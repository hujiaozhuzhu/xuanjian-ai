"""玄鉴 fp_sentinel - 代码审计误报排查 MCP Skill

面向安全研究团队的开源代码审计误报排查工具
优先支持 Java 代码审计

三层过滤架构：
- L1: 规则过滤 (RuleFilter)
- L2: 上下文分析 (ContextFilter)
- L3: 历史基线 (BaselineFilter)
"""

from typing import Optional

# 运行时版本：单一来源（与 pyproject.toml [project].version 保持一致）。
# v6.1: 修复"CHANGELOG 已是 v6.0、--version 仍报 3.1.0"的版本漂移。
__version__ = "6.4.0"
__author__ = "XuanJian AI"


def installed_distribution_version() -> Optional[str]:
    """返回已安装发行版元数据里的版本（可为 None）。

    注意：这只是"安装时记录"的版本，未必等于当前运行的代码版本。
    全局 PATH 与仓库 .venv 各有一份入口时，两者常常不一致——这正是
    第二轮复盘里"用户无法确认跑的是不是新版"的根因。
    """
    try:
        from importlib.metadata import PackageNotFoundError, version as _pkg_version

        try:
            return _pkg_version("fp-sentinel")
        except PackageNotFoundError:
            return None
    except Exception:  # pragma: no cover - 极端环境兜底
        return None


def version_mismatch_warning() -> Optional[str]:
    """当前运行版本与已安装发行版元数据不一致时给出提示，否则返回 None。"""
    installed = installed_distribution_version()
    if installed and installed != __version__:
        return (
            f"版本不一致：当前运行 fp_sentinel {__version__}，"
            f"但已安装发行版元数据为 {installed}"
            f"（可能 PATH 中存在另一个旧入口，建议 pip install -e . 或核对 which fp-sentinel）"
        )
    return None


from .server import create_server, FPServer, create_app
from .mcp_server import create_mcp_server, MCPAuditServer
from .filters import RuleFilter, ContextFilter, BaselineFilter, MLFilter
from .models import (
    ScanResult, FilterResult, FilterStatistics, FilterResponse,
    Verdict, Severity, ScanTool, Finding, Project,
)

__all__ = [
    # 服务器
    "create_server",
    "create_mcp_server",
    "create_app",
    "FPServer",
    "MCPAuditServer",
    # 过滤器
    "RuleFilter",
    "ContextFilter",
    "BaselineFilter",
    "MLFilter",
    # 模型
    "ScanResult",
    "FilterResult",
    "FilterStatistics",
    "FilterResponse",
    "Verdict",
    "Severity",
    "ScanTool",
    "Finding",
    "Project",
]
