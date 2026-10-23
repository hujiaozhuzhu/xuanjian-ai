"""动态探针包（v6.3）：把「静态看得见、但判不了」的项搬到线上确认。

分工边界：
- 静态扫描（scanners/）永远离线，不发起任何网络请求；
- 本包**只在显式给出 --url 且声明已获授权**时联网，用于确认
  CSP/SRI/HttpOnly/Secure/SameSite、sourcemap 暴露、路径遍历可达性。

安全约束（写死，不可配置关闭）：
- 默认限速 0.2s/请求，单次运行有硬性请求预算上限；
- 只发 GET，不带 Cookie、不带认证头、不写任何服务端数据；
- 响应体截断保存，只做特征匹配，不做全文落盘。
"""

from .guard import AuthorizationError, require_authorization
from .http import HttpProbe, ProbeResponse
from .headers_check import ProbeFinding, analyze_headers
from .assets_check import analyze_assets, find_sourcemap_refs
from .traversal import (
    LEAK_MARKERS,
    TraversalHit,
    TraversalResult,
    TraversalTester,
    WordlistStats,
    build_traversal_wordlist,
    detect_leak,
    wordlist_stats,
)
from .report import render_probe_markdown, probe_report_to_dict

__all__ = [
    "AuthorizationError",
    "require_authorization",
    "HttpProbe",
    "ProbeResponse",
    "ProbeFinding",
    "analyze_headers",
    "analyze_assets",
    "find_sourcemap_refs",
    "LEAK_MARKERS",
    "TraversalHit",
    "TraversalResult",
    "TraversalTester",
    "WordlistStats",
    "build_traversal_wordlist",
    "detect_leak",
    "wordlist_stats",
    "render_probe_markdown",
    "probe_report_to_dict",
]
