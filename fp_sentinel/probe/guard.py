"""授权门禁：动态探针属于主动行为，必须先声明已获授权。

为什么做成硬门禁而不是一句提示：
静态扫描可以对任何东西跑；但向目标发请求是**主动**动作，在某些场景下
（生产系统、第三方系统、无书面授权的范围）本身就可能越界。工具不能
靠"用户应该懂"来免责，必须让调用方显式声明。

两种通过方式：
1. 命令行 --i-have-authorization（或 --authorized）
2. 环境变量 FP_SENTINEL_AUTHORIZED=1（适合 CI / 自动化流水线）
"""

from __future__ import annotations

import os


class AuthorizationError(RuntimeError):
    """未声明授权即尝试发起主动探测。"""


AUTHORIZATION_ENV = "FP_SENTINEL_AUTHORIZED"

AUTHORIZATION_HINT = (
    "主动探针需先确认已获授权：\n"
    "  1) 命令行追加 --i-have-authorization\n"
    f"  2) 或设置环境变量 {AUTHORIZATION_ENV}=1\n"
    "仅在自有资产或有明确书面授权的范围内使用。"
)


def is_authorized(explicit: bool = False) -> bool:
    if explicit:
        return True
    return os.environ.get(AUTHORIZATION_ENV, "").strip().lower() in {"1", "true", "yes", "y"}


def require_authorization(explicit: bool = False) -> None:
    """未授权时抛 AuthorizationError（fail-closed）。"""
    if not is_authorized(explicit):
        raise AuthorizationError(AUTHORIZATION_HINT)


__all__ = [
    "AUTHORIZATION_ENV",
    "AUTHORIZATION_HINT",
    "AuthorizationError",
    "is_authorized",
    "require_authorization",
]
