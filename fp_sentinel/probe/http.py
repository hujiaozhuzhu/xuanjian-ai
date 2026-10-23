"""统一 HTTP 出口：限速、请求预算、响应截断、异常归一。

所有动态探针必须走这里，不允许各自 new 客户端——否则限速与预算就形同虚设。
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Dict, Optional
from urllib.parse import urljoin, urlsplit

logger = logging.getLogger(__name__)

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36 fp-sentinel/6.3 (+authorized-audit)"
)

MAX_BODY_BYTES = 256 * 1024


@dataclass
class ProbeResponse:
    """一次探测的结构化结果（异常也做成结果，不让调用方处理 traceback）。"""

    url: str
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    # Set-Cookie 允许重名，必须单独存列表（dict 会把多值压成一条）
    set_cookie: list = field(default_factory=list)
    body: str = ""
    body_len: int = 0
    elapsed_ms: int = 0
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status < 400

    @property
    def final_path(self) -> str:
        return urlsplit(self.url).path or "/"

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def set_cookie_headers(self) -> list:
        return list(self.set_cookie)


class HttpProbe:
    """带限速与预算的单线程 GET 客户端。

    刻意不做并发：主动探测的价值在于「稳」，不在「快」；
    并发会把限速打穿，也更容易触发风控把测试变成事故。
    """

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        delay: float = 0.2,
        max_requests: int = 400,
        verify_tls: bool = True,
        follow_redirects: bool = True,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        self.timeout = timeout
        self.delay = max(0.0, delay)
        self.max_requests = max(1, max_requests)
        self.verify_tls = verify_tls
        self.follow_redirects = follow_redirects
        self.user_agent = user_agent

        self.requests_made = 0
        self.requests_failed = 0
        self._last_at = 0.0
        self._client = None

    # ── 生命周期 ──
    def _ensure_client(self):
        if self._client is not None:
            return self._client
        try:
            import httpx
        except ImportError as exc:  # pragma: no cover - httpx 是核心依赖
            raise RuntimeError("需要 httpx 才能进行主动探测：pip install httpx") from exc

        self._client = httpx.Client(
            timeout=self.timeout,
            verify=self.verify_tls,
            follow_redirects=self.follow_redirects,
            max_redirects=3,
            headers={
                "User-Agent": self.user_agent,
                "Accept": "text/html,application/javascript,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            },
        )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:  # pragma: no cover - 防御性
                pass
            self._client = None

    def __enter__(self) -> "HttpProbe":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    # ── 预算与限速 ──
    @property
    def budget_left(self) -> int:
        return max(0, self.max_requests - self.requests_made)

    def _throttle(self) -> None:
        if self.delay <= 0:
            return
        waited = time.monotonic() - self._last_at
        remaining = self.delay - waited
        if remaining > 0:
            time.sleep(remaining)

    # ── 请求 ──
    def get(self, url: str, *, allow_redirects: Optional[bool] = None) -> ProbeResponse:
        """发一次 GET。预算耗尽或异常时返回带 error 的结果，不抛异常。"""
        return self._request("GET", url, allow_redirects=allow_redirects)

    def post(
        self,
        url: str,
        data: Optional[Dict[str, object]] = None,
        *,
        allow_redirects: Optional[bool] = None,
        content_type: Optional[str] = None,
    ) -> ProbeResponse:
        """发一次 POST（表单或原始正文）。

        v6.4: 认证类检查（口令次数限制/会话固定）必须能 POST。
        只用于登录表单的「错误口令」探测，禁止用于批量撞库。
        """
        return self._request(
            "POST", url, data=data, allow_redirects=allow_redirects, content_type=content_type
        )

    def session_cookies(self) -> Dict[str, str]:
        """当前会话 Cookie（目标下发的 Set-Cookie 累积结果）。

        用于会话固定检查：对比登录前后的会话标识是否被替换。
        """
        if self._client is None:
            return {}
        try:
            return {k: v for k, v in self._client.cookies.items()}
        except Exception:  # pragma: no cover - 防御性
            return {}

    def _request(
        self,
        method: str,
        url: str,
        data: Optional[Dict[str, object]] = None,
        *,
        allow_redirects: Optional[bool] = None,
        content_type: Optional[str] = None,
    ) -> ProbeResponse:
        if self.budget_left <= 0:
            return ProbeResponse(url=url, error="请求预算已用尽（--max-requests）")

        self._throttle()
        client = self._ensure_client()
        started = time.monotonic()
        try:
            kwargs: Dict[str, object] = {
                "follow_redirects": (
                    self.follow_redirects if allow_redirects is None else allow_redirects
                ),
            }
            if method == "POST":
                if content_type and content_type.startswith("application/json"):
                    kwargs["content"] = data
                    kwargs["headers"] = {"Content-Type": content_type}
                else:
                    kwargs["data"] = data or {}

            resp = client.request(method, url, **kwargs)
            body_bytes = resp.content[:MAX_BODY_BYTES]
            body = body_bytes.decode(resp.encoding or "utf-8", errors="replace")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            try:
                cookies = list(resp.headers.get_list("set-cookie"))
            except Exception:  # pragma: no cover - 老版本 httpx 兜底
                raw = headers.get("set-cookie")
                cookies = [raw] if raw else []
            result = ProbeResponse(
                url=str(resp.url),
                status=resp.status_code,
                headers=headers,
                set_cookie=cookies,
                body=body,
                body_len=len(resp.content),
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
            self.requests_made += 1
            return result
        except Exception as exc:  # noqa: BLE001 - 网络异常全部归一
            self.requests_made += 1
            self.requests_failed += 1
            message = f"{type(exc).__name__}: {exc}"
            logger.debug(f"探测失败 {url} -> {message}")
            return ProbeResponse(
                url=url,
                elapsed_ms=int((time.monotonic() - started) * 1000),
                error=message,
            )
        finally:
            self._last_at = time.monotonic()

    def get_text(self, url: str) -> str:
        """便捷方法：只要正文，失败返回空串。"""
        return self.get(url).body


def absolute(base: str, ref: str) -> str:
    """把页面里的相对引用拼成绝对 URL。"""
    return urljoin(base, ref)


__all__ = [
    "DEFAULT_USER_AGENT",
    "HttpProbe",
    "MAX_BODY_BYTES",
    "ProbeResponse",
    "absolute",
]
