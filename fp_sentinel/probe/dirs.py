"""目录/接口探测（v6.4）：软 404 基线判定 + 高价值路径字典。

为什么单独做软 404：多数站点对任意路径返回「200 + 同一个错误页」，
没有基线判定的目录扫描会把几百条错误页全报成「存在」，比不扫更糟。

判定顺序：
1. 先用 K 个随机 token 建立基线（默认 3 个）；
2. 若 K 个响应同状态、长度接近、正文高度相似 → 判定为软 404 环境；
3. 候选路径命中后必须**不与软 404 签名相似**才算真实存在。

只发 GET，不带 Cookie/认证头，默认限速由 HttpProbe 统一控制。
"""

from __future__ import annotations

import difflib
import random
import re
import string
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_SIMILARITY_THRESHOLD = 0.94
_NORMALIZE_LIMIT = 8192

# 高价值路径：登录口审计场景优先（后台、配置、备份、文档、监控、编辑器）
DIR_WORDLIST: Tuple[str, ...] = (
    # —— 后台与登录入口 ——
    "admin/", "admin/login", "admin/login.jsp", "admin/login.php", "admin/index.jsp",
    "administrator/", "manage/", "manager/", "management/", "console/", "console/login",
    "backend/", "system/", "system/login", "login", "login.jsp", "login.php", "login.html",
    "user/login", "auth/login", "sso/", "cas/", "portal/", "web/", "main/",
    "index.jsp", "index.php", "index.html", "default.jsp", "welcome.jsp",
    # —— 接口与文档 ——
    "api/", "api/v1/", "api/v2/", "api/login", "api/user", "api/health",
    "swagger-ui.html", "swagger-ui/", "swagger-ui/index.html", "swagger-resources",
    "v2/api-docs", "v3/api-docs", "api-docs", "doc.html", "docs/", "api/swagger.json",
    "openapi.json", "redoc.html", "graphql", "actuator", "actuator/health",
    "actuator/env", "actuator/mappings", "actuator/heapdump", "actuator/info",
    "actuator/metrics", "actuator/beans", "actuator/configprops", "actuator/threaddump",
    # —— 版本库与 IDE 残留 ——
    ".git/config", ".git/HEAD", ".git/index", ".git/logs/HEAD", ".gitignore",
    ".svn/entries", ".svn/wc.db", ".hg/", ".idea/workspace.xml", ".vscode/settings.json",
    ".DS_Store", "Thumbs.db",
    # —— 配置与环境 ——
    ".env", ".env.bak", ".env.local", ".env.production", "env.js", "config.js",
    "config.json", "config.xml", "config.properties", "application.properties",
    "application.yml", "application.yaml", "bootstrap.yml", "logback.xml",
    "web.config", "WEB-INF/web.xml", "WEB-INF/classes/", "META-INF/context.xml",
    "package.json", "composer.json", "composer.lock", "pom.xml", "yarn.lock",
    # —— 备份与源码 ——
    "backup.zip", "backup.tar.gz", "backup.rar", "www.zip", "web.zip", "site.zip",
    "db.sql", "dump.sql", "database.sql", "data.sql", "backup.sql", "1.sql",
    "index.jsp.bak", "index.php.bak", "login.jsp.bak", "login.php.bak",
    "index.jsp.swp", "index.php~", "login.jsp.old", "app.js.bak", "app.js.map",
    # —— 调试与监控 ——
    "phpinfo.php", "info.php", "test.php", "test.jsp", "debug", "debug.log",
    "server-status", "nginx_status", "status", "health", "healthz", "metrics",
    "jmx-console", "web-console", "druid/index.html", "druid/login.html",
    "console/login.do", "monitor/", "actuator/dump",
    # —— 日志与临时文件 ——
    "logs/", "log/", "logs/error.log", "logs/access.log", "error.log", "access.log",
    "catalina.out", "stdout.log", "debug.txt", "trace.log", "tmp/", "temp/",
    # —— 上传与下载 ——
    "upload/", "uploads/", "upfile/", "uploadfile/", "files/", "file/", "download/",
    "attachment/", "attachments/", "data/", "static/", "assets/", "resources/",
    # —— 常见框架与中间件面板 ——
    "weblogic/", "console/css/", "jenkins/", "hudson/", "solr/", "nacos/",
    "nacos/v1/auth/login", "eureka/", "rabbitmq/", "kibana/", "grafana/",
    "zabbix/", "prometheus/", "phpmyadmin/", "pma/", "adminer.php",
    # —— 富文本编辑器 ——
    "kindeditor/", "ueditor/", "fckeditor/", "ewebeditor/", "editor/",
    "kindeditor/php/file_manager_json.php", "ueditor/php/controller.php",
    # —— 协议与站点说明 ——
    "robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml",
    "favicon.ico", "404.html", "error/", "error.jsp", "exception",
)

# 追加扩展名（对基础名生效）：常见备份/源码后缀
BACKUP_EXTENSIONS: Tuple[str, ...] = (".bak", ".zip", ".tar.gz", ".rar", ".old", ".swp", ".txt")

_ALPHABET = string.ascii_lowercase + string.digits


@dataclass
class BaselineProfile:
    """软 404 基线：随机 token 响应的统计画像。"""

    tokens: List[str] = field(default_factory=list)
    status: int = 0
    lengths: List[int] = field(default_factory=list)
    samples: int = 0
    soft_404: bool = False
    signature: str = ""
    statuses: Dict[int, int] = field(default_factory=dict)

    @property
    def typical_length(self) -> int:
        if not self.lengths:
            return 0
        return int(sum(self.lengths) / len(self.lengths))

    def to_dict(self) -> Dict[str, object]:
        return {
            "samples": self.samples,
            "soft_404": self.soft_404,
            "status": self.status,
            "typical_length": self.typical_length,
            "statuses": {str(k): v for k, v in self.statuses.items()},
        }


@dataclass
class DirHit:
    path: str
    url: str
    status: int
    length: int
    kind: str          # confirmed / protected / redirect / directory-listing
    title: str = ""
    redirect: str = ""
    note: str = ""

    @property
    def severity(self) -> str:
        if self.kind == "directory-listing":
            return "HIGH"
        if self.kind == "confirmed":
            if any(token in self.path.lower() for token in (".git", ".env", ".svn", "backup", ".sql", ".zip")):
                return "HIGH"
            if any(token in self.path.lower() for token in ("swagger", "api-docs", "actuator", "druid", "phpinfo", "console")):
                return "MEDIUM"
            return "LOW"
        if self.kind == "protected":
            return "MEDIUM"
        return "INFO"

    def to_dict(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "url": self.url,
            "status": self.status,
            "length": self.length,
            "kind": self.kind,
            "severity": self.severity,
            "title": self.title,
            "redirect": self.redirect,
        }


@dataclass
class DirResult:
    hits: List[DirHit] = field(default_factory=list)
    tested: int = 0
    baseline: BaselineProfile = field(default_factory=BaselineProfile)
    stopped_reason: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "tested": self.tested,
            "baseline": self.baseline.to_dict(),
            "stopped_reason": self.stopped_reason,
            "hit_count": len(self.hits),
            "hits": [hit.to_dict() for hit in self.hits],
        }


# ── 文本相似度 ──

def normalize_body(body: str, token: str = "") -> str:
    """归一化正文：去 token、压空白、截断，用于软 404 比对。"""
    text = (body or "")[:_NORMALIZE_LIMIT]
    if token:
        text = text.replace(token, "{{TOKEN}}")
    return re.sub(r"\s+", " ", text).strip().lower()


def body_similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b).ratio()


def _title_of(body: str) -> str:
    match = _TITLE_RE.search(body or "")
    return " ".join(match.group(1).split())[:80] if match else ""


def build_paths(
    base_paths: Optional[Iterable[str]] = None,
    *,
    extensions: Sequence[str] = (),
    extra: Sequence[str] = (),
) -> List[str]:
    """组装待测路径（去重保序）：基础字典 + 扩展名变体 + 外部追加。"""
    seen: "Dict[str, None]" = {}
    seed = list(base_paths if base_paths is not None else DIR_WORDLIST)
    for path in seed:
        clean = path.strip().lstrip("/")
        if clean:
            seen.setdefault(clean, None)
    for path in extra:
        clean = path.strip().lstrip("/")
        if clean:
            seen.setdefault(clean, None)
    if extensions:
        for path in list(seen):
            if path.endswith("/") or "." in path.rsplit("/", 1)[-1]:
                continue
            for ext in extensions:
                seen.setdefault(path + ext, None)
    return list(seen)


def _join(base_url: str, path: str) -> str:
    return base_url.rstrip("/") + "/" + path.lstrip("/")


class DirectoryScanner:
    """带软 404 判定的目录探测器。"""

    def __init__(self, probe, *, baseline_samples: int = 3, threshold: float = _SIMILARITY_THRESHOLD) -> None:
        self.probe = probe
        self.baseline_samples = max(2, int(baseline_samples))
        self.threshold = threshold
        self._rng = random.Random(20261023)

    def establish_baseline(self, base_url: str) -> BaselineProfile:
        profile = BaselineProfile()
        bodies: List[str] = []
        statuses: Counter = Counter()
        for _ in range(self.baseline_samples):
            token = "fpsentinel-" + "".join(self._rng.choice(_ALPHABET) for _ in range(12))
            resp = self.probe.get(_join(base_url, token))
            profile.tokens.append(token)
            profile.samples += 1
            if resp.error:
                continue
            statuses[resp.status] += 1
            profile.lengths.append(resp.body_len)
            bodies.append(normalize_body(resp.body, token))
            if not profile.signature:
                profile.signature = bodies[-1]

        profile.statuses = dict(statuses)
        if statuses:
            profile.status = statuses.most_common(1)[0][0]
        same_status = len(statuses) <= 1
        similar = all(
            body_similarity(profile.signature, other) >= self.threshold for other in bodies[1:]
        ) if len(bodies) > 1 else False
        # 软 404：状态一致（通常是 200）+ 正文高度相似，说明任意路径都返回同一页
        profile.soft_404 = bool(same_status and similar and profile.status in (200, 301, 302))
        return profile

    def _classify(self, path: str, resp, profile: BaselineProfile) -> Optional[DirHit]:
        if resp.error:
            return None
        status = resp.status
        # 软 404 环境下必须排除「同一张错误页」
        if profile.soft_404:
            if status == profile.status:
                skeleton = normalize_body(resp.body)
                if body_similarity(profile.signature, skeleton) >= self.threshold:
                    return None
        elif status in (404, 410):
            return None
        elif profile.status and status == profile.status and status >= 400:
            return None

        kind = "confirmed"
        if status in (401, 403):
            kind = "protected"
        elif status in (301, 302, 303, 307, 308):
            kind = "redirect"

        listing_markers = ("index of /", "directory listing for", "parent directory")
        lowered = (resp.body or "")[:4096].lower()
        if kind == "confirmed" and any(marker in lowered for marker in listing_markers):
            kind = "directory-listing"

        return DirHit(
            path=path,
            url=resp.url,
            status=status,
            length=resp.body_len,
            kind=kind,
            title=_title_of(resp.body),
            redirect=resp.header("location"),
        )

    def run(
        self,
        base_url: str,
        paths: Sequence[str],
        *,
        max_requests: Optional[int] = None,
        on_hit=None,
        progress=None,
    ) -> DirResult:
        budget = max_requests if max_requests is not None else getattr(self.probe, "max_requests", 300)
        result = DirResult()
        result.baseline = self.establish_baseline(base_url)

        for index, path in enumerate(paths):
            if getattr(self.probe, "budget_left", budget) <= 0 or result.tested >= budget:
                result.stopped_reason = f"达到请求上限 {budget}"
                break
            resp = self.probe.get(_join(base_url, path))
            result.tested += 1
            if progress is not None:
                progress(index, len(paths), result)
            hit = self._classify(path, resp, result.baseline)
            if hit is None:
                continue
            result.hits.append(hit)
            if on_hit is not None:
                on_hit(hit)

        if not result.stopped_reason:
            result.stopped_reason = "全部路径已测完"
        return result


__all__ = [
    "BACKUP_EXTENSIONS",
    "BaselineProfile",
    "DIR_WORDLIST",
    "DirHit",
    "DirResult",
    "DirectoryScanner",
    "body_similarity",
    "build_paths",
    "normalize_body",
]
