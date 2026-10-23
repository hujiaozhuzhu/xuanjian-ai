"""
JavaScript/TypeScript 专用安全扫描器

支持:
- 自定义规则模式匹配
- Semgrep JS/TS 规则扫描
- npm 依赖漏洞检查
- 敏感信息熵检测

v2.5.1 P1 性能优化:
- 大文件阈值限制（>MAX_FILE_SIZE_BYTES 跳过）
- 文件缓存上限（MAX_FILE_CACHE_ENTRIES），防止内存泄漏
- 逐文件处理后主动清理缓存
- 单次文件读取复用行列表
"""

import asyncio
import json
import logging
import math
import re
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional

from .base import BaseScanner
from ..models import ScanResult, ScanTool, Severity
from ..rules.js import JS_SECURITY_RULES, JS_SECURITY_GUARD_PATTERNS, REACT_RULES
from ..rules.js.auth_frontend_rules import AUTH_FRONTEND_RULES
from ..preprocessors import looks_heavily_obfuscated, preprocess_javascript
from .vendor_detector import (
    assess_reachability,
    scan_known_vulns,
    split_files as split_vendor_files,
)

logger = logging.getLogger(__name__)

# ── v2.5.1 性能调优常量 ──
MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024   # 单文件 2MB 上限
MAX_FILE_CACHE_ENTRIES = 50              # 文件缓存最大条目数（防内存泄漏）
CACHE_EVICTION_BATCH = 20               # 超出上限时一次清理的条目数

# 规则 compile 缓存（进程级，pattern -> 已编译对象；编译失败缓存 None）
_RULE_COMPILE_CACHE: Dict[str, Optional["re.Pattern"]] = {}
# guard 模式 compile 缓存
_GUARD_COMPILE_CACHE: Dict[str, Optional["re.Pattern"]] = {}

# guard 上下文窗口半径（命中行前后各 6 行）
GUARD_WINDOW = 6

# rule.category -> JS_SECURITY_GUARD_PATTERNS guard 组映射（v2.1.0 A3）
CATEGORY_GUARD_GROUPS = {
    "INJECTION": ["command_injection"],
    "PATH_TRAVERSAL": ["path_traversal"],
    "SSRF": ["ssrf"],
    "SQL_INJECTION": ["sql_injection"],
    # 其余 category（XSS/AIGC/SECRETS 等）维持行内 false_positive_indicators 机制
}

# JS/TS 文件扩展名
JS_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
TS_EXTENSIONS = {".ts", ".tsx"}
# v6.2: 含内联脚本的 HTML 页面（登录口业务逻辑常写在这里）
HTML_EXTENSIONS = {".html", ".htm"}


def mask_html_inline_scripts(text: str) -> str:
    """保留 HTML 内联 <script> 块，其余行置空（v6.2）。

    行号保持不变，因此规则命中可以直接定位回原始 HTML 文件的行。
    带 src= 的外链脚本标签整行跳过（其内容不在此文件中）。
    """
    lines = text.split("\n")
    out = [""] * len(lines)
    in_script = False
    for idx, line in enumerate(lines):
        low = line.lower()
        if not in_script:
            pos = low.find("<script")
            if pos < 0:
                continue
            tag_end = low.find(">", pos)
            tag = low[pos: tag_end + 1] if tag_end >= 0 else low[pos:]
            if "src=" in tag:
                # 外链脚本：跳过整段（含同行的 </script>）
                if tag_end < 0 or "</script>" not in low[tag_end:]:
                    # 多行外链标签极少见；保守起见不置 in_script
                    pass
                continue
            in_script = True
            out[idx] = line
            if "</script>" in low[pos:]:
                in_script = False
            continue
        out[idx] = line
        if "</script>" in low:
            in_script = False
    return "\n".join(out)

# Severity 映射
SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
}

# 严重度排序权重（同位置合并时用于保留最高等级）
_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# v6.2: 压缩/打包产物判定阈值（单行字符数）
MINIFIED_BLOB_LINE_LEN = 500

# v6.2: 置信度 → 严重度上限（第三轮实战复盘 P0-C）
# confidence <= 0.6 禁止映射 CRITICAL/HIGH；< 0.4 上限 LOW。
_CONFIDENCE_CEILING = ((0.4, Severity.LOW), (0.6, Severity.MEDIUM))

# 敏感信息正则模式
SENSITIVE_PATTERNS = {
    "aws_key": (r"AKIA[0-9A-Z]{16}", Severity.CRITICAL),
    "github_token": (r"gh[pousr]_[A-Za-z0-9_]{36,}", Severity.HIGH),
    "slack_token": (r"xox[baprs]-[0-9a-zA-Z-]{10,}", Severity.HIGH),
    "jwt_token": (r"eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_.+/=]+", Severity.MEDIUM),
    "private_key": (r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----", Severity.CRITICAL),
    "password_in_url": (r"://[^:]+:[^@]+@", Severity.HIGH),
    "ip_address": (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", Severity.INFO),
}


class JSScanner(BaseScanner):
    """JavaScript/TypeScript 专用安全扫描器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        super().__init__(config)
        self.timeout = self.config.get("timeout", 300)
        self.check_dependencies = self.config.get("check_dependencies", True)
        self.check_secrets = self.config.get("check_hardcoded_secrets", True)
        self.ast_analysis = self.config.get("ast_analysis", False)
        self.preprocess_minified = self.config.get("preprocess_minified", True)
        # v2.5.1: 使用有界字典实现 LRU 效果，防止内存泄漏
        self._file_cache: Dict[str, str] = {}
        self._preprocess_cache: Dict[str, Any] = {}
        self._preprocess_warnings: List[str] = []
        # v6.0: 覆盖率与免责信息（0 命中免责块的数据来源）
        self.last_coverage: Dict[str, Any] = {}
        # v6.1: 同文件同行多规则合并（消除重复计数）
        self.merge_same_location: bool = self.config.get("merge_same_location", True)
        # v6.2: 压缩产物降噪开关（第三轮复盘 P0-A）
        self.denoise_minified: bool = self.config.get("denoise_minified", True)
        # v6.2: 最近一次扫描识别出的压缩产物清单（供覆盖率/副作用追溯）
        self._last_minified_files: List[str] = []

    def get_tool_type(self) -> ScanTool:
        return ScanTool.JS_SCANNER

    async def scan(
        self,
        target_path: str,
        language: Optional[str] = None,
        **kwargs
    ) -> List[ScanResult]:
        """扫描目标路径的 JS/TS 文件

        v6.0 库文件分流（P0-1）：
        - 业务文件走全量规则（通用规则 + React 规则 + 登录口 auth-frontend 规则 + 密钥扫描）
        - 第三方库文件只走前端 SCA（组件@版本 → CVE → 可达性），不再刷全量规则噪音
        - 扫描后记录 coverage（已扫/跳过/库文件/规则覆盖），供 0 命中免责块使用
        """
        self._execution_started()
        results: List[ScanResult] = []
        self._preprocess_warnings.clear()
        self._file_cache.clear()
        target = Path(target_path)

        if target.is_file():
            all_files = [target]
        elif target.is_dir():
            all_files = self._collect_js_files(target)
        else:
            message = f"Target path does not exist: {target_path}"
            logger.warning(message)
            self._execution_failed("TARGET_MISSING", message)
            return []

        business_files, vendor_infos = split_vendor_files(all_files)
        logger.info(
            f"Scanning {len(business_files)} business files "
            f"({len(vendor_infos)} vendor libraries separated)"
        )

        # 1. 业务文件：通用规则
        results.extend(await self._scan_with_rules(business_files, JS_SECURITY_RULES))
        self._evict_cache_if_needed(force=True)

        # 1.5 业务文件：React/Angular 框架规则
        results.extend(await self._scan_react_files(business_files))
        self._evict_cache_if_needed(force=True)

        # 1.8 业务文件：登录口 auth-frontend 规则包（含注释感知）
        results.extend(await self._scan_with_rules(business_files, AUTH_FRONTEND_RULES))
        self._evict_cache_if_needed(force=True)

        # 2. 业务文件：敏感信息检测（含注释行）
        if self.check_secrets:
            results.extend(await self._scan_secrets(business_files))
            results.extend(await self._scan_comment_secrets(business_files))

        # 3. 库文件：前端 SCA（组件@版本 → CVE → 可达性）
        business_texts = self._read_business_texts(business_files)
        results.extend(self._scan_vendor_sca(vendor_infos, business_texts))

        # 4. npm 依赖漏洞检查（仅当目录含 package.json）
        if self.check_dependencies and target.is_dir():
            results.extend(await self._check_npm_audit(target))

        # 4.5 压缩产物降噪（v6.2）：未命中指纹库的压缩 bundle 命中降级到 MEDIUM
        # 以内 + 追加 1 条 INFO 汇总，避免单行炸出多条 CRITICAL/HIGH
        # （第三轮 73% 误报 + severity 失真的主根因）。
        minified_files = self._minified_business_files(business_files)
        self._last_minified_files = list(minified_files)
        if minified_files and self.denoise_minified:
            before = len(results)
            results = self._demote_minified_artifacts(results, minified_files)
            logger.info(
                f"压缩产物降噪：{len(minified_files)} 个文件，{before} → {len(results)} 条"
            )

        # 5. 同位置多规则标注（v6.1，非破坏性）：供报告/分组按位置去重
        if self.merge_same_location:
            results = self._annotate_same_location(results)

        # 覆盖率/免责信息
        self.last_coverage = self._build_coverage(
            all_files, business_files, vendor_infos, results
        )

        self.clear_cache()
        logger.info(f"JS Scanner found {len(results)} issues")
        if not results:
            logger.warning(
                "JS Scanner 0 findings — 请阅读 last_coverage.disclaimers，"
                "0 命中不代表安全，人工检查不可省略。"
            )
        return results

    # ── v6.0 库分流辅助 ──

    @staticmethod
    def _severity_rank(result: ScanResult) -> int:
        """取结果严重度的排序权重（CRITICAL 最小）。"""
        value = getattr(result.severity, "value", str(result.severity))
        return _SEVERITY_RANK.get(str(value).upper(), 9)

    @staticmethod
    def cap_severity_by_confidence(severity: Severity, confidence: Optional[float]) -> Severity:
        """按置信度给严重度设上限（v6.2，第三轮复盘 P0-C）。

        原则：低置信度不得声称 CRITICAL/HIGH。否则人工复核被"假高优先级"牵着走，
        「按 severity 分级处置」的效率优势直接归零。
        """
        try:
            conf = float(confidence if confidence is not None else 0.0)
        except (TypeError, ValueError):
            conf = 0.0
        ceiling = None
        for threshold, cap in _CONFIDENCE_CEILING:
            if conf <= threshold:
                ceiling = cap
                break
        if ceiling is None:
            return severity
        value = getattr(severity, "value", str(severity)).upper()
        if _SEVERITY_RANK.get(value, 9) >= _SEVERITY_RANK[getattr(ceiling, "value", "MEDIUM")]:
            return severity
        return ceiling

    # 密钥类型识别标记（v6.2，第三轮复盘 P1-B：文案按密钥类型分流）
    RSA_PUBLIC_KEY_MARKERS = (
        "miibijanbgkqhkig9w0baqefaaocaq8a", "begin public key", "publickey", "pubkey",
    )
    RSA_PRIVATE_KEY_MARKERS = (
        "begin rsa private key", "begin private key", "privatekey", "private_key",
    )

    def _refine_message(self, rule: Any, line: str) -> str:
        """按命中内容细化文案（v6.2）。

        第三轮复盘指出：hardcoded-crypto-key 命中的是 RSA **公钥**，文案却写
        "固定对称密钥可被离线破解"——审计者直接引用会产出技术性错误。
        规则命中的是代码模式，描述必须按密钥类型分流。
        """
        rule_id = getattr(rule, "rule_id", "")
        base = getattr(rule, "description", "")
        lowered = (line or "").lower()

        if rule_id == "js.authfront.hardcoded-crypto-key":
            if any(marker in lowered for marker in self.RSA_PRIVATE_KEY_MARKERS):
                return (
                    "硬编码私钥：私钥随前端分发即等于身份可被完全冒用，"
                    "须立即轮换并改为服务端保管"
                )
            if any(marker in lowered for marker in self.RSA_PUBLIC_KEY_MARKERS):
                return (
                    "硬编码 RSA 公钥：公钥本身可公开，真实风险是密钥对来源与轮换机制"
                    "（是否全站固定同一密钥对、配套私钥是否随源码泄露），需人工确认"
                )
            return base

        if rule_id == "js.authfront.credential-in-cookie":
            m = re.search(r"expires\s*[:=]\s*(\d+)", lowered)
            if m:
                return (
                    f"凭据（口令/账号/token 类字段）写入 Cookie 且有效期 {m.group(1)} 天："
                    "Cookie 可被本地读取与复制，等同明文留存凭据，须改为不可逆派生或服务端会话"
                )
            return base

        return base

    # 可控来源标记：用于判断 XSS sink 是否真有外部输入（v6.2）
    TAINT_SOURCE_MARKERS = (
        ".val()", "location.", "document.url", "document.referrer", "window.name",
        ".hash", ".search", "params.", "req.", "query.", ".innertext", "$(this).text()",
    )
    # 仅凭 sink 存在就判 HIGH 的通用规则（需按是否见到可控来源调整等级）
    SINK_ONLY_XSS_RULES = ("js.xss.innerhtml", "js.xss.outerhtml", "js.xss.document-write")

    def _refine_severity(self, rule_id: str, line: str, severity: Severity) -> Severity:
        """按是否见到可控来源细化通用 XSS sink 规则的等级（v6.2）。

        第三轮复盘的核心抱怨是「severity 失真比误报数量更伤」：
        `innerHTML = s1[i] + "已安装！"` 这类纯本地拼接被报 HIGH，会让
        「按 severity 分级处置」失效。见到 `.val()`/location/params 等可控来源
        才维持 HIGH，否则降为 MEDIUM 线索。
        """
        if rule_id not in self.SINK_ONLY_XSS_RULES:
            return severity
        lowered = (line or "").lower()
        if any(marker in lowered for marker in self.TAINT_SOURCE_MARKERS):
            return severity
        return Severity.MEDIUM

    def _minified_business_files(self, files: List[Path]) -> List[str]:
        """识别"压缩/打包产物"文件（v6.2）。

        库文件已在库分流阶段排除；这里覆盖"没被指纹库认出、但明显是压缩产物"
        的文件（例如业务侧自打包的 app.min.js），避免它们直出 CRITICAL/HIGH。
        """
        out: List[str] = []
        for f in files:
            head = self._safe_head(f, max_bytes=131072)
            if not head:
                continue
            longest = max((len(line) for line in head.split("\n")), default=0)
            if longest >= MINIFIED_BLOB_LINE_LEN:
                out.append(str(f))
        return out

    def _demote_minified_artifacts(
        self, results: List[ScanResult], minified: List[str]
    ) -> List[ScanResult]:
        """压缩/打包产物的命中降级并加汇总条目（v6.2，第三轮复盘 P0-A）。

        第三轮实测：jsencrypt.min.js 单行炸出 10 条规则命中（2 条 CRITICAL、
        3 条 HIGH），13/22 条结果来自这一个文件。诉求是「禁止业务级
        CRITICAL/HIGH 直出」。

        但**不能直接丢弃或全部折叠**：一个业务侧自打包的 bundle 里可能真有
        `eval(userInput)`，折叠成 1 条 INFO 等于把真信号埋了（v6.1 的
        2048 条压缩包多位置用例正是这个契约）。

        折中：
        1. 保留每条命中的位置信息（不变），但把 CRITICAL/HIGH 降到 MEDIUM，
           并在 metadata 记录 ``severity_was`` / ``minified=True``；
        2. 每个压缩文件追加 1 条 INFO 汇总，说明"已降级 N 条、需人工确认版本与可达性"。
        这样 severity 不再失真，报告层可按 location_group_id / 汇总条目聚合。
        """
        if not minified:
            return results
        minified_set = set(minified)
        counts: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()

        for r in results:
            if str(r.file) not in minified_set or not (r.line and r.line > 0):
                continue
            meta = dict(r.metadata or {})
            meta["minified"] = True
            value = getattr(r.severity, "value", str(r.severity))
            if value in ("CRITICAL", "HIGH"):
                meta["severity_was"] = value
                r.severity = Severity.MEDIUM
                r.message = f"{r.message}（压缩产物内命中，等级已由 {value} 降为 MEDIUM）"
            r.metadata = meta

            bucket = counts.setdefault(
                str(r.file), {"count": 0, "rules": set(), "worst": "INFO"}
            )
            bucket["count"] += 1
            bucket["rules"].add(r.rule_id)
            if _SEVERITY_RANK.get(value, 9) < _SEVERITY_RANK.get(bucket["worst"], 9):
                bucket["worst"] = value

        for file, info in counts.items():
            rule_ids = sorted(info["rules"])
            results.append(ScanResult(
                tool=ScanTool.JS_SCANNER,
                rule_id="js.minified.aggregated",
                file=file,
                line=1,
                severity=Severity.INFO,
                message=(
                    f"该文件为压缩/打包产物，命中 {info['count']} 条（原始最高等级 "
                    f"{info['worst']}）：等级已统一降至 MEDIUM 以内，"
                    f"需人工确认组件版本与业务调用面可达性"
                    f"（{', '.join(rule_ids[:6])}{'…' if len(rule_ids) > 6 else ''}）"
                ),
                metadata={
                    "category": "MINIFIED",
                    "scanner": "js_scanner",
                    "minified": True,
                    "aggregated_rule_ids": rule_ids,
                    "original_count": info["count"],
                    "max_original_severity": info["worst"],
                },
            ))
        return results

    def _annotate_same_location(self, results: List[ScanResult]) -> List[ScanResult]:
        """标记"同文件同行多规则命中"的组（v6.1，非破坏性）。

        背景（第二轮复测 P1-B「重复计数」）：publicLogin.js:14 被
        js.crypto.md5 与 js.authfront.md5-password 同点双报；22/34/74/78 四行
        被 sensitive-endpoint 与 double-login-path 各报一次，42 条去重后
        实际只有约 34 个独立点。

        设计取舍：**不丢弃任何条目**（丢弃会让只认 rule_id 的下游/自动化
        丢规则），而是给同一位置的一组条目打上：
        - ``location_group_id``：稳定的位置分组 ID（file:line 或压缩代码偏移）
        - ``same_location_rules``：该位置命中的全部规则 ID
        - ``is_location_primary``：是否该位置的最高等级条目（报告取它做主条目）

        消费方（报告/分组 CLI）按 location_group_id 去重即可得到独立点数。
        """
        if not results:
            return results

        groups: "OrderedDict[str, List[ScanResult]]" = OrderedDict()
        for r in results:
            groups.setdefault(self._location_key(r), []).append(r)

        for key, items in groups.items():
            if len(items) < 2:
                continue
            rule_ids = sorted({item.rule_id for item in items})
            primary = min(items, key=self._severity_rank)
            for item in items:
                meta = dict(item.metadata or {})
                meta["location_group_id"] = key
                meta["same_location_rules"] = rule_ids
                meta["is_location_primary"] = item is primary
                item.metadata = meta
        return results

    def _location_key(self, result: ScanResult) -> str:
        """位置分组键：普通代码用 file:line；压缩代码用原始字节偏移。

        与 ScannerManager._result_dedup_key 保持同一语义，避免把压缩包内
        不同位置的命中错误合并成一条。
        """
        metadata = result.metadata or {}
        preprocess_location = metadata.get("original_offset_hint") or {}
        original_offset = preprocess_location.get("original_start")
        beautified_line = metadata.get("beautified_line")
        if original_offset is not None or beautified_line is not None:
            return f"{result.file}:offset={original_offset}:formatted={beautified_line}"
        return f"{result.file}:{result.line}"

    @staticmethod
    def unique_location_count(results: List[ScanResult]) -> int:
        """独立位置数（同位置多规则只算一次）。"""
        keys = set()
        no_line = 0
        for r in results:
            metadata = r.metadata or {}
            group = metadata.get("location_group_id")
            if group:
                keys.add(group)
            elif r.line and r.line > 0:
                keys.add(f"{r.file}:{r.line}")
            else:
                no_line += 1  # 无行号条目（如库级 SCA 结论）各自独立
        return len(keys) + no_line

    @staticmethod
    def _safe_head(path: Path, max_bytes: int = 65536) -> Optional[str]:
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as fh:
                return fh.read(max_bytes)
        except OSError:
            return None

    def _read_business_texts(self, business_files: List[Path], limit: int = 200) -> List[str]:
        """读取业务文件头部文本，用于库可达性判断。"""
        texts: List[str] = []
        for f in business_files[:limit]:
            head = self._safe_head(f, max_bytes=131072)
            if head:
                texts.append(head)
        return texts

    def _scan_vendor_sca(self, vendor_infos: List, business_texts: List[str]) -> List[ScanResult]:
        """对库文件产出组件@版本 → CVE 的 SCA 结论。"""
        results: List[ScanResult] = []
        for info in vendor_infos:
            file_path = getattr(info, "path", None) or ""
            reachable = assess_reachability(info.library, business_texts)
            for sca in scan_known_vulns(info.library, info.version, file_path, reachable):
                results.append(ScanResult(
                    tool=ScanTool.JS_SCANNER,
                    rule_id=f"js.sca.{sca.cve}",
                    file=sca.file or file_path,
                    line=0,
                    severity=SEVERITY_MAP.get(sca.severity, Severity.MEDIUM),
                    message=sca.message,
                    cwe="CWE-1104",
                    metadata={
                        "category": "DEPENDENCY",
                        "library": sca.library,
                        "version": sca.version,
                        "cve": sca.cve,
                        "reachable": sca.reachable,
                        "scanner": "js_scanner",
                        "sca": True,
                    },
                ))
        return results

    def _build_coverage(
        self,
        all_files: List[Path],
        business_files: List[Path],
        vendor_infos: List,
        results: List[ScanResult],
    ) -> Dict[str, Any]:
        """构建覆盖率与免责信息（供报告/Agent 读取）。"""
        skipped: List[str] = []
        for f in all_files:
            try:
                if f.stat().st_size > MAX_FILE_SIZE_BYTES:
                    skipped.append(str(f))
            except OSError:
                continue
        scanned_names = {str(f) for f in business_files}
        vendor_names = [getattr(i, "path", "") or "" for i in vendor_infos]
        rule_count = (
            len(JS_SECURITY_RULES) + len(REACT_RULES) + len(AUTH_FRONTEND_RULES)
        )
        coverage: Dict[str, Any] = {
            "total_files": len(all_files),
            "business_files": len(business_files),
            "vendor_files": len(vendor_infos),
            # v6.2: 含内联脚本的 HTML 容器数量（这些页面只扫内联 <script>）
            "html_files": sum(
                1 for f in business_files if f.suffix.lower() in HTML_EXTENSIONS
            ),
            "minified_files": len(self._last_minified_files),
            "skipped_files": skipped,
            "vendor_libraries": [
                {"library": i.library, "version": i.version,
                 "reasons": list(i.reasons), "file": getattr(i, "path", "")}
                for i in vendor_infos
            ],
            "rules_applied": rule_count,
            "findings": len(results),
            # v6.1: 独立位置数（同位置多规则只算一次），供报告区分"条数/独立点数"
            "unique_locations": self.unique_location_count(results),
            "scanned_files": sorted(scanned_names)[:500],
            "vendor_paths": [p for p in vendor_names if p][:500],
        }
        coverage["uncovered"] = [
            "动态行为 / 运行时加密解包（本扫描只做静态匹配，不解密、不执行）",
            "加密参数入口的运行时定位与黑盒验证（需授权后由动态审计完成）",
            "服务端鉴权与业务逻辑（前端源码不可见部分）",
            "源码未包含的接口/隐藏端点（须结合黑盒枚举）",
        ]
        coverage["disclaimers"] = [
            "0 命中或低命中不代表安全：前端 JS 场景机检信息量有限，只当线索不当结论。",
            "注释是登录口审计的富矿，本次已开启注释感知规则，但仍须人工复核历史逻辑与端点有效性。",
            "第三方库只做成分分析（版本→CVE），业务调用面可达性必须人工确认。",
            "定稿前必须逐项过 24 项检查单，缺结论不得出报告。",
        ]
        return coverage

    def get_preprocess_warnings(self) -> List[str]:
        """Return unique, user-facing static preprocessing warnings from the last scan."""
        return list(dict.fromkeys(self._preprocess_warnings))

    def _collect_js_files(self, directory: Path) -> List[Path]:
        """收集目录中的 JS/TS 文件（v2.5.1: 跳过超大文件）"""
        files = []
        skip_dirs = {
            "node_modules", ".git", "dist", "build", "vendor",
            ".next", ".nuxt", "coverage", "__tests__", ".cache",
        }

        for path in directory.rglob("*"):
            # 跳过特殊目录
            if any(skip in path.parts for skip in skip_dirs):
                continue
            if path.suffix.lower() in (JS_EXTENSIONS | HTML_EXTENSIONS) and path.is_file():
                # v2.5.1: 跳过超大文件
                try:
                    if path.stat().st_size > MAX_FILE_SIZE_BYTES:
                        logger.debug(f"Skipping large file: {path} (> {MAX_FILE_SIZE_BYTES} bytes)")
                        continue
                except OSError:
                    pass
                files.append(path)

        return files

    async def _scan_with_rules(
        self,
        files: List[Path],
        rules: Optional[List[Any]] = None,
        extra_meta: Optional[Dict[str, Any]] = None,
    ) -> List[ScanResult]:
        """使用规则集扫描文件（v6.0 通用实现）

        由单规则集扩展为可传入任意规则列表：通用规则 / React 规则 /
        登录口 auth-frontend 规则。命中注释行的会标记 in_comment，便于审计师
        区分「可执行代码命中」与「注释线索命中」。

        容错策略（v2.1.0 A2）：单条规则 compile/匹配异常仅跳过该规则自身，
        不中断同文件剩余规则。
        v2.5.1: 每处理 N 个文件后主动清理缓存，防止大项目扫描内存泄漏。
        """
        rules = rules if rules is not None else JS_SECURITY_RULES
        extra_meta = extra_meta or {}
        results: List[ScanResult] = []
        files_since_cleanup = 0

        for file_path in files:
            try:
                content, preprocess = self._content_for_scan(file_path)
                if not content:
                    continue

                lines = content.split("\n")
                for rule in rules:
                    try:
                        # 文件模式匹配
                        if rule.file_pattern and not self._match_file_pattern(
                            str(file_path), rule.file_pattern
                        ):
                            continue

                        # 代码模式匹配（compile 走缓存，坏正则返回 None 跳过）
                        if rule.code_pattern:
                            pattern = self._compile_rule_pattern(rule.code_pattern)
                            if pattern is None:
                                continue
                            for line_num, line in enumerate(lines, 1):
                                if not pattern.search(line):
                                    continue
                                # 行内误报指标
                                if self._check_false_positive_indicators(
                                    line, rule.false_positive_indicators
                                ):
                                    continue
                                # 上下文窗口 guard（v2.1.0 A3）
                                if self._suppressed_by_guard(
                                    lines, line_num - 1, rule.category
                                ):
                                    logger.debug(
                                        f"Finding suppressed by guard: rule={rule.rule_id} "
                                        f"file={file_path} line={line_num}"
                                    )
                                    continue

                                metadata = {
                                    "category": rule.category,
                                    "confidence": rule.confidence,
                                    "scanner": "js_scanner",
                                    # v6.1: 两个维度分开表达，避免"注释命中却标 scan_comments:false"
                                    # 的自相矛盾——in_comment 是事实(命中行是注释)，
                                    # rule_comment_aware 是该规则是否声明了注释感知。
                                    "in_comment": self._is_comment_line(line),
                                    "rule_comment_aware": bool(getattr(rule, "scan_comments", False)),
                                }
                                metadata.update(extra_meta)
                                metadata.update(preprocess.location_metadata(line_num))

                                # v6.2: 置信度 → 严重度上限（第三轮复盘 P0-C）
                                raw_severity = SEVERITY_MAP.get(rule.severity, Severity.MEDIUM)
                                severity = self.cap_severity_by_confidence(
                                    raw_severity, rule.confidence
                                )
                                # v6.2: 通用 XSS sink 按是否见到可控来源调级
                                refined = self._refine_severity(rule.rule_id, line, severity)
                                if refined is not severity:
                                    metadata["severity_refined"] = "sink-only-no-taint-source"
                                    metadata["raw_severity"] = getattr(
                                        severity, "value", str(severity)
                                    )
                                    severity = refined
                                if severity is not raw_severity:
                                    metadata["severity_capped_by_confidence"] = True
                                    metadata.setdefault(
                                        "raw_severity",
                                        getattr(raw_severity, "value", str(raw_severity)),
                                    )

                                message = self._refine_message(rule, line)

                                results.append(ScanResult(
                                    tool=ScanTool.JS_SCANNER,
                                    rule_id=rule.rule_id,
                                    file=str(file_path),
                                    line=1 if preprocess.used_beautifier else line_num,
                                    code=line.strip()[:200],
                                    severity=severity,
                                    message=message,
                                    cwe=rule.cwe,
                                    owasp=rule.owasp,
                                    metadata=metadata,
                                ))
                    except Exception as e:
                        # per-rule 容错：坏规则只影响自身
                        logger.warning(
                            f"Rule {getattr(rule, 'rule_id', '?')} failed on "
                            f"{file_path}, skipped: {e}"
                        )
                        continue
            except Exception as e:
                logger.error(f"Error scanning {file_path}: {e}")

            # v2.5.1: 定期清理缓存（每处理完 10 个文件）
            files_since_cleanup += 1
            if files_since_cleanup >= 10:
                self._evict_cache_if_needed()
                files_since_cleanup = 0

        return results

    # 判定文件是否可能包含 React/Angular 代码的签名（用于降低框架规则误报）
    REACT_CONTENT_SIGNATURES = (
        "react", "usestate", "useeffect", "jsx", "dangerouslysetinnerhtml",
        "from 'react'", 'from "react"', "proptypes", "@angular", "ng-",
    )

    async def _scan_react_files(self, files: List[Path]) -> List[ScanResult]:
        """使用 React/Angular 框架专属规则扫描文件（v6.0）。

        新增内容门禁：只有确实包含 React/Angular 签名的文件才应用框架规则，
        避免把框架规则套到普通 .js 上刷出大量与框架无关的误报。
        """
        react_extensions = {".jsx", ".tsx", ".js", ".ts", ".mjs"}
        candidates = [f for f in files if f.suffix.lower() in react_extensions]
        react_files = []
        for f in candidates:
            if f.suffix.lower() in {".jsx", ".tsx"}:
                react_files.append(f)
                continue
            head = self._safe_head(f, max_bytes=131072)
            if not head:
                continue
            lowered = head.lower()
            if any(sig in lowered for sig in self.REACT_CONTENT_SIGNATURES):
                react_files.append(f)
        if not react_files:
            return []
        return await self._scan_with_rules(
            react_files, REACT_RULES, extra_meta={"framework": "react_angular"}
        )

    @staticmethod
    def _is_comment_line(line: str) -> bool:
        """判断整行是否为注释（行注释或块注释延续行）。"""
        stripped = line.strip()
        return (
            stripped.startswith("//")
            or stripped.startswith("/*")
            or stripped.startswith("*")
        )

    @staticmethod
    def _compile_rule_pattern(pattern: str) -> Optional["re.Pattern"]:
        """编译规则正则（带进程级缓存）；非法正则返回 None 并告警"""
        if pattern not in _RULE_COMPILE_CACHE:
            try:
                _RULE_COMPILE_CACHE[pattern] = re.compile(pattern, re.IGNORECASE)
            except re.error as e:
                logger.warning(f"Invalid rule regex skipped: {e}: {pattern!r}")
                _RULE_COMPILE_CACHE[pattern] = None
        return _RULE_COMPILE_CACHE[pattern]

    def _suppressed_by_guard(
        self, lines: List[str], line_idx: int, category: Optional[str]
    ) -> bool:
        """上下文窗口 guard（v2.1.0 A3）

        取命中行前后 GUARD_WINDOW 行窗口文本，按 rule.category 映射到
        JS_SECURITY_GUARD_PATTERNS 对应 guard 组；窗口内命中任一 guard
        模式则认为该处已有防护，抑制报告。
        """
        if not category:
            return False
        guard_sources = [
            src
            for group in CATEGORY_GUARD_GROUPS.get(category, [])
            for src in JS_SECURITY_GUARD_PATTERNS.get(group, [])
        ]
        if not guard_sources:
            return False

        start = max(0, line_idx - GUARD_WINDOW)
        end = min(len(lines), line_idx + GUARD_WINDOW + 1)
        window_text = "\n".join(lines[start:end])

        for src in guard_sources:
            if src not in _GUARD_COMPILE_CACHE:
                try:
                    _GUARD_COMPILE_CACHE[src] = re.compile(src, re.IGNORECASE)
                except re.error as e:
                    logger.warning(f"Invalid guard pattern skipped: {e}: {src!r}")
                    _GUARD_COMPILE_CACHE[src] = None
            pattern = _GUARD_COMPILE_CACHE[src]
            if pattern and pattern.search(window_text):
                return True
        return False

    async def _scan_secrets(self, files: List[Path]) -> List[ScanResult]:
        """扫描敏感信息（v2.5.1: 每个文件处理完后释放缓存）"""
        results: List[ScanResult] = []

        for file_path in files:
            try:
                content, preprocess = self._content_for_scan(file_path)
                if not content:
                    continue

                lines = content.split("\n")
                for line_num, line in enumerate(lines, 1):
                    # 跳过注释行
                    stripped = line.strip()
                    if stripped.startswith("//") or stripped.startswith("*"):
                        continue

                    for secret_name, (pattern, severity) in SENSITIVE_PATTERNS.items():
                        if re.search(pattern, line, re.IGNORECASE):
                            # 计算信息熵
                            entropy = self._calculate_entropy(line)
                            if entropy < 3.0 and secret_name == "ip_address":
                                continue  # 低熵IP地址跳过

                            metadata = {
                                "category": "SECRETS",
                                "confidence": min(entropy / 5.0, 1.0),
                                "entropy": entropy,
                                "scanner": "js_scanner",
                            }
                            metadata.update(preprocess.location_metadata(line_num))
                            results.append(ScanResult(
                                tool=ScanTool.JS_SCANNER,
                                rule_id=f"js.secrets.{secret_name}",
                                file=str(file_path),
                                line=1 if preprocess.used_beautifier else line_num,
                                code=stripped[:200],
                                severity=severity,
                                message=f"Potential {secret_name.replace('_', ' ')} detected",
                                cwe="CWE-798",
                                metadata=metadata,
                            ))
                # v2.5.1: 每个文件处理后从缓存释放
                self._file_cache.pop(str(file_path), None)
            except Exception as e:
                logger.error(f"Error scanning secrets in {file_path}: {e}")

        return results

    async def _scan_comment_secrets(self, files: List[Path]) -> List[ScanResult]:
        """注释行敏感信息扫描（v6.0，P0-2）。

        背景：本次复盘中固定 AES 密钥 `<KEY-REDACTED>` 恰恰写在注释行里，
        旧的 _scan_secrets 会主动跳过注释行导致漏报。此处只扫描注释行，
        命中标记 in_comment=True 并降低置信度，避免与可执行代码混同。
        """
        comment_key_patterns = {
            "hardcoded_crypto_key": (
                r"(?:aes|des|rsa|sm[234]|encrypt|decrypt|cipher|secret)?[_-]?(?:key|iv)\s*[:=]\s*['\"]?[A-Za-z0-9+/=_-]{8,}['\"]?",
                Severity.HIGH,
                "CWE-798",
            ),
            "hardcoded_credential": (
                r"(?:pwd|pass|passwd|password|admin|root|user(?:name)?)\s*[:=]\s*['\"]?[A-Za-z0-9!@#$%^&*_.-]{4,}['\"]?",
                Severity.MEDIUM,
                "CWE-615",
            ),
            "sensitive_endpoint": (
                r"[/\"'][^\"'\s]*/(?:no-?login|reset|setpwd|updatepwd|forcelogin)[^\"'\s]*",
                Severity.LOW,
                "CWE-1059",
            ),
        }
        results: List[ScanResult] = []
        for file_path in files:
            try:
                content, preprocess = self._content_for_scan(file_path)
                if not content:
                    continue
                lines = content.split("\n")
                for line_num, line in enumerate(lines, 1):
                    if not self._is_comment_line(line):
                        continue
                    for name, (pattern, severity, cwe) in comment_key_patterns.items():
                        if re.search(pattern, line, re.IGNORECASE):
                            metadata = {
                                "category": "AUTH_FRONTEND",
                                "confidence": 0.5,
                                "entropy": self._calculate_entropy(line),
                                "scanner": "js_scanner",
                                "in_comment": True,
                                "comment_lead": True,
                            }
                            metadata.update(preprocess.location_metadata(line_num))
                            results.append(ScanResult(
                                tool=ScanTool.JS_SCANNER,
                                rule_id=f"js.comment.{name}",
                                file=str(file_path),
                                line=1 if preprocess.used_beautifier else line_num,
                                code=line.strip()[:200],
                                severity=severity,
                                message=f"注释行疑似敏感线索({name})：需确认是否仍有效/在线",
                                cwe=cwe,
                                metadata=metadata,
                            ))
                self._file_cache.pop(str(file_path), None)
            except Exception as e:
                logger.error(f"Error scanning comment secrets in {file_path}: {e}")
        return results

    async def _check_npm_audit(self, project_dir: Path) -> List[ScanResult]:
        """检查 npm 依赖漏洞"""
        results: List[ScanResult] = []
        package_json = project_dir / "package.json"

        if not package_json.exists():
            return results

        try:
            proc = await asyncio.create_subprocess_exec(
                "npm", "audit", "--json",
                cwd=str(project_dir),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self.timeout
            )

            if proc.returncode in (0, 1):
                data = json.loads(stdout.decode())
                for vuln_id, vuln in data.get("vulnerabilities", {}).items():
                    severity_str = vuln.get("severity", "info").upper()
                    results.append(ScanResult(
                        tool=ScanTool.JS_SCANNER,
                        rule_id=f"js.dependency.{vuln_id}",
                        file=str(package_json),
                        line=0,
                        message=f"Vulnerable dependency: {vuln_id} - {vuln.get('title', 'N/A')}",
                        severity=SEVERITY_MAP.get(severity_str, Severity.INFO),
                        cwe=vuln.get("cwe", [None])[0] if vuln.get("cwe") else None,
                        metadata={
                            "category": "DEPENDENCY",
                            "via": vuln.get("via", []),
                            "range": vuln.get("range", ""),
                            "scanner": "js_scanner",
                        },
                    ))
        except FileNotFoundError:
            logger.debug("npm not found, skipping dependency check")
        except asyncio.TimeoutError:
            logger.warning("npm audit timed out")
        except Exception as e:
            logger.error(f"npm audit failed: {e}")

        return results

    def _content_for_scan(self, file_path: Path):
        """Read a file and apply optional in-memory static preprocessing.

        v6.2: HTML 页面只保留内联 <script> 块参与扫描（行号保持原样），
        外链脚本与标签文本不参与匹配——登录口大量业务逻辑写在内联脚本里，
        不覆盖会漏掉「Base64 口令」「ActiveX 老 IE 栈」这类关键项。
        """
        content = self._read_file(file_path)
        if content is None:
            return None, None

        if file_path.suffix.lower() in HTML_EXTENSIONS:
            from ..preprocessors import JSPreprocessResult

            masked = mask_html_inline_scripts(content)
            if not masked.strip():
                return None, None
            return masked, JSPreprocessResult(content=masked)

        if not self.preprocess_minified:
            from ..preprocessors import JSPreprocessResult

            return content, JSPreprocessResult(content=content)

        result = preprocess_javascript(content)
        self._preprocess_cache[str(file_path)] = result
        if result.warning:
            warning = f"{file_path}: {result.warning}"
            self._preprocess_warnings.append(warning)
            logger.warning(warning)
        if looks_heavily_obfuscated(content):
            warning = f"{file_path}: 检测到疑似重度混淆；玄鉴不会动态解包或解密，建议扫描原始源码。"
            self._preprocess_warnings.append(warning)
            logger.warning(warning)
        return result.content, result

    def _read_file(self, file_path: Path) -> Optional[str]:
        """读取文件内容（带大小上限的缓存，v2.5.1: 有界 LRU）"""
        path_str = str(file_path)
        if path_str in self._file_cache:
            return self._file_cache[path_str]

        try:
            # v2.5.1: 超大会在 collect 阶段跳过，但这里再做一次防御性检查
            file_size = file_path.stat().st_size
            if file_size > MAX_FILE_SIZE_BYTES:
                logger.debug(f"Skipping large file at read time: {path_str}")
                return None
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            # v2.5.1: 缓存写入前先检查是否需要清理（防内存泄漏）
            self._evict_cache_if_needed()
            self._file_cache[path_str] = content
            return content
        except Exception as e:
            logger.error(f"Failed to read {file_path}: {e}")
            return None

    def _match_file_pattern(self, file_path: str, pattern: str) -> bool:
        """匹配文件路径模式"""
        import fnmatch
        return fnmatch.fnmatch(file_path.lower(), pattern.lower())

    def _check_false_positive_indicators(
        self, line: str, indicators: List[str]
    ) -> bool:
        """检查误报指标"""
        if not indicators:
            return False
        for indicator in indicators:
            if indicator.lower() in line.lower():
                return True
        return False

    def _calculate_entropy(self, text: str) -> float:
        """计算字符串的信息熵"""
        if not text:
            return 0.0

        freq: Dict[str, int] = {}
        for char in text:
            freq[char] = freq.get(char, 0) + 1

        length = len(text)
        entropy = 0.0
        for count in freq.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)

        return entropy

    # ── v2.5.1 缓存管理（防内存泄漏） ──

    def _evict_cache_if_needed(self, force: bool = False) -> None:
        """若缓存超过上限，驱逐最早写入的条目

        Args:
            force: 强制清理，不检查上限
        """
        if not force and len(self._file_cache) <= MAX_FILE_CACHE_ENTRIES:
            return

        if force:
            self._file_cache.clear()
            return

        # 驱逐最旧的 CACHE_EVICTION_BATCH 个条目（LRU 近似）
        keys_to_remove = list(self._file_cache.keys())[:CACHE_EVICTION_BATCH]
        for k in keys_to_remove:
            self._file_cache.pop(k, None)

    def clear_cache(self):
        """清除文件缓存"""
        self._file_cache.clear()
