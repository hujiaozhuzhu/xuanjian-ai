"""
扫描器管理器

统一调度多个扫描工具，聚合结果
v2.3.0: 新增 Go 语言自动识别与 GoScanner 注册；增强 JS/TS 扩展名覆盖
"""

import asyncio
import logging
import time
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from .base import (
    ScannerParseError,
    canonical_error_code,
)
from .semgrep_scanner import SemgrepScanner
from .findsecbugs_scanner import FindSecBugsScanner
from .bandit_scanner import BanditScanner
from ..models import ScanResult, ScanTool


logger = logging.getLogger(__name__)

# JS/TS 文件扩展名
JS_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
# Go 文件扩展名
GO_EXTENSIONS = {".go"}

# 语言别名归一化表。
# 背景：CLI 帮助长期只宣传 java/python/go/auto，用户传 `--lang js` 时
# 旧实现落到 else 分支只选 Semgrep，内置 JSScanner 从不执行，导致
# 「机检 0 命中」被误读为「扫描过、无问题」。此处统一入口别名。
LANGUAGE_ALIASES = {
    "js": "javascript",
    "jsx": "javascript",
    "mjs": "javascript",
    "cjs": "javascript",
    "ecmascript": "javascript",
    "node": "javascript",
    "nodejs": "javascript",
    "ts": "typescript",
    "tsx": "typescript",
    "py": "python",
    "py3": "python",
    "golang": "go",
    "jsp": "java",
}

# 归一化后支持的规范语言集合。
CANONICAL_LANGUAGES = {"auto", "java", "python", "javascript", "typescript", "go", "php"}

# v6.2: 管理器级看门狗默认值（第三轮复盘 P0-1）
# 单扫描器总时长上限：超过即 kill 并跳过，继续聚合其余扫描器结果。
MANAGER_SCANNER_TIMEOUT = 600
# 扫描前健康探活上限：semgrep 在某些环境「进程启动即挂」，--version 都回不来。
HEALTH_PROBE_TIMEOUT = 8

# v6.2: 扫描器名别名（`--scanner js` 合法化，避免用户绕管线直调丢覆盖率）
SCANNER_ALIASES = {
    "js": "js_scanner",
    "javascript": "js_scanner",
    "js_scanner": "js_scanner",
    "py": "python_scanner",
    "python": "python_scanner",
    "python_scanner": "python_scanner",
    "go": "go_scanner",
    "golang": "go_scanner",
    "go_scanner": "go_scanner",
    "java": "findsecbugs",
    "findsecbugs": "findsecbugs",
    "bandit": "bandit",
    "semgrep": "semgrep",
}


def normalize_scanner_name(name: Optional[str]) -> str:
    """把用户输入的扫描器别名归一化为 ScanTool 值。"""
    key = (name or "").strip().lower()
    return SCANNER_ALIASES.get(key, key)


def normalize_language(language: Optional[str]) -> str:
    """把用户输入的语言别名归一化为规范语言名。

    无输入或未知值原样返回（由后续 _select_scanners 决定降级行为），
    保证向后兼容：旧调用方传 "auto"/"java" 等规范值时行为不变。
    """
    if not language:
        return "auto"
    normalized = language.strip().lower()
    return LANGUAGE_ALIASES.get(normalized, normalized)


class ScannerManager:
    """扫描器管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Create a manager from either app-level or scanner-only config.

        Older callers passed the complete application configuration while the
        CLI passes ``AppConfig.scanners``.  Accept both shapes so scanner
        settings are applied consistently across entry points.
        """
        raw_config = config or {}
        nested_scanners = raw_config.get("scanners")
        self.config = (
            nested_scanners
            if isinstance(nested_scanners, dict)
            else raw_config
        )
        self.scanners = {}
        self.last_execution = self._new_execution_state("idle", None, [], {})
        # v6.1: 本次扫描排除的第三方库文件（传导给全量规则扫描器）
        self._last_vendor_excludes: List[str] = []
        # v6.2: 管理器级看门狗与探活（第三轮复盘 P0-1/B）
        #   scanner_timeout     单扫描器总时长上限（秒），超时 kill 后继续聚合其余结果
        #   health_probe_timeout 扫描前 --version 探活上限（秒）
        self.scanner_timeout: float = float(
            self.config.get("scanner_timeout", MANAGER_SCANNER_TIMEOUT) or MANAGER_SCANNER_TIMEOUT
        )
        self.health_probe_timeout: float = float(
            self.config.get("health_probe_timeout", HEALTH_PROBE_TIMEOUT) or HEALTH_PROBE_TIMEOUT
        )
        self._unavailable_messages: List[str] = []
        self._init_scanners()

    def _init_scanners(self):
        """初始化扫描器"""
        scanner_configs = self.config

        # Semgrep (通用)
        semgrep_config = scanner_configs.get("semgrep", {"enabled": True})
        if semgrep_config.get("enabled", True):
            self.scanners[ScanTool.SEMGREP] = SemgrepScanner(semgrep_config)

        # FindSecBugs (Java)
        findsecbugs_config = scanner_configs.get("findsecbugs", {"enabled": True})
        if findsecbugs_config.get("enabled", True):
            self.scanners[ScanTool.FINDSECBUGS] = FindSecBugsScanner(findsecbugs_config)

        # Bandit (Python)
        bandit_config = scanner_configs.get("bandit", {"enabled": True})
        if bandit_config.get("enabled", True):
            self.scanners[ScanTool.BANDIT] = BanditScanner(bandit_config)

        # JS Scanner (JavaScript/TypeScript)
        try:
            from .js_scanner import JSScanner
            js_config = scanner_configs.get("js_scanner", {"enabled": True})
            if js_config.get("enabled", True):
                self.scanners[ScanTool.JS_SCANNER] = JSScanner(js_config)
        except ImportError:
            logger.debug("JS Scanner not available")

        # Python Scanner (Python 规则正则扫描)
        try:
            from .python_scanner import PythonScanner
            py_config = scanner_configs.get("python_scanner", {"enabled": True})
            if py_config.get("enabled", True):
                self.scanners[ScanTool.PY_SCANNER] = PythonScanner(py_config)
        except ImportError:
            logger.debug("Python Scanner not available")

        # Go Scanner (Go 规则正则扫描 v2.3.0)
        try:
            from .go_scanner import GoScanner
            go_config = scanner_configs.get("go_scanner", {"enabled": True})
            if go_config.get("enabled", True):
                self.scanners[ScanTool.GO_SCANNER] = GoScanner(go_config)
        except ImportError:
            logger.debug("Go Scanner not available")

    async def scan(
        self,
        target_path: str,
        language: str = "auto",
        scanners: Optional[List[ScanTool]] = None,
        **kwargs
    ) -> List[ScanResult]:
        """
        扫描目标路径

        Args:
            target_path: 目标路径
            language: 语言
            scanners: 指定扫描器列表，None则自动选择

        Returns:
            List[ScanResult]: 聚合后的扫描结果
        """
        # 语言别名归一化（js -> javascript 等），必须在 auto 检测与选型之前。
        language = normalize_language(language)

        # v6.1: 每次扫描重置第三方库排除清单
        self._last_vendor_excludes = []

        # 自动检测语言
        if language == "auto":
            language = self._detect_language(target_path)

        # 选择扫描器
        if scanners is None:
            scanners = self._select_scanners(language)

        selected_tools = list(scanners)
        started_at = datetime.now(timezone.utc).isoformat()
        started_monotonic = time.monotonic()
        available_scanners: List[Tuple[ScanTool, Any]] = []
        failures: List[Dict[str, Any]] = []
        scanner_states: Dict[str, Dict[str, Any]] = {}
        requested_names = [getattr(tool, "value", str(tool)) for tool in selected_tools]
        available_names = [
            getattr(tool, "value", str(tool)) for tool in self.scanners
            if getattr(self.scanners[tool], "available", True) is not False
        ]

        for tool in selected_tools:
            scanner = self.scanners.get(tool)
            tool_name = getattr(tool, "value", str(tool))
            if scanner is None:
                failure = self._failure(tool, "SCANNER_UNAVAILABLE", "Scanner is not registered")
                failures.append(failure)
                scanner_states[tool_name] = self._scanner_state("failed", "SCANNER_UNAVAILABLE", [failure])
                continue
            if getattr(scanner, "available", True) is False:
                message = getattr(scanner, "unavailable_reason", None) or "Scanner tool is unavailable"
                failure = self._failure(tool, "TOOL_MISSING", message)
                failures.append(failure)
                scanner_states[tool_name] = self._scanner_state("failed", "TOOL_MISSING", [failure])
                continue
            # v6.2: 扫描前健康探活（第三轮复盘 P0-1/B）
            # 根因是 semgrep 在某些环境「进程启动即挂死」，任何扫描级超时都救不了。
            # 探活失败即 SKIP，并把原因写进覆盖率 sidecar，绝不阻塞主管线。
            healthy, reason = await self._probe_scanner(tool, scanner)
            if not healthy:
                failure = self._failure(tool, "TOOL_UNHEALTHY", reason)
                failures.append(failure)
                scanner_states[tool_name] = self._scanner_state(
                    "skipped", "TOOL_UNHEALTHY", [failure]
                )
                self._unavailable_messages.append(f"[SKIP] {tool_name}: {reason}")
                logger.warning(f"扫描器探活失败，跳过 {tool_name}: {reason}")
                continue
            available_scanners.append((tool, scanner))

        if not available_scanners:
            if not failures:
                failures.append(self._failure(None, "NO_SCANNER_AVAILABLE", "No scanners available for the target"))
            self.last_execution = self._new_execution_state(
                "no_scanners", "NO_SCANNER_AVAILABLE", failures, scanner_states,
                requested_scanners=requested_names,
                available_scanners=available_names,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc).isoformat(),
                duration_ms=round((time.monotonic() - started_monotonic) * 1000, 3),
            )
            logger.warning("No scanners available for the target")
            return []

        # v6.1: 先做第三方库分流，把"业务文件清单"显式传给扫描器（尤其 Semgrep）。
        # 第一轮复盘的 300s 固定超时根因就在这里：vendor_detector 只在 js_scanner
        # 内部消费，semgrep 仍对 jquery(285KB)+crypto-js(192KB) 跑全量 registry 规则。
        # 注意：实测 --exclude 对显式文件目标不生效，必须改为只传业务文件。
        business_targets, vendor_excludes = self._vendor_split(target_path)
        dispatch_kwargs = dict(kwargs)
        # 目标文件过多时命令行会长到不可用，此时退回目录扫描（仅注入排除项）
        if business_targets and len(business_targets) <= 300:
            dispatch_kwargs["target_files"] = business_targets
            logger.info(
                f"库分流传导：semgrep 只扫 {len(business_targets)} 个业务文件，"
                f"跳过 {len(vendor_excludes)} 个第三方库文件"
            )
        elif vendor_excludes:
            dispatch_kwargs["exclude_paths"] = vendor_excludes
            logger.info(f"库分流传导（排除模式）：排除 {len(vendor_excludes)} 个第三方库文件")

        tasks = [
            self._run_scanner_with_timeout(tool, scanner, target_path, language, dispatch_kwargs)
            for tool, scanner in available_scanners
        ]
        results_lists = await asyncio.gather(*tasks, return_exceptions=True)

        # 聚合结果，去重
        all_results = []
        seen = set()
        for (tool, scanner), results in zip(available_scanners, results_lists):
            state = deepcopy(getattr(scanner, "last_execution", {}))
            state.pop("_started_monotonic", None)
            if isinstance(results, Exception):
                code = getattr(results, "error_code", "SCANNER_EXCEPTION")
                if isinstance(results, asyncio.TimeoutError):
                    code = "TIMEOUT"
                elif isinstance(results, ScannerParseError):
                    code = "PARSE_ERROR"
                failure = self._failure(tool, code, str(results) or results.__class__.__name__)
                failures.append(failure)
                scanner_states[getattr(tool, "value", str(tool))] = self._scanner_state("failed", code, [failure], state)
                logger.error(f"Scanner failed: {results}")
                continue

            scanner_failures = state.get("failures") or []
            scanner_status = state.get("status") or "completed"
            scanner_error = state.get("error_code")
            if scanner_failures or scanner_status in {"failed", "incomplete"} or scanner_error:
                normalized_failures = [self._normalize_failure(tool, failure) for failure in scanner_failures]
                if not normalized_failures:
                    normalized_failures = [
                        self._failure(tool, scanner_error or "SCANNER_FAILED", "Scanner reported failure")
                    ]
                failures.extend(normalized_failures)
                scanner_states[getattr(tool, "value", str(tool))] = self._scanner_state(
                    scanner_status if scanner_status in {"failed", "incomplete"} else "failed",
                    scanner_error or normalized_failures[0]["error_code"],
                    normalized_failures,
                    state,
                )
                continue

            scanner_states[getattr(tool, "value", str(tool))] = self._scanner_state(
                "completed", None, [], state
            )
            for r in results:
                key = self._result_dedup_key(r)
                if key not in seen:
                    seen.add(key)
                    all_results.append(r)

        executed_names = [
            getattr(tool, "value", str(tool)) for tool, _ in available_scanners
        ]
        coverage = self.collect_coverage()
        if failures:
            status = "failed" if not all_results else "partial"
            self.last_execution = self._new_execution_state(
                status, failures[0]["error_code"], failures, scanner_states,
                requested_scanners=requested_names,
                available_scanners=available_names,
                executed_scanners=executed_names,
                result_count=len(all_results),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc).isoformat(),
                duration_ms=round((time.monotonic() - started_monotonic) * 1000, 3),
                legacy_status="incomplete" if status == "partial" else None,
                coverage=coverage,
            )
        else:
            self.last_execution = self._new_execution_state(
                "completed", None, [], scanner_states,
                requested_scanners=requested_names,
                available_scanners=available_names,
                executed_scanners=executed_names,
                result_count=len(all_results),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc).isoformat(),
                duration_ms=round((time.monotonic() - started_monotonic) * 1000, 3),
                coverage=coverage,
            )

        return all_results

    @staticmethod
    def _failure(tool: Optional[ScanTool], error_code: str, message: str) -> Dict[str, Any]:
        failure: Dict[str, Any] = {
            "error_code": error_code,
            "canonical_error_code": canonical_error_code(error_code),
            "message": message,
        }
        if tool is not None:
            failure["scanner"] = getattr(tool, "value", str(tool))
        return failure

    @staticmethod
    def _normalize_failure(tool: ScanTool, failure: Dict[str, Any]) -> Dict[str, Any]:
        normalized = dict(failure)
        normalized.setdefault("scanner", getattr(tool, "value", str(tool)))
        normalized.setdefault("error_code", "SCANNER_FAILED")
        normalized.setdefault(
            "canonical_error_code", canonical_error_code(normalized["error_code"])
        )
        normalized.setdefault("message", "Scanner failed")
        return normalized

    @staticmethod
    def _scanner_state(
        status: str,
        error_code: Optional[str],
        failures: List[Dict[str, Any]],
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        state = dict(details or {})
        state.update({
            "status": status,
            "error_code": error_code,
            "canonical_error_code": canonical_error_code(error_code),
            "failures": failures,
            "errors": failures,
        })
        return state

    @staticmethod
    def _new_execution_state(
        status: str,
        error_code: Optional[str],
        failures: List[Dict[str, Any]],
        scanner_states: Dict[str, Dict[str, Any]],
        *,
        requested_scanners: Optional[List[str]] = None,
        available_scanners: Optional[List[str]] = None,
        executed_scanners: Optional[List[str]] = None,
        result_count: int = 0,
        started_at: Optional[str] = None,
        completed_at: Optional[str] = None,
        duration_ms: Optional[float] = None,
        legacy_status: Optional[str] = None,
        coverage: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """创建 JSON 可序列化的执行状态并兼容旧字段。"""
        state = {
            "status": status,
            "error_code": error_code,
            "canonical_error_code": canonical_error_code(error_code),
            "failures": failures,
            "errors": failures,
            "scanner_states": scanner_states,
            "requested_scanners": requested_scanners or [],
            "available_scanners": available_scanners or [],
            "executed_scanners": executed_scanners or [],
            "result_count": result_count,
            "started_at": started_at,
            "completed_at": completed_at,
            "duration_ms": duration_ms,
        }
        if coverage is not None:
            state["coverage"] = coverage
        if legacy_status is not None:
            state["legacy_status"] = legacy_status
        return state

    def collect_coverage(self) -> Dict[str, Any]:
        """聚合各扫描器上报的覆盖率/免责信息（v6.0）。

        用于「0 命中免责块」：即使零发现，也要明确声明未覆盖面与
        人工不可省略项，避免把「扫过」误读成「安全」。
        """
        merged: Dict[str, Any] = {
            "findings": 0,
            "unique_locations": 0,
            "business_files": 0,
            "vendor_files": 0,
            # v6.2: HTML 容器与压缩产物计数（第三轮复盘关注的覆盖面）
            "html_files": 0,
            "minified_files": 0,
            "skipped_files": [],
            "vendor_libraries": [],
            "vendor_excluded_files": list(self._last_vendor_excludes),
            "uncovered": [],
            "disclaimers": [],
        }
        for scanner in self.scanners.values():
            cov = getattr(scanner, "last_coverage", None)
            if not isinstance(cov, dict) or not cov:
                continue
            merged["findings"] += int(cov.get("findings", 0) or 0)
            merged["unique_locations"] += int(
                cov.get("unique_locations", cov.get("findings", 0)) or 0
            )
            merged["business_files"] += int(cov.get("business_files", 0) or 0)
            merged["vendor_files"] += int(cov.get("vendor_files", 0) or 0)
            merged["html_files"] += int(cov.get("html_files", 0) or 0)
            merged["minified_files"] += int(cov.get("minified_files", 0) or 0)
            merged["skipped_files"].extend(cov.get("skipped_files", []) or [])
            merged["vendor_libraries"].extend(cov.get("vendor_libraries", []) or [])
            merged["uncovered"].extend(cov.get("uncovered", []) or [])
            merged["disclaimers"].extend(cov.get("disclaimers", []) or [])
        merged["uncovered"] = list(dict.fromkeys(merged["uncovered"]))
        merged["disclaimers"] = list(dict.fromkeys(merged["disclaimers"]))
        return merged

    @staticmethod
    def _result_dedup_key(result: ScanResult) -> str:
        """Keep distinct static locations in a minified bundle from being collapsed."""
        metadata = result.metadata or {}
        preprocess_location = metadata.get("original_offset_hint") or {}
        original_offset = preprocess_location.get("original_start")
        beautified_line = metadata.get("beautified_line")
        if original_offset is not None or beautified_line is not None:
            return (
                f"{result.file}:{result.rule_id}:"
                f"offset={original_offset}:formatted={beautified_line}"
            )
        return f"{result.file}:{result.line}:{result.rule_id}"

    def _detect_language(self, target_path: str) -> str:
        """自动检测项目或单个源文件的语言。"""
        import os

        # 单文件扫描不能通过 os.walk() 统计扩展名，先直接识别文件类型。
        if os.path.isfile(target_path):
            extension = os.path.splitext(target_path)[1].lower()
            if extension in {".js", ".jsx", ".mjs", ".cjs"}:
                return "javascript"
            if extension in {".ts", ".tsx"}:
                return "typescript"
            if extension == ".py":
                return "python"
            if extension == ".java":
                return "java"
            if extension == ".go":
                return "go"

        # 检查构建文件
        if os.path.exists(os.path.join(target_path, "pom.xml")):
            return "java"
        if os.path.exists(os.path.join(target_path, "build.gradle")):
            return "java"
        if os.path.exists(os.path.join(target_path, "build.gradle.kts")):
            return "java"
        if os.path.exists(os.path.join(target_path, "requirements.txt")):
            return "python"
        if os.path.exists(os.path.join(target_path, "setup.py")):
            return "python"
        if os.path.exists(os.path.join(target_path, "pyproject.toml")):
            return "python"
        if os.path.exists(os.path.join(target_path, "go.mod")):
            return "go"
        if os.path.exists(os.path.join(target_path, "package.json")):
            return "javascript"
        if os.path.exists(os.path.join(target_path, "tsconfig.json")):
            return "typescript"

        # 按文件扩展名统计
        ext_count = {}
        for root, _, files in os.walk(target_path):
            for f in files:
                ext = os.path.splitext(f)[1].lower()
                ext_count[ext] = ext_count.get(ext, 0) + 1

        # JavaScript/TypeScript 检测
        js_count = sum(ext_count.get(ext, 0) for ext in JS_EXTENSIONS)
        if js_count > 0 and js_count >= ext_count.get(".java", 0):
            if ext_count.get(".ts", 0) > 0 or ext_count.get(".tsx", 0) > 0:
                return "typescript"
            return "javascript"

        java_count = ext_count.get(".java", 0)
        py_count = ext_count.get(".py", 0)

        # A1-Fix: 反编译 Java 代码目录检测（无 pom.xml 但有大量 .java 文件）
        if java_count >= 3 and java_count >= py_count:
            return "java"
        if java_count > py_count:
            return "java"
        if py_count > 0:
            return "python"
        if ext_count.get(".go", 0) > 0:
            return "go"

        # A1-Fix: 默认回退时优先 Java（反编译代码最常见的目标语言）
        if java_count > 0:
            return "java"

        return "java"  # 默认 Java

    def _vendor_exclude_paths(self, target_path: str) -> List[str]:
        """计算第三方库文件路径（v6.1）。保留旧名以兼容既有调用。"""
        _, vendor = self._vendor_split(target_path)
        return vendor

    def _vendor_split(self, target_path: str) -> Tuple[List[str], List[str]]:
        """把目标目录的 JS/TS 文件拆成 (业务文件, 第三方库文件)（v6.1）。

        仅做文件头启发式判定，且跳过 node_modules/.git 等目录，避免为了
        分流反而引入大开销。判定失败时返回空列表（不影响扫描）。
        """
        import os

        try:
            from .vendor_detector import split_files
        except ImportError:  # pragma: no cover - 防御性
            return [], []

        path = Path(target_path)
        if not path.exists():
            return [], []

        skip_dirs = {"node_modules", ".git", "dist", "build", ".next", ".nuxt", "coverage", ".venv"}
        files: List[Path] = []
        max_files = 2000

        if path.is_file():
            if path.suffix.lower() in JS_EXTENSIONS:
                files.append(path)
        else:
            for root, dirs, names in os.walk(path):
                dirs[:] = [d for d in dirs if d not in skip_dirs]
                for name in names:
                    if Path(name).suffix.lower() in JS_EXTENSIONS:
                        files.append(Path(root) / name)
                if len(files) >= max_files:
                    break

        if not files:
            return [], []
        try:
            business, vendors = split_files(files)
        except Exception as exc:  # pragma: no cover - 防御性
            logger.warning(f"库分流失败，跳过分流: {exc}")
            return [], []
        business_paths = [str(p) for p in business]
        vendor_paths = [v.path for v in vendors if getattr(v, "path", None)]
        self._last_vendor_excludes = vendor_paths
        return business_paths, vendor_paths

    async def _probe_scanner(self, tool: ScanTool, scanner: Any) -> Tuple[bool, str]:
        """扫描前健康探活（v6.2，第三轮复盘 P0-1）。

        约定：扫描器若实现 ``probe()``，返回 ``(ok, reason)``；未实现的视为健康。
        专门对付"进程启动即挂"类故障——任何扫描级 timeout 都救不了起不来的二进制。
        """
        probe = getattr(scanner, "probe", None)
        if not callable(probe):
            return True, ""
        name = getattr(tool, "value", str(tool))
        try:
            ok, reason = await asyncio.wait_for(
                probe(), timeout=self.health_probe_timeout
            )
            if ok:
                return True, ""
            return False, str(reason or f"{name} 健康探活失败")
        except asyncio.TimeoutError:
            return False, (
                f"健康探活超时（>{self.health_probe_timeout:.0f}s），疑似进程启动层挂死"
            )
        except Exception as exc:  # noqa: BLE001 - 探活失败不应影响主流程
            return False, f"健康探活异常: {exc}"

    async def _run_scanner_with_timeout(
        self,
        tool: ScanTool,
        scanner: Any,
        target_path: str,
        language: str,
        kwargs: Dict[str, Any],
    ):
        """带看门狗地运行单个扫描器（v6.2）。

        「扫描器损失 ≠ 扫描失败」：超时只损失该扫描器，其余结果照常返回。
        """
        name = getattr(tool, "value", str(tool))
        try:
            return await asyncio.wait_for(
                scanner.scan(target_path, language=language, **kwargs),
                timeout=self.scanner_timeout,
            )
        except asyncio.TimeoutError as exc:
            message = (
                f"超过管理器上限 {self.scanner_timeout:.0f}s，已终止该扫描器；"
                f"其余扫描器结果照常返回"
            )
            self._unavailable_messages.append(f"[SKIP] {name}: {message}")
            logger.error(f"扫描器 {name} {message}")
            # 返回异常对象而非抛出：交给 gather(return_exceptions=True) 统一处理，
            # 保证其余扫描器结果照常聚合（"扫描器损失 ≠ 扫描失败"）。
            return asyncio.TimeoutError(f"{name}: {message}")

    def _select_scanners(self, language: str) -> List[ScanTool]:
        """根据语言选择扫描器

        v2.3.0 更新：
        - go: Semgrep + GoScanner (自定义规则引擎)
        - 所有已注册扫描仪语言均自动匹配对应规则库，无需手动指定
        """
        if language == "java":
            return [ScanTool.SEMGREP, ScanTool.FINDSECBUGS]
        elif language == "python":
            tools = [ScanTool.SEMGREP, ScanTool.BANDIT]
            if ScanTool.PY_SCANNER in self.scanners:
                tools.append(ScanTool.PY_SCANNER)
            return tools
        elif language in ("javascript", "typescript"):
            tools = [ScanTool.SEMGREP]
            if ScanTool.JS_SCANNER in self.scanners:
                tools.append(ScanTool.JS_SCANNER)
            return tools
        elif language == "go":
            tools = [ScanTool.SEMGREP]
            if ScanTool.GO_SCANNER in self.scanners:
                tools.append(ScanTool.GO_SCANNER)
            return tools
        else:
            return [ScanTool.SEMGREP]

    def get_available_scanners(self) -> List[str]:
        """获取已配置且可执行的扫描器列表。"""
        return [
            tool.value
            for tool, scanner in self.scanners.items()
            if getattr(scanner, "available", True)
        ]

    def get_unavailable_scanner_messages(self) -> List[str]:
        """返回已配置但未启用的扫描器提示，供 CLI 在扫描后集中展示。

        v6.2: 追加本次扫描中因探活失败/超时被跳过（[SKIP]）的扫描器说明，
        让「扫描器损失」对用户可见。
        """
        base = [
            scanner.unavailable_reason
            for scanner in self.scanners.values()
            if getattr(scanner, "available", True) is False
            and getattr(scanner, "unavailable_reason", None)
        ]
        return list(dict.fromkeys(base + list(self._unavailable_messages)))

    def get_runtime_warnings(self) -> List[str]:
        """返回扫描过程中产生的可操作提示，例如压缩代码预处理状态。"""
        warnings: List[str] = []
        for scanner in self.scanners.values():
            getter = getattr(scanner, "get_preprocess_warnings", None)
            if getter:
                warnings.extend(getter())
        return list(dict.fromkeys(warnings))
