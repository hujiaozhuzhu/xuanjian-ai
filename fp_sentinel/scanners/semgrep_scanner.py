"""
Semgrep 扫描器

支持 Java 和 Python 的 Semgrep 扫描集成
"""

import asyncio
import json
import logging
import os
import shutil
import time
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from . import BaseScanner
from .base import ScannerParseError
from ..models import ScanResult, ScanTool, Severity


logger = logging.getLogger(__name__)

# v6.2: 健康探活上限（秒）。对付"semgrep 进程启动即挂死"，
# 超时即判定不健康，由管理器 SKIP，不阻塞主管线。
HEALTH_PROBE_TIMEOUT_S = 8

# Severity 映射
SEMGREP_SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}

# Java 安全规则集 (v3.0: 移除无效的 p/owasp-java 避免 404 错误)
JAVA_SECURITY_RULESETS = [
    "p/java",
    "p/security-audit",
    "p/secrets",
    "p/owasp-top-ten",
]

# Python 安全规则集
PYTHON_SECURITY_RULESETS = [
    "p/python",
    "p/owasp-python",
    "p/security-audit",
    "p/bandit",
]

# JavaScript/TypeScript 安全规则集
JAVASCRIPT_SECURITY_RULESETS = [
    "p/javascript",
    "p/typescript",
    "p/owasp-top-ten",
    "p/security-audit",
]

# Go 安全规则集 (v2.3.0)
GO_SECURITY_RULESETS = [
    "p/golang",
    "p/owasp-top-ten",
    "p/security-audit",
    "p/secrets",
    "p/r2c-security-audit",
    "p/command-injection",
    "p/insecure-transport",
    "p/sql-injection",
]

# PHP 安全规则集 (v2.5.1)
PHP_SECURITY_RULESETS = [
    "p/php",
    "p/security-audit",
    "p/secrets",
]


def _builtin_rule_path(filename: str) -> Optional[str]:
    """Resolve a bundled Semgrep YAML rule file shipped with fp-sentinel."""
    rules_dir = Path(__file__).resolve().parent.parent / "rules" / "semgrep"
    candidate = rules_dir / filename
    return str(candidate) if candidate.is_file() else None


# P1-Fix: 反序列化专项 Semgrep 规则（Python pickle + PHP Phar 触发点）
DESER_RULE_FILES = (
    _builtin_rule_path("python-deserialization-rules.yaml"),
    _builtin_rule_path("php-phar-deserialization-rules.yaml"),
)

# v3.0: Java 反序列化全谱系规则 (ObjectInputStream / Fastjson / Jackson / Shiro)
JAVA_DESER_RULE_FILE = _builtin_rule_path("java-deserialization-rules.yaml")

# v3.0: PHP POP链 + Phar + unserialize + XSS 增强规则
PHP_POP_DESER_RULE_FILE = _builtin_rule_path("php-pop-deser-rules.yaml")


class SemgrepScanner(BaseScanner):
    """Semgrep 扫描器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        super().__init__(config)
        self.timeout = self.config.get("timeout", 300)
        self.max_memory = self.config.get("max_memory", 512)
        self.jobs = self.config.get("jobs", 2)
        # v6.1: 单规则超时（秒）与大文件上限，避免个别巨型库文件拖垮全量扫描
        self.rule_timeout = self.config.get("rule_timeout", 10)
        self.max_target_bytes = self.config.get("max_target_bytes", 1_000_000)
        self.available = shutil.which("semgrep") is not None
        self.unavailable_reason: Optional[str] = None
        if not self.available:
            self.unavailable_reason = "Semgrep 未安装；高级规则未启用。安装命令: pip install fp-sentinel[scanners]"
            logger.warning(self.unavailable_reason)

    def get_tool_type(self) -> ScanTool:
        return ScanTool.SEMGREP

    async def scan(
        self,
        target_path: str,
        language: Optional[str] = None,
        rulesets: Optional[List[str]] = None,
        config_files: Optional[List[str]] = None,
        exclude_paths: Optional[List[str]] = None,
        target_files: Optional[List[str]] = None,
        **kwargs
    ) -> List[ScanResult]:
        """
        使用 Semgrep 扫描目标路径

        Args:
            target_path: 目标路径
            language: 语言(java/python/go)
            rulesets: 规则集列表
            config_files: 自定义规则文件列表
            exclude_paths: 需排除的路径（注入 semgrep --exclude）
            target_files: 显式目标文件清单（v6.1：管理器传入的"业务文件"清单，
                用于跳过 jquery/crypto-js 等第三方库；实测 --exclude 对显式
                文件目标不生效，故改为直接只传业务文件）

        Returns:
            List[ScanResult]: 扫描结果
        """
        self._execution_started()
        if not self.available:
            message = self.unavailable_reason or "Semgrep is not installed"
            self._execution_failed("TOOL_MISSING", message)
            logger.warning(message)
            return []

        cmd = self._build_command(
            target_path, language, rulesets, config_files, exclude_paths, target_files
        )

        proc = None
        self._proc_started = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self.timeout
            )

            if proc.returncode not in (0, 1):
                message = stderr.decode(errors="replace") or f"Semgrep exited with code {proc.returncode}"
                self._execution_failed("NON_ZERO_EXIT", message)
                logger.warning(message)
                return []

            try:
                results = self._parse_output(stdout.decode(errors="replace"))
            except ScannerParseError as exc:
                self._execution_failed(exc.error_code, str(exc))
                return []
            self._execution_completed(len(results))
            return results

        except asyncio.CancelledError:
            # v6.2: 管理器看门狗取消任务时，必须回收子进程，否则留下僵死 semgrep
            await self._terminate(proc)
            self._execution_failed("CANCELLED", "被管理器看门狗取消")
            raise
        except FileNotFoundError:
            self.available = False
            self.unavailable_reason = "Semgrep 未安装；高级规则未启用。安装命令: pip install fp-sentinel[scanners]"
            self._execution_failed("TOOL_MISSING", self.unavailable_reason)
            logger.warning(self.unavailable_reason)
            return []
        except asyncio.TimeoutError:
            await self._terminate(proc)
            message = (
                f"Semgrep scan timed out after {self.timeout}s"
                f"（已排除 {len(exclude_paths or [])} 个第三方库文件、"
                f"目标 {len(target_files or [])} 个业务文件；"
                f"如仍超时请调低 --timeout/--max-target-bytes 或只扫业务子目录）"
            )
            self._execution_failed("TIMEOUT", message)
            logger.error(message)
            return []
        except Exception as e:
            await self._terminate(proc)
            self._execution_failed("SCANNER_EXCEPTION", str(e))
            logger.error(f"Semgrep scan failed: {e}")
            return []
        finally:
            self._record_process(proc)

    async def probe(self) -> Tuple[bool, str]:
        """扫描前健康探活：``semgrep --version`` 必须能返回（v6.2）。

        第三轮复测根因：某些环境下 semgrep 进程启动即挂死（--version 60s 不返回），
        扫描级 --timeout、target_files 优化都救不了一个起不来的二进制。
        探活失败由管理器 SKIP 该扫描器，不阻塞主管线。
        """
        if shutil.which("semgrep") is None:
            return False, "semgrep 未安装"
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "semgrep", "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _stderr = await asyncio.wait_for(
                proc.communicate(), timeout=HEALTH_PROBE_TIMEOUT_S
            )
            if proc.returncode == 0:
                version = stdout.decode(errors="replace").strip().splitlines()
                return True, (version[0] if version else "")
            return False, f"semgrep --version 退出码 {proc.returncode}"
        except asyncio.TimeoutError:
            await self._terminate(proc)
            return False, (
                f"semgrep --version 超过 {HEALTH_PROBE_TIMEOUT_S}s 未返回（疑似进程启动层挂死）"
            )
        except Exception as exc:  # noqa: BLE001 - 探活失败不抛给上层
            await self._terminate(proc)
            return False, f"semgrep 探活异常: {exc}"

    @staticmethod
    async def _terminate(proc) -> None:
        """尽力回收子进程（v6.2）。忽略一切回收异常，避免拖垮调用方。"""
        if proc is None:
            return
        try:
            if proc.returncode is None:
                proc.kill()
            await asyncio.wait_for(proc.wait(), timeout=5)
        except Exception:  # pragma: no cover - 防御性
            pass

    def _record_process(self, proc) -> None:
        """把子进程 PID/退出码/耗时写进 last_execution（v6.2，供 sidecar 留痕）。"""
        try:
            if not isinstance(self.last_execution, dict):
                return
            info = dict(self.last_execution.get("process") or {})
            if proc is not None:
                info["pid"] = getattr(proc, "pid", None)
                info["returncode"] = getattr(proc, "returncode", None)
            info["wall_ms"] = round(
                (time.monotonic() - getattr(self, "_proc_started", time.monotonic())) * 1000, 1
            )
            self.last_execution["process"] = info
        except Exception:  # pragma: no cover - 防御性
            pass

    def _validate_rulesets(self, rulesets: List[str]) -> List[str]:
        """v3.0: 过滤无效的 Semgrep registry 规则集，避免因单个规则集 404 导致整个扫描失败"""
        import subprocess
        valid = []
        for rs in rulesets:
            if rs.startswith("p/"):
                # registry 规则集：尝试探测是否可用
                try:
                    r = subprocess.run(
                        ["semgrep", "check", "--config", rs, "--dryrun", "--quiet"],
                        capture_output=True, timeout=15,
                    )
                    if r.returncode == 0:
                        valid.append(rs)
                    else:
                        logger.warning(f"Semgrep ruleset {rs} unavailable (HTTP {r.returncode}), skipping")
                except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
                    logger.warning(f"Semgrep ruleset {rs} check failed, skipping")
            else:
                valid.append(rs)
        return valid or rulesets  # 如果全部无效，回退到原始列表

    def _build_command(
        self,
        target_path: str,
        language: Optional[str],
        rulesets: Optional[List[str]],
        config_files: Optional[List[str]],
        exclude_paths: Optional[List[str]] = None,
        target_files: Optional[List[str]] = None,
    ) -> List[str]:
        """构建 Semgrep 命令

        v2.5.1 P0-Fix: 修复 --config 与 --lang 参数冲突。
        Semgrep 不允许 --config 和 --lang 同时出现：当指定 --config 时，
        Semgrep 从规则声明中推断语言；--lang 仅在不提供任何 --config 的
        纯语言过滤模式下使用。重构逻辑确保二者互斥。
        """
        cmd = ["semgrep", "scan", "--json", "--quiet"]

        # v3.0: 单文件扫描需要 --no-git-ignore
        cmd.append("--no-git-ignore")

        # 设置并行数
        cmd.extend(["--jobs", str(self.jobs)])

        # 收集所有 --config 条目
        config_entries: List[str] = []

        if config_files:
            config_entries.extend(config_files)
        elif rulesets:
            config_entries.extend(rulesets)
        else:
            # 使用默认规则集 (v2.3.0 新增 Go 规则集路由; v2.5.1 新增 PHP)
            default_rulesets = {
                "java": JAVA_SECURITY_RULESETS,
                "javascript": JAVASCRIPT_SECURITY_RULESETS,
                "typescript": JAVASCRIPT_SECURITY_RULESETS,
                "go": GO_SECURITY_RULESETS,
                "php": PHP_SECURITY_RULESETS,
            }.get(language, PYTHON_SECURITY_RULESETS)
            config_entries.extend(default_rulesets)

        # v2.5.1 P0-Fix: 按语言过滤反序列化专项规则，避免规则与语言不匹配
        for builtin_rule in DESER_RULE_FILES:
            if not builtin_rule:
                continue
            # 仅追加与当前语言匹配的反序列化规则
            if language == "python" and "python-deserialization" in builtin_rule:
                config_entries.append(builtin_rule)
            elif language == "php" and "php-phar-deserialization" in builtin_rule:
                config_entries.append(builtin_rule)
            elif language in (None, "auto"):
                # auto 模式保留全部（向后兼容）
                config_entries.append(builtin_rule)

        # v3.0: Java 反序列化全谱系规则（ObjectInputStream/Fastjson/Jackson/Shiro）
        if JAVA_DESER_RULE_FILE and language in ("java", None, "auto"):
            config_entries.append(JAVA_DESER_RULE_FILE)

        # v3.0: PHP POP链 + Phar + unserialize + XSS 增强规则
        if PHP_POP_DESER_RULE_FILE and language in ("php", None, "auto"):
            config_entries.append(PHP_POP_DESER_RULE_FILE)

        # 添加 --config 参数
        for entry in config_entries:
            cmd.extend(["--config", entry])

        # v2.5.1 P0-Fix: 仅在没有 --config 时才使用 --lang
        # Semgrep CLI 不支持同时传入 --config 和 --lang
        if not config_entries and language and language != "auto":
            cmd.extend(["--lang", language])

        # 忽略路径（配置 + v6.1 管理器传入的第三方库文件清单）
        ignore_paths = list(self.config.get("ignore_paths", []) or [])
        for p in exclude_paths or []:
            if p not in ignore_paths:
                ignore_paths.append(p)
        for p in ignore_paths:
            cmd.extend(["--exclude", p])

        # v6.1: 单规则超时与大文件上限，保证"慢规则不拖垮全局"
        if self.rule_timeout and self.rule_timeout > 0:
            cmd.extend(["--timeout", str(int(self.rule_timeout))])
        if self.max_target_bytes and self.max_target_bytes > 0:
            cmd.extend(["--max-target-bytes", str(int(self.max_target_bytes))])

        # v6.1: 只扫业务文件（第三方库已由 SCA 覆盖）。
        # 实测 semgrep 的 --exclude 对"显式文件目标"不生效，必须改为显式传业务清单。
        if target_files:
            cmd.extend(target_files)
        else:
            cmd.append(target_path)
        return cmd

    def _parse_output(self, output: str) -> List[ScanResult]:
        """解析 Semgrep JSON 输出"""
        results = []

        try:
            data = json.loads(output)
        except json.JSONDecodeError as exc:
            logger.error("Failed to parse Semgrep JSON output")
            raise ScannerParseError("Failed to parse Semgrep JSON output") from exc

        for item in data.get("results", []):
            try:
                severity_str = item.get("extra", {}).get("severity", "WARNING")
                severity = SEMGREP_SEVERITY_MAP.get(severity_str, Severity.MEDIUM)

                # 提取 CWE
                metadata = item.get("extra", {}).get("metadata", {})
                cwe = None
                if "cwe" in metadata:
                    cwe_list = metadata["cwe"]
                    if isinstance(cwe_list, list) and cwe_list:
                        cwe = cwe_list[0] if isinstance(cwe_list[0], str) else cwe_list[0].get("id")
                    elif isinstance(cwe_list, str):
                        cwe = cwe_list

                # 提取 OWASP
                owasp = None
                if "owasp" in metadata:
                    owasp_list = metadata["owasp"]
                    if isinstance(owasp_list, list) and owasp_list:
                        owasp = owasp_list[0]

                result = ScanResult(
                    id=self._generate_id(
                        "semgrep",
                        item.get("check_id", "unknown"),
                        item.get("path", ""),
                        item.get("start", {}).get("line", 0),
                    ),
                    tool=ScanTool.SEMGREP,
                    rule_id=item.get("check_id", "unknown"),
                    file=item.get("path", ""),
                    line=item.get("start", {}).get("line", 0),
                    column=item.get("start", {}).get("col"),
                    end_line=item.get("end", {}).get("line"),
                    code=item.get("extra", {}).get("lines", ""),
                    severity=severity,
                    message=item.get("extra", {}).get("message", ""),
                    cwe=cwe,
                    owasp=owasp,
                    metadata=metadata,
                )
                results.append(result)
            except Exception as e:
                logger.warning(f"Failed to parse Semgrep result: {e}")

        return results
