"""xuanjian.engines.static.engine — multi-language SAST adapter.

This engine is a thin adapter. It ALWAYS runs the builtin regex scanner
(:mod:`xuanjian.engines.static.builtin_rules`) — which has zero external
dependencies — and then, if ``semgrep`` is discoverable on PATH, runs the
language-specific Semgrep rule packs under ``rules/`` and merges the results.

Design contract (per :class:`xuanjian.core.contracts.Engine`):
- ``is_available()`` is always True — the builtin scanner has no deps.
- ``run`` never raises; semgrep subprocess failures degrade to a single
  MANUAL_REQUIRED finding describing the skip.
- Honest labels: builtin matches → SIMULATED; semgrep matches → SIMULATED
  (still not executed); verified_local is reserved for downstream verifiers.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Iterable
from pathlib import Path

from xuanjian.core.contracts import (
    Confidence,
    Engine,
    Finding,
    Progress,
    ScanContext,
    Severity,
    Target,
    TargetKind,
)
from xuanjian.engines.static.builtin_rules import (
    scan_file,
    scan_tree,
)

_RULES_DIR = Path(__file__).parent / "rules"
_SEMGREP_TIMEOUT = 180  # seconds; bounded per invocation
_SEMGREP_RETRIES = 2
_SEMGREP_BACKOFF = 2.0  # multiplier


class StaticEngine(Engine):
    """Multi-language static analysis (SAST) engine.

    Capabilities: ``sast``, ``weak-crypto``, ``hardcoded``, plus per-language
    tags (``java`` / ``python`` / ``javascript`` / ``go``).
    """

    name = "static"

    def capabilities(self) -> list[str]:
        return ["sast", "weak-crypto", "hardcoded", "java", "python", "javascript", "go"]

    def is_available(self) -> bool:
        """Always True — the builtin scanner needs no external tools."""
        return True

    # -- main entry ---------------------------------------------------------

    def run(self, ctx: ScanContext, emit) -> Iterable[Finding]:
        """Scan every source target; emit progress; yield findings."""
        emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="start",
                      message="static engine starting"))
        source_targets = [t for t in ctx.targets if t.kind == TargetKind.SOURCE]
        if not source_targets:
            emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="done",
                          message="no SOURCE targets; nothing to scan"))
            return

        all_findings: list[Finding] = []
        for idx, target in enumerate(source_targets, start=1):
            emit(Progress(
                scan_id=ctx.scan_id, engine=self.name, phase="running",
                current=idx, total=len(source_targets),
                message=f"builtin scan {target.path or target.url}",
            ))
            all_findings.extend(self._scan_target_builtin(target))

        # semgrep augmentation (optional, graceful)
        semgrep_findings, semgrep_skip = self._run_semgrep_safe(source_targets, ctx)
        all_findings.extend(semgrep_findings)
        if semgrep_skip is not None:
            all_findings.append(semgrep_skip)

        emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="done",
                      current=len(source_targets), total=len(source_targets),
                      message=f"static engine done: {len(all_findings)} findings"))
        yield from all_findings

    # -- builtin ------------------------------------------------------------

    def _scan_target_builtin(self, target: Target) -> list[Finding]:
        path = target.path
        if not path:
            return []
        p = Path(path)
        if not p.exists():
            return []
        if p.is_dir():
            return scan_tree(p, engine_name=self.name)
        return scan_file(p, engine_name=self.name)

    # -- semgrep ------------------------------------------------------------

    def _semgrep_binary(self) -> str | None:
        return shutil.which("semgrep")

    def _run_semgrep_safe(
        self, targets: list[Target], ctx: ScanContext,
    ) -> tuple[list[Finding], Finding | None]:
        """Run semgrep if available; never raise.

        Returns (semgrep_findings, optional skip_finding). The skip finding is
        MANUAL_REQUIRED and describes why semgrep did not run (missing binary,
        no rules for the target languages, subprocess failure / timeout).
        """
        bin_path = self._semgrep_binary()
        if bin_path is None:
            return [], self._semgrep_skip_finding(
                ctx, "semgrep binary not found on PATH — builtin-only results",
            )

        # Determine which rule packs to use based on target file extensions.
        rule_packs = self._select_rule_packs(targets)
        if not rule_packs:
            return [], self._semgrep_skip_finding(
                ctx, "no semgrep rule packs matched target languages",
            )

        findings: list[Finding] = []
        for pack in rule_packs:
            for target in targets:
                if not target.path:
                    continue
                target_path = Path(target.path)
                if not target_path.exists():
                    continue
                result = self._invoke_semgrep(bin_path, pack, target_path, ctx)
                if isinstance(result, list):
                    findings.extend(result)
                else:
                    # Subprocess failed for this pack+target — record skip, continue.
                    return [], self._semgrep_skip_finding(
                        ctx, result,
                    )
        return findings, None

    def _semgrep_skip_finding(self, ctx: ScanContext, reason: str) -> Finding:
        return Finding(
            id=f"static.semgrep.skip:{ctx.scan_id}",
            engine=self.name,
            rule_id="static.semgrep.skip",
            title="Semgrep augmentation skipped",
            severity=Severity.INFO,
            confidence=Confidence.MANUAL_REQUIRED,
            description=f"Semgrep did not run: {reason}. Builtin regex results remain.",
            remediation="Install semgrep (`pip install semgrep`) and re-run for deeper SAST.",
            tags=["semgrep", "skipped"],
        )

    def _select_rule_packs(self, targets: list[Target]) -> list[Path]:
        """Pick which yml rule packs apply based on file extensions present."""
        from xuanjian.engines.static.builtin_rules import language_for

        langs: set[str] = set()
        for t in targets:
            p = Path(t.path or "")
            if p.is_dir():
                for child in p.rglob("*"):
                    if child.is_file():
                        lang = language_for(child)
                        if lang:
                            langs.add(lang)
            elif p.is_file():
                lang = language_for(p)
                if lang:
                    langs.add(lang)
        packs: list[Path] = []
        for lang in sorted(langs):
            pack = _RULES_DIR / f"{lang}.yml"
            if pack.exists():
                packs.append(pack)
        return packs

    def _invoke_semgrep(
        self, bin_path: str, rules_pack: Path, target_path: Path, ctx: ScanContext,
    ) -> list[Finding] | str:
        """Run one semgrep invocation; returns findings or an error string."""
        cmd = [
            bin_path, "scan",
            "--config", str(rules_pack),
            "--json",
            "--quiet",
            "--no-rewrite-rule-ids",
            "--disable-version-check",
            str(target_path),
        ]
        last_err = ""
        for attempt in range(_SEMGREP_RETRIES + 1):
            try:
                proc = subprocess.run(  # noqa: S603 — argv list, no shell
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=_SEMGREP_TIMEOUT,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                last_err = f"semgrep timeout after {_SEMGREP_TIMEOUT}s (attempt {attempt + 1})"
                continue
            except OSError as exc:
                last_err = f"semgrep OSError: {exc}"
                continue
            if proc.returncode != 0:
                last_err = f"semgrep exit {proc.returncode}: {proc.stderr[:200]}"
                continue
            return self._parse_semgrep_json(proc.stdout, ctx)
        return last_err

    def _parse_semgrep_json(self, stdout: str, ctx: ScanContext) -> list[Finding]:
        """Parse semgrep JSON output into Findings (SIMULATED)."""
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        results = data.get("results", [])
        out: list[Finding] = []
        for r in results:
            try:
                sev = _semgrep_severity(r.get("extra", {}).get("severity", "INFO"))
                rule_id = r.get("check_id", "semgrep.unknown")
                path = r.get("path", "")
                line = int(r.get("start", {}).get("line", 0)) or None
                end_line = int(r.get("end", {}).get("line", line or 0)) or None
                snippet = (r.get("extra", {}).get("lines") or "").strip()
                message = r.get("extra", {}).get("message", "")
                cwe = _first_cwe(r.get("extra", {}).get("metadata", {}))
                out.append(Finding(
                    id=f"static.semgrep:{rule_id}:{path}:{line}",
                    engine=self.name,
                    rule_id=str(rule_id),
                    title=str(message or rule_id)[:200],
                    severity=sev,
                    confidence=Confidence.SIMULATED,
                    target=Path(path).name if path else None,
                    file=str(path) or None,
                    line=line,
                    end_line=end_line,
                    snippet=str(snippet)[:300] or None,
                    description=f"semgrep rule `{rule_id}` matched.",
                    evidence=[f"line {line}: {snippet}"] if snippet else [],
                    cwe=cwe,
                    remediation=str(r.get("extra", {}).get("fix", "")) or "",
                    tags=["semgrep"],
                ))
            except (TypeError, ValueError):
                continue
        return out


def _semgrep_severity(level: str) -> Severity:
    level = (level or "").upper()
    if level == "ERROR":
        return Severity.HIGH
    if level == "WARNING":
        return Severity.MEDIUM
    return Severity.INFO


def _first_cwe(metadata: dict) -> str | None:
    cwe = metadata.get("cwe") or metadata.get("cwe_id")
    if isinstance(cwe, list) and cwe:
        return str(cwe[0])
    if isinstance(cwe, str):
        return cwe
    return None


__all__ = ["StaticEngine"]
