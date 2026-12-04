"""xuanjian.engines.dynamic.engine — DAST adapter with builtin header checks.

URL targets. If ``nuclei`` is on PATH, run a templated nuclei scan and parse
JSON output. The builtin HTTP security-header check (via ``httpx``) is always
available — it needs no external binary beyond the httpx Python library which
is a core dependency of the project.

Capability tags: ``dast``, ``headers``.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Iterable

import httpx

from xuanjian.core.contracts import (
    Confidence,
    Engine,
    Finding,
    Progress,
    ScanContext,
    Severity,
    TargetKind,
)

_NUCLEI_TIMEOUT = 180
_HTTP_TIMEOUT = 10.0

# Required security headers; absence flagged with the listed severity.
_REQUIRED_HEADERS: tuple[tuple[str, Severity, str], ...] = (
    ("content-security-policy", Severity.MEDIUM,
     "Missing Content-Security-Policy — XSS / data injection exposure."),
    ("x-frame-options", Severity.MEDIUM,
     "Missing X-Frame-Options — clickjacking exposure."),
    ("strict-transport-security", Severity.MEDIUM,
     "Missing Strict-Transport-Security — no HSTS enforcement."),
    ("x-content-type-options", Severity.LOW,
     "Missing X-Content-Type-Options — MIME sniffing exposure."),
    ("referrer-policy", Severity.LOW,
     "Missing Referrer-Policy — referer leakage."),
    ("permissions-policy", Severity.LOW,
     "Missing Permissions-Policy — broad browser feature exposure."),
)


class DynamicEngine(Engine):
    """Dynamic / runtime DAST engine."""

    name = "dynamic"

    def capabilities(self) -> list[str]:
        return ["dast", "headers"]

    def is_available(self) -> bool:
        """Always True — builtin header check only needs the httpx library."""
        return True

    # -- main entry ---------------------------------------------------------

    def run(self, ctx: ScanContext, emit) -> Iterable[Finding]:
        emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="start",
                      message="dynamic engine starting"))
        url_targets = [t for t in ctx.targets if t.kind == TargetKind.URL]
        if not url_targets:
            emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="done",
                          message="no URL targets"))
            return

        findings: list[Finding] = []
        for idx, t in enumerate(url_targets, start=1):
            url = t.url or ""
            if not url:
                continue
            emit(Progress(
                scan_id=ctx.scan_id, engine=self.name, phase="running",
                current=idx, total=len(url_targets),
                message=f"header check {url}",
            ))
            findings.extend(self._check_headers(url))

        # nuclei augmentation (optional, graceful)
        nuclei_results, nuclei_skip = self._run_nuclei_safe(url_targets, ctx)
        findings.extend(nuclei_results)
        if nuclei_skip is not None:
            findings.append(nuclei_skip)

        emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="done",
                      current=len(url_targets), total=len(url_targets),
                      message=f"dynamic engine done: {len(findings)} findings"))
        yield from findings

    # -- builtin: header check ---------------------------------------------

    def _check_headers(self, url: str) -> list[Finding]:
        """Probe a URL for missing security headers + weak TLS."""
        out: list[Finding] = []
        try:
            with httpx.Client(timeout=_HTTP_TIMEOUT, follow_redirects=True,
                              verify=True) as client:
                resp = client.get(url)
        except Exception as exc:  # noqa: BLE001 — degrade, never raise
            out.append(Finding(
                id=f"dynamic.headers.unreachable:{url}",
                engine=self.name,
                rule_id="dynamic.headers.unreachable",
                title="HTTP request failed — header check could not run",
                severity=Severity.INFO,
                confidence=Confidence.MANUAL_REQUIRED,
                target=url,
                description=f"Request to {url} failed: {type(exc).__name__}: {exc}",
                remediation="Confirm target reachability and credentials; re-run scan.",
                tags=["headers", "unreachable"],
            ))
            return out

        lower_headers = {k.lower(): v for k, v in resp.headers.items()}
        for header, sev, desc in _REQUIRED_HEADERS:
            if header not in lower_headers:
                out.append(Finding(
                    id=f"dynamic.headers.missing.{header}:{url}",
                    engine=self.name,
                    rule_id=f"dynamic.headers.missing.{header}",
                    title=f"Missing security header: {header}",
                    severity=sev,
                    confidence=Confidence.VERIFIED_LOCAL,
                    target=url,
                    description=desc,
                    evidence=[f"HTTP {resp.status_code} — header `{header}` absent"],
                    remediation=f"Add `{header}` to all responses.",
                    cwe=self._cwe_for_header(header),
                    tags=["headers", "missing"],
                ))

        # HSTS over plain HTTP — outright downgrade risk.
        if url.startswith("https://"):
            hsts = lower_headers.get("strict-transport-security", "")
            if hsts and "max-age=0" in hsts:
                out.append(Finding(
                    id=f"dynamic.headers.hsts-disabled:{url}",
                    engine=self.name,
                    rule_id="dynamic.headers.hsts-disabled",
                    title="HSTS disabled (max-age=0)",
                    severity=Severity.HIGH,
                    confidence=Confidence.VERIFIED_LOCAL,
                    target=url,
                    description="HSTS header explicitly disabled — downgrade attack risk.",
                    remediation="Set Strict-Transport-Security with a long max-age and includeSubDomains.",
                    cwe="CWE-319",
                    tags=["headers", "hsts"],
                ))

        # Plain HTTP target — cleartext on the wire.
        if url.startswith("http://"):
            out.append(Finding(
                id=f"dynamic.headers.cleartext:{url}",
                engine=self.name,
                rule_id="dynamic.headers.cleartext",
                title="Target served over cleartext HTTP",
                severity=Severity.HIGH,
                confidence=Confidence.VERIFIED_LOCAL,
                target=url,
                description="Target URL is HTTP — credentials / sessions sniffable on path.",
                remediation="Redirect all traffic to HTTPS; enable HSTS.",
                cwe="CWE-319",
                tags=["headers", "cleartext"],
            ))

        # Server banner leaks version.
        server = lower_headers.get("server")
        if server and any(ch.isdigit() for ch in server):
            out.append(Finding(
                id=f"dynamic.headers.server-version:{url}",
                engine=self.name,
                rule_id="dynamic.headers.server-version",
                title="Server header leaks version",
                severity=Severity.LOW,
                confidence=Confidence.VERIFIED_LOCAL,
                target=url,
                description=f"Server banner exposes version: `{server}`.",
                remediation="Suppress or genericize the Server header.",
                tags=["headers", "banner"],
            ))

        return out

    @staticmethod
    def _cwe_for_header(header: str) -> str | None:
        return {
            "content-security-policy": "CWE-79",
            "x-frame-options": "CWE-1021",
            "strict-transport-security": "CWE-319",
            "x-content-type-options": "CWE-430",
        }.get(header)

    # -- nuclei -------------------------------------------------------------

    def _run_nuclei_safe(
        self, targets: list, ctx: ScanContext,
    ) -> tuple[list[Finding], Finding | None]:
        bin_path = shutil.which("nuclei")
        if bin_path is None:
            return [], Finding(
                id=f"dynamic.nuclei.skip:{ctx.scan_id}",
                engine=self.name,
                rule_id="dynamic.nuclei.skip",
                title="Nuclei augmentation skipped",
                severity=Severity.INFO,
                confidence=Confidence.MANUAL_REQUIRED,
                description="nuclei binary not found on PATH — builtin header check only.",
                remediation="Install nuclei (https://github.com/projectdiscovery/nuclei) for deep DAST.",
                tags=["nuclei", "skipped"],
            )

        findings: list[Finding] = []
        for t in targets:
            if not t.url:
                continue
            result = self._invoke_nuclei(bin_path, t.url, ctx)
            if isinstance(result, list):
                findings.extend(result)
            else:
                return [], Finding(
                    id=f"dynamic.nuclei.skip:{ctx.scan_id}",
                    engine=self.name,
                    rule_id="dynamic.nuclei.skip",
                    title="Nuclei augmentation skipped",
                    severity=Severity.INFO,
                    confidence=Confidence.MANUAL_REQUIRED,
                    description=f"nuclei invocation failed: {result}",
                    remediation="Inspect nuclei install / templates; re-run.",
                    tags=["nuclei", "skipped"],
                )
        return findings, None

    def _invoke_nuclei(
        self, bin_path: str, url: str, ctx: ScanContext,
    ) -> list[Finding] | str:
        cmd = [
            bin_path, "-u", url, "-j", "-silent", "-nc",
        ]
        try:
            proc = subprocess.run(  # noqa: S603 — argv list
                cmd, capture_output=True, text=True,
                timeout=_NUCLEI_TIMEOUT, check=False,
            )
        except subprocess.TimeoutExpired:
            return f"nuclei timeout after {_NUCLEI_TIMEOUT}s"
        except OSError as exc:
            return f"nuclei OSError: {exc}"
        if proc.returncode not in (0, 1):
            return f"nuclei exit {proc.returncode}: {proc.stderr[:200]}"
        return self._parse_nuclei_jsonl(proc.stdout, url)

    def _parse_nuclei_jsonl(self, stdout: str, url: str) -> list[Finding]:
        out: list[Finding] = []
        for raw in stdout.splitlines():
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                continue
            try:
                template_id = obj.get("template-id") or obj.get("templateID") or "nuclei.unknown"
                sev = _nuclei_severity(obj.get("info", {}).get("severity", "info"))
                matched = obj.get("matched-at") or obj.get("matched") or url
                out.append(Finding(
                    id=f"dynamic.nuclei:{template_id}:{matched}",
                    engine=self.name,
                    rule_id=str(template_id),
                    title=str(obj.get("info", {}).get("name", template_id))[:200],
                    severity=sev,
                    confidence=Confidence.SIMULATED,
                    target=url,
                    description=str(obj.get("info", {}).get("description", ""))[:400],
                    evidence=[f"matched-at: {matched}"],
                    cwe=str(obj.get("info", {}).get("cwe", "")) or None,
                    remediation=str(obj.get("info", {}).get("remediation", "")) or "",
                    tags=["nuclei"],
                ))
            except (TypeError, ValueError):
                continue
        return out


def _nuclei_severity(level: str) -> Severity:
    level = (level or "").lower()
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
    }
    return mapping.get(level, Severity.INFO)


__all__ = ["DynamicEngine"]
