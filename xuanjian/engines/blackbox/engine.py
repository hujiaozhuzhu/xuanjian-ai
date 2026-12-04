"""xuanjian.engines.blackbox.engine — black-box testing adapter.

Drives the httpx-backed probes in :mod:`xuanjian.engines.blackbox.probes`
against URL targets. Each probe produces a :class:`Finding` honestly labeled:

- ``VERIFIED_LOCAL`` — clear reflection / status divergence captured locally
- ``SIMULATED`` — observed but not exploited
- ``MANUAL_REQUIRED`` — transport failure / ambiguous result

Capabilities: ``blackbox``, ``authz``, ``injection``.
"""
from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlparse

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
from xuanjian.engines.blackbox.probes import (
    ProbeTarget,
    run_all,
)


class BlackboxEngine(Engine):
    """Black-box HTTP probe engine — always available (httpx is core dep)."""

    name = "blackbox"

    def capabilities(self) -> list[str]:
        return ["blackbox", "authz", "injection"]

    def is_available(self) -> bool:
        """Always True — probes only need the httpx library."""
        return True

    def run(self, ctx: ScanContext, emit) -> Iterable[Finding]:
        emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="start",
                      message="blackbox engine starting"))
        url_targets = [t for t in ctx.targets if t.kind == TargetKind.URL]
        if not url_targets:
            emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="done",
                          message="no URL targets"))
            return

        all_findings: list[Finding] = []
        for idx, t in enumerate(url_targets, start=1):
            pts = self._probe_targets(t)
            if not pts:
                continue
            emit(Progress(
                scan_id=ctx.scan_id, engine=self.name, phase="running",
                current=idx, total=len(url_targets),
                message=f"probing {t.url}",
            ))
            for pt in pts:
                all_findings.extend(run_all(pt))

        if not all_findings:
            all_findings.append(Finding(
                id=f"blackbox.no-findings:{ctx.scan_id}",
                engine=self.name,
                rule_id="blackbox.no-findings",
                title="Blackbox probes produced no findings",
                severity=Severity.INFO,
                confidence=Confidence.MANUAL_REQUIRED,
                description="No probes returned actionable results; review target endpoints.",
                tags=["blackbox", "no-findings"],
            ))

        emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="done",
                      current=len(url_targets), total=len(url_targets),
                      message=f"blackbox done: {len(all_findings)} findings"))
        yield from all_findings

    # -- helpers ------------------------------------------------------------

    def _probe_targets(self, t: Target) -> list[ProbeTarget]:
        url = t.url
        if not url:
            return []
        parsed = urlparse(url)
        if not parsed.scheme or not parsed.netloc:
            return []
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        # If the supplied URL already has a path, probe it directly; otherwise
        # probe a small set of common endpoints. Both lists use only generic
        # paths — no customer-specific guesses.
        if parsed.path and parsed.path != "/":
            endpoints = [parsed.path]
        else:
            endpoints = ["/", "/api/v1/users", "/api/users", "/login", "/profile"]
        token = t.meta.get("token") or t.meta.get("bearer")
        method = str(t.meta.get("method", "GET")).upper()
        return [ProbeTarget(base_url=base_url, endpoint=e, token=token, method=method)
                for e in endpoints]


__all__ = ["BlackboxEngine"]
