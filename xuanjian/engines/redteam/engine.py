"""xuanjian.engines.redteam.engine — red-team recon + chain + PoC adapter.

Targets HOST or URL. Performs lightweight recon (socket port probe, httpx
title / server fingerprint), orchestrates attack chains across all engine
findings provided in :attr:`ScanContext.options` under ``prior_findings``, and
optionally renders PoC templates — gated by ``XUANJIAN_ENABLE_POC=1`` /
``options["enable_poc_gen"]`` (defaults OFF).

Capabilities: ``redteam``, ``recon``, ``chain``, ``poc``.
"""
from __future__ import annotations

import os
import socket
from collections.abc import Iterable

import httpx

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
from xuanjian.engines.redteam.chain import build_chains, chains_to_findings
from xuanjian.engines.redteam.poc_templates import list_kinds, render

_RECON_TIMEOUT = 5.0
_COMMON_PORTS = (22, 80, 443, 3306, 5432, 6379, 8080, 8443, 9200, 27017)


class RedteamEngine(Engine):
    """Red-team recon / chain / PoC engine."""

    name = "redteam"

    def capabilities(self) -> list[str]:
        return ["redteam", "recon", "chain", "poc"]

    def is_available(self) -> bool:
        """Always True — recon uses only stdlib + httpx (core dep)."""
        return True

    def run(self, ctx: ScanContext, emit) -> Iterable[Finding]:
        emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="start",
                      message="redteam engine starting"))
        targets = [t for t in ctx.targets if t.kind in (TargetKind.HOST, TargetKind.URL)]
        if not targets:
            emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="done",
                          message="no HOST/URL targets"))
            return

        findings: list[Finding] = []
        for idx, t in enumerate(targets, start=1):
            emit(Progress(
                scan_id=ctx.scan_id, engine=self.name, phase="running",
                current=idx, total=len(targets),
                message=f"recon {t.url or t.path}",
            ))
            findings.extend(self._recon(t))

        # Attack-chain across recon findings + any prior findings from options.
        prior = list(ctx.options.get("prior_findings", []))
        chains = build_chains(findings + prior)
        findings.extend(chains_to_findings(chains, engine=self.name))

        # PoC generation gated by env / options.
        findings.extend(self._maybe_poc(ctx))

        emit(Progress(scan_id=ctx.scan_id, engine=self.name, phase="done",
                      current=len(targets), total=len(targets),
                      message=f"redteam done: {len(findings)} findings"))
        yield from findings

    # -- recon --------------------------------------------------------------

    def _recon(self, target: Target) -> list[Finding]:
        host = self._host_of(target)
        if not host:
            return []
        out: list[Finding] = []
        out.extend(self._port_scan(host))
        out.extend(self._http_fingerprint(target, host))
        return out

    @staticmethod
    def _host_of(target: Target) -> str | None:
        if target.kind == TargetKind.HOST and target.path:
            # "host:port" or just "host"
            return target.path.split(":")[0]
        if target.kind == TargetKind.URL and target.url:
            from urllib.parse import urlparse
            parsed = urlparse(target.url)
            if parsed.hostname:
                return parsed.hostname
        return None

    def _port_scan(self, host: str) -> list[Finding]:
        out: list[Finding] = []
        for port in _COMMON_PORTS:
            open_ = self._probe_tcp(host, port)
            sev = Severity.MEDIUM if port in (22, 3306, 5432, 6379, 9200, 27017) else Severity.LOW
            out.append(Finding(
                id=f"redteam.recon.port:{host}:{port}",
                engine=self.name,
                rule_id="redteam.recon.port",
                title=f"Port {port} {'OPEN' if open_ else 'closed'} on {host}",
                severity=Severity.INFO if not open_ else sev,
                confidence=Confidence.VERIFIED_LOCAL if open_ else Confidence.VERIFIED_LOCAL,
                target=host,
                description=f"TCP {port} {'open' if open_ else 'closed/filter'}.",
                evidence=[f"tcp/{port}={'open' if open_ else 'closed'}"],
                remediation=(
                    "Restrict management ports to VPN / bastion; close unused."
                    if open_ else ""
                ),
                tags=["recon", "port"],
            ))
        return out

    @staticmethod
    def _probe_tcp(host: str, port: int) -> bool:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(_RECON_TIMEOUT)
                return s.connect_ex((host, port)) == 0
        except (OSError, ValueError):
            return False

    def _http_fingerprint(self, target: Target, host: str) -> list[Finding]:
        url = target.url
        if not url:
            # Fall back to http://host
            url = f"http://{host}/"
        try:
            with httpx.Client(timeout=_RECON_TIMEOUT, follow_redirects=True,
                              verify=True) as client:
                resp = client.get(url)
        except Exception:  # noqa: BLE001 — degrade
            return [Finding(
                id=f"redteam.recon.http.unreachable:{host}",
                engine=self.name,
                rule_id="redteam.recon.http.unreachable",
                title=f"HTTP fingerprint failed for {host}",
                severity=Severity.INFO,
                confidence=Confidence.MANUAL_REQUIRED,
                target=host,
                description="HTTP request did not complete.",
                tags=["recon", "unreachable"],
            )]
        title = ""
        body = resp.text[:4096] if resp.text else ""
        m = body.lower().find("<title>")
        if m != -1:
            end = body.lower().find("</title>", m)
            if end != -1:
                title = body[m + 7:end].strip()
        server = resp.headers.get("server", "")
        return [Finding(
            id=f"redteam.recon.http.fingerprint:{host}",
            engine=self.name,
            rule_id="redteam.recon.http.fingerprint",
            title=f"HTTP fingerprint: {host}",
            severity=Severity.INFO,
            confidence=Confidence.VERIFIED_LOCAL,
            target=host,
            description=(
                f"status={resp.status_code}; server={server!r}; title={title!r}"
            ),
            evidence=[f"status={resp.status_code}", f"server={server}",
                      f"title={title}"],
            tags=["recon", "fingerprint"],
        )]

    # -- PoC gating ---------------------------------------------------------

    def _poc_enabled(self, ctx: ScanContext) -> bool:
        if ctx.options.get("enable_poc_gen"):
            return True
        return os.environ.get("XUANJIAN_ENABLE_POC", "0") == "1"

    def _maybe_poc(self, ctx: ScanContext) -> list[Finding]:
        if not self._poc_enabled(ctx):
            return [Finding(
                id=f"redteam.poc.disabled:{ctx.scan_id}",
                engine=self.name,
                rule_id="redteam.poc.disabled",
                title="PoC generation disabled",
                severity=Severity.INFO,
                confidence=Confidence.SIMULATED,
                description=(
                    "PoC generation is OFF by default. "
                    "Set XUANJIAN_ENABLE_POC=1 or pass options.enable_poc_gen=true "
                    "to materialize PoC templates (still simulated, never auto-run)."
                ),
                remediation="Enable explicitly only on authorized, in-scope targets.",
                tags=["poc", "disabled"],
            )]
        out: list[Finding] = []
        for kind in list_kinds():
            try:
                snippet = render(kind) or ""
            except Exception:  # noqa: BLE001 — never let a template kill the rest
                continue
            if not snippet:
                continue
            out.append(Finding(
                id=f"redteam.poc.template:{kind}",
                engine=self.name,
                rule_id=f"redteam.poc.{kind}",
                title=f"PoC template: {kind}",
                severity=Severity.INFO,
                confidence=Confidence.SIMULATED,
                description=f"Parameterized PoC template for {kind}.",
                evidence=[snippet],
                remediation="Adapt to authorized scope; never run unchanged.",
                tags=["poc", "template", kind],
            ))
        return out


__all__ = ["RedteamEngine"]
