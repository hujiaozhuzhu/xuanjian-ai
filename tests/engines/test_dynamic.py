"""tests.engines.test_dynamic — header checks with mocked httpx transport."""
from __future__ import annotations

import httpx

from xuanjian.core.contracts import (
    Confidence,
    ScanContext,
    Severity,
    Target,
    TargetKind,
)
from xuanjian.engines.dynamic.engine import DynamicEngine


def _install_mock(transport: httpx.MockTransport, monkeypatch) -> None:
    from xuanjian.engines.dynamic import engine as dyn

    real_client = httpx.Client

    class _C(real_client):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = transport
            super().__init__(**kwargs)

    monkeypatch.setattr(dyn.httpx, "Client", _C)


def test_dynamic_engine_capabilities_and_available():
    eng = DynamicEngine()
    assert eng.name == "dynamic"
    assert eng.is_available() is True
    caps = eng.capabilities()
    assert "dast" in caps and "headers" in caps


def test_header_check_flags_missing_security_headers(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        # No security headers returned.
        return httpx.Response(200, text="ok", headers={"Server": "nginx"})
    _install_mock(httpx.MockTransport(handler), monkeypatch)

    eng = DynamicEngine()
    ctx = ScanContext(
        scan_id="t-dyn-1",
        targets=[Target(kind=TargetKind.URL, url="https://example.com/")],
        engines=["dynamic"],
    )
    progress = []
    findings = list(eng.run(ctx, progress.append))
    rule_ids = {f.rule_id for f in findings}

    assert "dynamic.headers.missing.content-security-policy" in rule_ids
    assert "dynamic.headers.missing.x-frame-options" in rule_ids
    assert "dynamic.headers.missing.strict-transport-security" in rule_ids
    assert "dynamic.headers.missing.x-content-type-options" in rule_ids

    # Header findings are verified_local — direct observation.
    for f in findings:
        if f.rule_id.startswith("dynamic.headers.missing"):
            assert f.confidence == Confidence.VERIFIED_LOCAL


def test_header_check_cleartext_http_flagged(monkeypatch):
    _install_mock(httpx.MockTransport(lambda r: httpx.Response(200, text="ok")),
                  monkeypatch)
    eng = DynamicEngine()
    ctx = ScanContext(
        scan_id="t-dyn-http",
        targets=[Target(kind=TargetKind.URL, url="http://example.com/")],
        engines=["dynamic"],
    )
    findings = list(eng.run(ctx, lambda _p: None))
    cleartext = [f for f in findings if f.rule_id == "dynamic.headers.cleartext"]
    assert cleartext, "expected cleartext finding"
    assert cleartext[0].severity == Severity.HIGH
    assert cleartext[0].cwe == "CWE-319"


def test_header_check_server_version_leak(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="ok", headers={"Server": "nginx/1.18.0"})
    _install_mock(httpx.MockTransport(handler), monkeypatch)
    eng = DynamicEngine()
    ctx = ScanContext(
        scan_id="t-dyn-server",
        targets=[Target(kind=TargetKind.URL, url="https://example.com/")],
        engines=["dynamic"],
    )
    findings = list(eng.run(ctx, lambda _p: None))
    server = [f for f in findings if f.rule_id == "dynamic.headers.server-version"]
    assert server, "expected server-version finding"


def test_header_check_unreachable(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("simulated unreachable")
    _install_mock(httpx.MockTransport(handler), monkeypatch)
    eng = DynamicEngine()
    ctx = ScanContext(
        scan_id="t-dyn-unreach",
        targets=[Target(kind=TargetKind.URL, url="https://example.com/")],
        engines=["dynamic"],
    )
    findings = list(eng.run(ctx, lambda _p: None))
    unreach = [f for f in findings if f.rule_id == "dynamic.headers.unreachable"]
    assert unreach
    assert unreach[0].confidence == Confidence.MANUAL_REQUIRED


def test_dynamic_engine_skips_when_no_url_targets():
    eng = DynamicEngine()
    ctx = ScanContext(
        scan_id="t-dyn-noop",
        targets=[Target(kind=TargetKind.SOURCE, path="/tmp/x")],
        engines=["dynamic"],
    )
    progress = []
    findings = list(eng.run(ctx, progress.append))
    assert findings == []
    assert progress[-1].phase == "done"


def test_dynamic_engine_nuclei_skip_finding(monkeypatch):
    """No nuclei binary → emits a single nuclei.skip finding."""
    monkeypatch.setattr("shutil.which", lambda _n: None)
    _install_mock(httpx.MockTransport(lambda r: httpx.Response(200, text="ok")),
                  monkeypatch)
    eng = DynamicEngine()
    ctx = ScanContext(
        scan_id="t-dyn-noskip",
        targets=[Target(kind=TargetKind.URL, url="https://example.com/")],
        engines=["dynamic"],
    )
    findings = list(eng.run(ctx, lambda _p: None))
    assert any(f.rule_id == "dynamic.nuclei.skip" for f in findings)
