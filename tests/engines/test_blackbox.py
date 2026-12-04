"""tests.engines.test_blackbox — probe logic with mocked httpx transport.

No real network requests. Uses httpx.MockTransport to return canned responses
and asserts the probe-level decision logic (verdict / severity / confidence).
"""
from __future__ import annotations

import httpx

from xuanjian.core.contracts import Confidence, Severity
from xuanjian.engines.blackbox.probes import (
    ProbeTarget,
    probe_authz_bypass,
    probe_idor,
    probe_open_redirect,
    probe_path_traversal,
    probe_reflected_injection,
    run_all,
)

# ─────────────────────────── helpers ──────────────────────────────────────


def _install_mock(transport: httpx.MockTransport, monkeypatch) -> None:
    """Replace the probes._client factory so every probe uses the mock."""
    from xuanjian.engines.blackbox import probes

    def fake_client() -> httpx.Client:
        return httpx.Client(transport=transport, follow_redirects=False)
    monkeypatch.setattr(probes, "_client", fake_client)


# ─────────────────────────── authz bypass ─────────────────────────────────


def test_authz_bypass_detected(monkeypatch):
    """Same 2xx with and without token → VERIFIED_LOCAL bypass."""
    def handler(req: httpx.Request) -> httpx.Response:
        # Both authed and unauthed requests return 200.
        return httpx.Response(200, text="ok")
    _install_mock(httpx.MockTransport(handler), monkeypatch)

    pt = ProbeTarget("https://example.com", "/api/me", token="t-1234")
    findings = probe_authz_bypass(pt)
    assert findings, "expected at least one finding"
    bypass = [f for f in findings if f.rule_id == "blackbox.authz.bypass"]
    assert bypass, "expected authz.bypass finding"
    assert bypass[0].confidence == Confidence.VERIFIED_LOCAL
    assert bypass[0].severity == Severity.HIGH
    assert bypass[0].cwe == "CWE-306"


def test_authz_enforced_when_unauth_returns_401(monkeypatch):
    """Token → 200, no token → 401 → SIMULATED 'enforced' info finding."""
    def handler(req: httpx.Request) -> httpx.Response:
        if "Authorization" in req.headers:
            return httpx.Response(200, text="ok")
        return httpx.Response(401, text="unauth")
    _install_mock(httpx.MockTransport(handler), monkeypatch)

    pt = ProbeTarget("https://example.com", "/api/me", token="t-1234")
    findings = probe_authz_bypass(pt)
    rule_ids = {f.rule_id for f in findings}
    assert "blackbox.authz.enforced" in rule_ids
    assert "blackbox.authz.bypass" not in rule_ids


def test_authz_skipped_without_token(monkeypatch):
    _install_mock(httpx.MockTransport(lambda r: httpx.Response(200)), monkeypatch)
    pt = ProbeTarget("https://example.com", "/api/me", token=None)
    findings = probe_authz_bypass(pt)
    assert any(f.rule_id == "blackbox.authz.no-token" for f in findings)


# ─────────────────────────── IDOR ─────────────────────────────────────────


def test_idor_identical_response(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="same-body")
    _install_mock(httpx.MockTransport(handler), monkeypatch)
    pt = ProbeTarget("https://example.com", "/api/items")
    findings = probe_idor(pt)
    leaked = [f for f in findings if f.rule_id == "blackbox.idor.identical-response"]
    assert leaked, "expected idor.identical-response"
    assert leaked[0].confidence == Confidence.VERIFIED_LOCAL
    assert leaked[0].severity == Severity.HIGH
    assert leaked[0].cwe == "CWE-639"


def test_idor_distinct_response(monkeypatch):
    counter = {"n": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        counter["n"] += 1
        return httpx.Response(200, text=f"body-{counter['n']}")
    _install_mock(httpx.MockTransport(handler), monkeypatch)
    pt = ProbeTarget("https://example.com", "/api/items")
    findings = probe_idor(pt)
    assert any(f.rule_id == "blackbox.idor.distinct" for f in findings)


# ─────────────────────────── reflected XSS ────────────────────────────────


def test_reflected_xss_echoed(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("q", "")
        return httpx.Response(200, text=f"<html>{q}</html>")
    _install_mock(httpx.MockTransport(handler), monkeypatch)
    pt = ProbeTarget("https://example.com", "/search")
    findings = probe_reflected_injection(pt)
    xss = [f for f in findings if f.rule_id == "blackbox.reflected.xss"]
    assert xss, "expected reflected.xss finding"
    assert xss[0].confidence == Confidence.VERIFIED_LOCAL
    assert xss[0].severity == Severity.HIGH
    assert xss[0].cwe == "CWE-79"


def test_reflected_xss_none(monkeypatch):
    _install_mock(
        httpx.MockTransport(lambda r: httpx.Response(200, text="<html>safe</html>")),
        monkeypatch,
    )
    pt = ProbeTarget("https://example.com", "/search")
    findings = probe_reflected_injection(pt)
    assert any(f.rule_id == "blackbox.reflected.none" for f in findings)


# ─────────────────────────── path traversal ───────────────────────────────


def test_path_traversal_leak(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash\n")
    _install_mock(httpx.MockTransport(handler), monkeypatch)
    pt = ProbeTarget("https://example.com", "/download")
    findings = probe_path_traversal(pt)
    leak = [f for f in findings if f.rule_id == "blackbox.traversal.leak"]
    assert leak, "expected traversal.leak"
    assert leak[0].severity == Severity.CRITICAL
    assert leak[0].cwe == "CWE-22"


# ─────────────────────────── open redirect ────────────────────────────────


def test_open_redirect_detected(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        nxt = req.url.params.get("next", "")
        if "example.com" in nxt:
            return httpx.Response(302, headers={"Location": nxt})
        return httpx.Response(200, text="ok")
    _install_mock(httpx.MockTransport(handler), monkeypatch)
    pt = ProbeTarget("https://example.com", "/login")
    findings = probe_open_redirect(pt)
    opened = [f for f in findings if f.rule_id == "blackbox.redirect.open"]
    assert opened, "expected redirect.open"
    assert opened[0].confidence == Confidence.VERIFIED_LOCAL
    assert opened[0].cwe == "CWE-601"


# ─────────────────────────── run_all ──────────────────────────────────────


def test_run_all_produces_findings(monkeypatch):
    _install_mock(httpx.MockTransport(lambda r: httpx.Response(200, text="ok")),
                  monkeypatch)
    pt = ProbeTarget("https://example.com", "/api/me", token="t-1234")
    findings = run_all(pt)
    assert len(findings) >= 5  # 5 probes, at least one finding each
    engines = {f.engine for f in findings}
    assert engines == {"blackbox"}


def test_run_all_swallows_exceptions(monkeypatch):
    """A probe raising must not abort the rest of run_all."""
    from xuanjian.engines.blackbox import probes

    def boom(_pt: ProbeTarget):
        raise RuntimeError("simulated probe failure")
    monkeypatch.setattr(probes, "probe_authz_bypass", boom)
    # Replace one entry in PROBES via run_all path.
    original = probes.PROBES
    monkeypatch.setattr(probes, "PROBES", (boom,) + original[1:])
    _install_mock(httpx.MockTransport(lambda r: httpx.Response(200)), monkeypatch)
    pt = ProbeTarget("https://example.com", "/api/me", token="t-1234")
    findings = run_all(pt)
    # Should still contain findings from other probes plus the exception notice.
    assert any("exception" in f.rule_id for f in findings)
