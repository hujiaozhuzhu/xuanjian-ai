"""tests.engines.test_redteam — chain orchestration + PoC gating."""
from __future__ import annotations

import pytest

from xuanjian.core.contracts import Confidence, Finding, Severity
from xuanjian.engines.redteam.chain import (
    ChainStep,
    build_chains,
    chains_to_findings,
)
from xuanjian.engines.redteam.engine import RedteamEngine
from xuanjian.engines.redteam.poc_templates import (
    TEMPLATES,
    list_kinds,
    render,
    render_all,
)

# ─────────────────────────── fixtures ─────────────────────────────────────


def _make_finding(fid: str, cwe: str, severity: Severity,
                  confidence: Confidence = Confidence.SIMULATED) -> Finding:
    return Finding(
        id=fid,
        engine="static",
        rule_id=f"rule.{cwe}",
        title=f"finding {fid}",
        severity=severity,
        confidence=confidence,
        cwe=cwe,
    )


@pytest.fixture()
def clean_poc_env(monkeypatch):
    """Ensure PoC gen is OFF unless the test opts in."""
    monkeypatch.delenv("XUANJIAN_ENABLE_POC", raising=False)
    yield


# ─────────────────────────── chain tests ──────────────────────────────────


def test_build_chains_empty():
    assert build_chains([]) == []


def test_build_chains_links_sqli_to_rce():
    sqli = _make_finding("f-sqli-1", "CWE-89", Severity.HIGH)
    chains = build_chains([sqli])
    titles = {c.derived_title for c in chains}
    # Expect at least the authz-bypass followup.
    assert any("auth bypass" in t.lower() for t in titles)
    assert any("xp_cmdshell" in t.lower() or "command" in t.lower() for t in titles)


def test_build_chains_caps_critical_when_unverified():
    """Unverified prereq → CRITICAL derived severity capped to HIGH."""
    deser = _make_finding("f-deser-1", "CWE-502", Severity.HIGH,
                          confidence=Confidence.SIMULATED)
    chains = build_chains([deser])
    rce_steps = [c for c in chains if "RCE" in c.derived_title]
    assert rce_steps, "expected deser → RCE chain"
    assert rce_steps[0].severity == Severity.HIGH  # capped from CRITICAL


def test_build_chains_keeps_critical_when_verified():
    deser = _make_finding("f-deser-1", "CWE-502", Severity.HIGH,
                          confidence=Confidence.VERIFIED_LOCAL)
    chains = build_chains([deser])
    rce_steps = [c for c in chains if "RCE" in c.derived_title]
    assert rce_steps
    assert rce_steps[0].severity == Severity.CRITICAL


def test_chains_to_findings_materializes_steps():
    sqli = _make_finding("f-sqli-1", "CWE-89", Severity.HIGH)
    chains = build_chains([sqli])
    findings = chains_to_findings(chains)
    assert findings
    assert all(f.engine == "redteam" for f in findings)
    assert all(f.confidence == Confidence.SIMULATED for f in findings)
    # Each chain step finding should be tagged "chain".
    assert all("chain" in f.tags for f in findings)


def test_build_chains_skips_unknown_cwe():
    """A finding with no matching edge → no chain for it."""
    f = _make_finding("f-unknown", "CWE-999", Severity.LOW)
    assert build_chains([f]) == []


def test_chainstep_to_finding_id_stable():
    step = ChainStep(
        finding_id="f-1", derived_cwe="CWE-89",
        derived_title="test", severity=Severity.HIGH,
        confidence=Confidence.SIMULATED, prereq_ids=["f-1"],
        tags=["sqli"],
    )
    f = step.to_finding()
    assert f.id == "redteam.chain:f-1:CWE-89"
    assert f.engine == "redteam"
    assert f.severity == Severity.HIGH


# ─────────────────────────── PoC templates ────────────────────────────────


def test_poc_templates_count_at_least_ten():
    """Spec calls for ~10 PoC categories."""
    assert len(TEMPLATES) >= 10


def test_poc_list_kinds_contains_expected():
    kinds = set(list_kinds())
    for k in ("sqli", "ssrf", "rce", "xxe", "deser", "traversal",
              "redirect", "xss", "csrf", "authz"):
        assert k in kinds


def test_poc_render_returns_string():
    snippet = render("sqli")
    assert snippet
    assert "CWE-89" in snippet
    # Codename / example.com only — no real target leaks in templates.
    assert "example.com" in snippet or "10.0.0" in snippet


def test_poc_render_unknown_returns_none():
    assert render("does-not-exist") is None


def test_poc_render_all_produces_every_kind():
    out = render_all()
    assert set(out.keys()) == set(list_kinds())
    for v in out.values():
        assert isinstance(v, str) and v


# ─────────────────────────── engine gating ────────────────────────────────


def test_poc_disabled_by_default(clean_poc_env):
    eng = RedteamEngine()
    out = eng._maybe_poc  # noqa: SLF001 — exercising private gating method
    from xuanjian.core.contracts import ScanContext
    ctx = ScanContext(scan_id="t-poc", targets=[], engines=["redteam"])
    findings = out(ctx)
    assert len(findings) == 1
    assert findings[0].rule_id == "redteam.poc.disabled"
    assert findings[0].confidence == Confidence.SIMULATED


def test_poc_enabled_via_options(clean_poc_env):
    eng = RedteamEngine()
    from xuanjian.core.contracts import ScanContext
    ctx = ScanContext(
        scan_id="t-poc-on", targets=[],
        engines=["redteam"],
        options={"enable_poc_gen": True},
    )
    findings = eng._maybe_poc(ctx)  # noqa: SLF001
    # Should produce one finding per template.
    assert len(findings) == len(TEMPLATES)
    assert all("poc" in f.tags for f in findings)


def test_poc_enabled_via_env(clean_poc_env, monkeypatch):
    monkeypatch.setenv("XUANJIAN_ENABLE_POC", "1")
    eng = RedteamEngine()
    from xuanjian.core.contracts import ScanContext
    ctx = ScanContext(scan_id="t-poc-env", targets=[], engines=["redteam"])
    findings = eng._maybe_poc(ctx)  # noqa: SLF001
    assert len(findings) == len(TEMPLATES)


def test_redteam_engine_capabilities():
    eng = RedteamEngine()
    assert eng.name == "redteam"
    assert eng.is_available() is True
    caps = eng.capabilities()
    for cap in ("redteam", "recon", "chain", "poc"):
        assert cap in caps
