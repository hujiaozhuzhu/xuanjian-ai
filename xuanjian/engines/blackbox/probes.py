"""xuanjian.engines.blackbox.probes — httpx-backed black-box probes.

Every probe takes a :class:`ProbeTarget` and returns a list of
:class:`Finding`. Probes NEVER exploit — they only observe responses
(status code, body echo, header presence) and label findings as either
``SIMULATED`` (no exploitation) or ``VERIFIED_LOCAL`` (clear reflected echo /
clear status divergence captured locally).

Probes are intentionally idempotent and side-effect free aside from the
outbound HTTP request itself.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import httpx

from xuanjian.core.contracts import Confidence, Finding, Severity

_PROBE_TIMEOUT = 10.0
_REFLECT_MARKER = 'xj-probe-reflect'


@dataclass(frozen=True)
class ProbeTarget:
    """A normalized black-box target.

    ``base_url`` is the origin (scheme + host[:port]) with no trailing slash.
    ``endpoint`` is an absolute path beginning with ``/``.
    ``token`` is an optional bearer token for authenticated probes.
    """

    base_url: str
    endpoint: str
    token: str | None = None
    method: str = "GET"

    def url(self) -> str:
        return self.base_url.rstrip("/") + self.endpoint

    def auth_headers(self) -> dict[str, str]:
        if self.token:
            return {"Authorization": f"Bearer {self.token}"}
        return {}


# ---- helpers --------------------------------------------------------------


def _client() -> httpx.Client:
    return httpx.Client(timeout=_PROBE_TIMEOUT, follow_redirects=False, verify=True)


def _request(pt: ProbeTarget, *, params: dict[str, str] | None = None,
             headers: dict[str, str] | None = None,
             body: str | None = None) -> tuple[int, str, dict[str, str]]:
    """Fire one request; returns (status, body, headers_lower). Never raises —
    returns (0, "", {}) on transport failure so callers can emit a
    MANUAL_REQUIRED finding instead."""
    h = dict(pt.auth_headers())
    if headers:
        h.update(headers)
    try:
        with _client() as c:
            if body is not None:
                resp = c.request(pt.method, pt.url(), params=params, headers=h,
                                 content=body)
            else:
                resp = c.request(pt.method, pt.url(), params=params, headers=h)
        return (resp.status_code, resp.text,
                {k.lower(): v for k, v in resp.headers.items()})
    except Exception:  # noqa: BLE001 — degrade, never raise
        return 0, "", {}


def _fid(rule: str, pt: ProbeTarget) -> str:
    return f"blackbox.{rule}:{pt.url()}"


def _finding(rule: str, title: str, pt: ProbeTarget, confidence: Confidence,
             *, severity: Severity = Severity.MEDIUM, description: str = "",
             evidence: list[str] | None = None, remediation: str = "",
             cwe: str | None = None, tags: list[str] | None = None) -> Finding:
    """Unified Finding factory for probes — sets engine + id consistently."""
    return Finding(
        id=_fid(rule, pt),
        engine="blackbox",
        rule_id=f"blackbox.{rule}",
        title=title,
        severity=severity,
        confidence=confidence,
        target=pt.url(),
        description=description,
        evidence=evidence or [],
        remediation=remediation,
        cwe=cwe,
        tags=tags or [],
    )


def _simulated(rule: str, title: str, pt: ProbeTarget, **kw) -> Finding:
    return _finding(rule, title, pt, Confidence.SIMULATED, **kw)


def _verified(rule: str, title: str, pt: ProbeTarget, **kw) -> Finding:
    return _finding(rule, title, pt, Confidence.VERIFIED_LOCAL, **kw)


def _manual(rule: str, title: str, pt: ProbeTarget, **kw) -> Finding:
    kw.setdefault("severity", Severity.INFO)
    return _finding(rule, title, pt, Confidence.MANUAL_REQUIRED, **kw)


# ---- probes ---------------------------------------------------------------


def probe_authz_bypass(pt: ProbeTarget) -> list[Finding]:
    """Compare access to a (presumed) protected endpoint with and without token.

    If the no-token request returns the same success status as the with-token
    request, the endpoint is missing authorization — VERIFIED_LOCAL.
    """
    if not pt.token:
        return [_manual(
            "authz.no-token",
            "Authz bypass probe skipped — no bearer token provided",
            pt,
            description="Provide a target.token to compare auth vs unauth responses.",
            tags=["authz", "skipped"],
        )]

    authed_pt = pt
    unauthed_pt = ProbeTarget(pt.base_url, pt.endpoint, token=None, method=pt.method)
    s_auth, _, _ = _request(authed_pt)
    s_noauth, _, _ = _request(unauthed_pt)
    if s_auth == 0 or s_noauth == 0:
        return [_manual(
            "authz.unreachable",
            "Authz bypass probe — request failed",
            pt,
            description="One of the auth/no-auth requests did not complete.",
            tags=["authz", "unreachable"],
        )]

    # Same 2xx/3xx family on both → likely no authz enforced.
    same_family = (s_auth // 100) == (s_noauth // 100)
    authed_ok = 200 <= s_auth < 400
    noauth_ok = 200 <= s_noauth < 400
    if authed_ok and noauth_ok and same_family:
        return [_verified(
            "authz.bypass",
            "Protected endpoint accessible without authentication",
            pt,
            severity=Severity.HIGH,
            description=(
                f"Endpoint returned {s_auth} with token and {s_noauth} without — "
                "authorization not enforced."
            ),
            evidence=[f"with-token={s_auth}", "without-token=" + str(s_noauth)],
            remediation="Enforce server-side authorization checks on every protected route.",
            cwe="CWE-306",
            tags=["authz", "bypass"],
        )]
    return [_simulated(
        "authz.enforced",
        "Authz appears enforced for this endpoint",
        pt,
        severity=Severity.INFO,
        description=f"with-token={s_auth}, without-token={s_noauth}.",
        evidence=[f"authed={s_auth}", f"noauthed={s_noauth}"],
        tags=["authz"],
    )]


def probe_idor(pt: ProbeTarget, id_param: str = "id",
               base_id: str = "1") -> list[Finding]:
    """IDOR probe — request with id and id+1 and compare response bodies.

    If both return identical success bodies, the endpoint likely leaks
    cross-tenant data (VERIFIED_LOCAL).
    """
    r1 = _request(pt, params={id_param: base_id})
    r2 = _request(pt, params={id_param: str(int(base_id) + 1)})
    if r1[0] == 0 or r2[0] == 0:
        return [_manual("idor.unreachable", "IDOR probe — request failed", pt,
                        tags=["idor", "unreachable"])]
    s1, b1, _ = r1
    s2, b2, _ = r2
    if 200 <= s1 < 400 and 200 <= s2 < 400 and b1 == b2 and b1:
        return [_verified(
            "idor.identical-response",
            "IDOR — different ids return identical successful response",
            pt,
            severity=Severity.HIGH,
            description=(
                f"?{id_param}={base_id} and ?{id_param}={int(base_id)+1} "
                "returned identical bodies — likely cross-tenant data leak."
            ),
            evidence=[f"id={base_id}: status={s1}", f"id={int(base_id)+1}: status={s2}",
                      "bodies identical"],
            remediation="Re-check object ownership on every fetch; use indirect ids.",
            cwe="CWE-639",
            tags=["idor"],
        )]
    return [_simulated(
        "idor.distinct",
        "IDOR probe — distinct responses",
        pt,
        severity=Severity.INFO,
        description=f"id={base_id} → {s1}, id={int(base_id)+1} → {s2}.",
        evidence=[f"len1={len(b1)}", f"len2={len(b2)}"],
        tags=["idor"],
    )]


def probe_reflected_injection(pt: ProbeTarget,
                              param: str = "q") -> list[Finding]:
    """Reflected XSS / injection probe — submit a marker and check echo."""
    marker = f"{_REFLECT_MARKER}'\"><script>alert(1)</script>"
    status, body, _ = _request(pt, params={param: marker})
    if status == 0:
        return [_manual("reflected.unreachable", "Reflection probe — request failed",
                        pt, tags=["injection", "unreachable"])]
    if marker in body:
        return [_verified(
            "reflected.xss",
            "Reflected XSS — probe payload echoed verbatim in response",
            pt,
            severity=Severity.HIGH,
            description=f"Param `{param}` reflected the script payload without encoding.",
            evidence=[f"param={param}", f"status={status}",
                      "echoed marker substring in body"],
            remediation="Encode output by context (HTML/attr/JS); use a templating engine.",
            cwe="CWE-79",
            tags=["injection", "xss"],
        )]
    # partial reflection — maybe quote-echo without script tag
    if _REFLECT_MARKER in body:
        return [_verified(
            "reflected.partial",
            "Partial reflection of injection marker",
            pt,
            severity=Severity.MEDIUM,
            description=f"Param `{param}` reflected `{_REFLECT_MARKER}` but stripped tags.",
            evidence=[f"status={status}", f"partial echo of {_REFLECT_MARKER}"],
            remediation="Encode output by context.",
            cwe="CWE-79",
            tags=["injection", "xss"],
        )]
    return [_simulated(
        "reflected.none",
        "No reflection of injection marker",
        pt,
        severity=Severity.INFO,
        description=f"Param `{param}` did not reflect the marker.",
        evidence=[f"status={status}"],
        tags=["injection"],
    )]


def probe_path_traversal(pt: ProbeTarget, param: str = "file") -> list[Finding]:
    """Path traversal probe — submit ``../../etc/passwd`` marker."""
    payload = "../../../../etc/passwd"
    status, body, _ = _request(pt, params={param: payload})
    if status == 0:
        return [_manual("traversal.unreachable", "Path traversal probe — request failed",
                        pt, tags=["traversal", "unreachable"])]
    if re.search(r"root:x:0:0:", body) or "bin/bash" in body and "root" in body:
        return [_verified(
            "traversal.leak",
            "Path traversal — /etc/passwd contents returned",
            pt,
            severity=Severity.CRITICAL,
            description=f"Param `{param}` returned passwd file contents.",
            evidence=[f"payload={payload}", "passwd-format lines in body"],
            remediation="Resolve paths under a fixed root; reject `..` segments.",
            cwe="CWE-22",
            tags=["traversal"],
        )]
    return [_simulated(
        "traversal.none",
        "Path traversal probe — no leak",
        pt,
        severity=Severity.INFO,
        description=f"Param `{param}` did not return passwd content.",
        evidence=[f"status={status}"],
        tags=["traversal"],
    )]


def probe_open_redirect(pt: ProbeTarget, param: str = "next") -> list[Finding]:
    """Open redirect probe — submit an external URL and check for 30x to it."""
    payload = "https://example.com/"
    status, _, headers = _request(pt, params={param: payload})
    if status == 0:
        return [_manual("redirect.unreachable", "Open redirect probe — request failed",
                        pt, tags=["redirect", "unreachable"])]
    location = headers.get("location", "")
    if status in (301, 302, 303, 307, 308) and "example.com" in location:
        return [_verified(
            "redirect.open",
            "Open redirect — server redirects to attacker-supplied URL",
            pt,
            severity=Severity.MEDIUM,
            description=f"Param `{param}` set Location to `{location}`.",
            evidence=[f"status={status}", f"Location={location}"],
            remediation="Validate redirect targets against an allow-list.",
            cwe="CWE-601",
            tags=["redirect"],
        )]
    return [_simulated(
        "redirect.none",
        "Open redirect probe — no external redirect",
        pt,
        severity=Severity.INFO,
        description=f"Param `{param}` did not trigger external redirect.",
        evidence=[f"status={status}", f"location={location or '<none>'}"],
        tags=["redirect"],
    )]


# ---- registry -------------------------------------------------------------

PROBES: tuple = (
    probe_authz_bypass,
    probe_idor,
    probe_reflected_injection,
    probe_path_traversal,
    probe_open_redirect,
)


def run_all(pt: ProbeTarget) -> list[Finding]:
    """Run every probe against ``pt`` and return all findings."""
    out: list[Finding] = []
    for p in PROBES:
        try:
            out.extend(p(pt))
        except Exception as exc:  # noqa: BLE001 — never let one probe kill the rest
            out.append(Finding(
                id=f"blackbox.{p.__name__}.exception:{pt.url()}",
                engine="blackbox",
                rule_id=f"blackbox.{p.__name__}.exception",
                title=f"Probe {p.__name__} raised an exception",
                severity=Severity.INFO,
                confidence=Confidence.MANUAL_REQUIRED,
                target=pt.url(),
                description=f"{type(exc).__name__}: {exc}",
                tags=["probe", "exception"],
            ))
    return out


def probes_for_capabilities(caps: list[str]) -> tuple:
    """Filter probes by engine capability tags."""
    if not caps:
        return PROBES
    mapping = {
        "authz": (probe_authz_bypass, probe_idor),
        "injection": (probe_reflected_injection, probe_path_traversal),
        "blackbox": PROBES,
    }
    selected: list = []
    for cap in caps:
        for p in mapping.get(cap, ()):
            if p not in selected:
                selected.append(p)
    return tuple(selected)


__all__: list[str | Any] = [
    "ProbeTarget",
    "PROBES",
    "probes_for_capabilities",
    "probe_authz_bypass",
    "probe_idor",
    "probe_reflected_injection",
    "probe_path_traversal",
    "probe_open_redirect",
    "run_all",
]
