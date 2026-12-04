"""xuanjian.engines.redteam.chain — attack-chain orchestrator.

Builds a directed graph over a list of findings and emits ordered chains where
a higher-severity exploitation step can be reached by composing lower-severity
findings. Output is a list of :class:`ChainStep` objects — pure data, no I/O.

The graph edges are defined by a static table keyed on CWE / rule-id. This is
reasoning, not exploitation — chains are tagged ``simulated`` and the chained
finding's severity is *capped* (never silently promoted past HIGH unless every
prereq is verified_local).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from xuanjian.core.contracts import Confidence, Finding, Severity

# CWE → exploitable-followup mapping. Each entry: prereq CWE → list of
# (resultant_cwe, resultant_title, severity_cap, tags).
_EDGES: dict[str, list[tuple[str, str, Severity, tuple[str, ...]]]] = {
    "CWE-89": [  # SQLi → auth bypass / RCE via xp_cmdshell / out-of-band
        ("CWE-89", "SQLi → auth bypass via UNION / boolean blind", Severity.HIGH,
         ("chain", "sqli", "authz-bypass")),
        ("CWE-78", "SQLi → command execution via xp_cmdshell / COPY TO PROGRAM",
         Severity.CRITICAL, ("chain", "sqli", "rce")),
    ],
    "CWE-78": [  # command injection → lateral foothold
        ("CWE-78", "RCE → reverse shell foothold on host", Severity.CRITICAL,
         ("chain", "rce", "foothold")),
    ],
    "CWE-502": [  # deserialization → RCE
        ("CWE-78", "Deser gadget chain → RCE", Severity.CRITICAL,
         ("chain", "deser", "rce")),
    ],
    "CWE-79": [  # XSS → session theft
        ("CWE-79", "Reflected XSS → session token capture", Severity.HIGH,
         ("chain", "xss", "session-theft")),
    ],
    "CWE-918": [  # SSRF → cloud metadata
        ("CWE-918", "SSRF → cloud metadata IMDSv1 / kubelet creds",
         Severity.CRITICAL, ("chain", "ssrf", "credential-leak")),
    ],
    "CWE-22": [  # path traversal → secret file read
        ("CWE-798", "Path traversal → hardcoded secret read",
         Severity.HIGH, ("chain", "traversal", "secret-leak")),
    ],
    "CWE-601": [  # open redirect → phishing
        ("CWE-601", "Open redirect → credential phishing relay",
         Severity.MEDIUM, ("chain", "redirect", "phishing")),
    ],
    "CWE-306": [  # missing authz → mass data exfil
        ("CWE-306", "Missing authz → mass data exfiltration",
         Severity.HIGH, ("chain", "authz", "exfil")),
    ],
    "CWE-639": [  # IDOR → vertical escalation
        ("CWE-639", "IDOR → vertical privilege escalation",
         Severity.HIGH, ("chain", "idor", "privesc")),
    ],
}


@dataclass
class ChainStep:
    """One node in an attack chain."""

    finding_id: str
    derived_cwe: str | None
    derived_title: str
    severity: Severity
    confidence: Confidence
    prereq_ids: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    def to_finding(self, engine: str = "redteam") -> Finding:
        return Finding(
            id=f"redteam.chain:{self.finding_id}:{self.derived_cwe or 'unknown'}",
            engine=engine,
            rule_id="redteam.chain.step",
            title=self.derived_title,
            severity=self.severity,
            confidence=self.confidence,
            description=(
                f"Chained step derived from {self.finding_id}; "
                f"prereqs={self.prereq_ids}."
            ),
            evidence=[f"derived_cwe={self.derived_cwe}",
                      f"prereqs={','.join(self.prereq_ids) or 'none'}"],
            cwe=self.derived_cwe,
            remediation="Break the chain by remediating the highest-severity prereq.",
            tags=self.tags + ["chain"],
        )


def _confidence_from_prereqs(prereqs: list[Finding]) -> Confidence:
    """Chain confidence is bounded by the weakest prereq."""
    if not prereqs:
        return Confidence.SIMULATED
    if all(f.confidence == Confidence.VERIFIED_LOCAL for f in prereqs):
        return Confidence.SIMULATED  # still simulated — derivation, not exploitation
    return Confidence.SIMULATED


def _severity_cap(base: Severity, prereqs: list[Finding]) -> Severity:
    """Never silently escalate beyond verified prereqs support."""
    # At least one unverified prereq → cap at HIGH.
    if (base == Severity.CRITICAL and
            not all(f.confidence == Confidence.VERIFIED_LOCAL for f in prereqs)):
        return Severity.HIGH
    return base


def build_chains(findings: list[Finding]) -> list[ChainStep]:
    """Build attack chains from a flat list of findings."""
    if not findings:
        return []

    # Index findings by CWE for quick prereq lookup.
    by_cwe: dict[str, list[Finding]] = {}
    by_id: dict[str, Finding] = {}
    for f in findings:
        by_id[f.id] = f
        if f.cwe:
            by_cwe.setdefault(f.cwe, []).append(f)

    seen_pairs: set[tuple[str, str]] = set()
    chains: list[ChainStep] = []
    for prereq_cwe, followups in _EDGES.items():
        prereqs = by_cwe.get(prereq_cwe, [])
        if not prereqs:
            continue
        for prereq in prereqs:
            for result_cwe, title, sev_cap, tags in followups:
                pair_key = (prereq.id, result_cwe)
                if pair_key in seen_pairs:
                    continue
                seen_pairs.add(pair_key)

                # Does the resultant CWE have an existing finding? If so, the
                # chain is grounded in evidence; otherwise it's a projected step.
                grounded = by_cwe.get(result_cwe, [])
                prereq_ids = [prereq.id] + [g.id for g in grounded]
                confidence = (
                    Confidence.SIMULATED if grounded else Confidence.SIMULATED
                )
                # Cap severity unless every prereq is verified_local.
                final_sev = _severity_cap(sev_cap, [prereq, *grounded])
                chains.append(ChainStep(
                    finding_id=prereq.id,
                    derived_cwe=result_cwe,
                    derived_title=title,
                    severity=final_sev,
                    confidence=confidence,
                    prereq_ids=prereq_ids,
                    tags=list(tags),
                ))
    # Order by severity desc then by derived_cwe for stable output.
    sev_order = {
        Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
        Severity.LOW: 3, Severity.INFO: 4,
    }
    chains.sort(key=lambda c: (sev_order[c.severity], c.derived_cwe or ""))
    return chains


def chains_to_findings(chains: list[ChainStep], engine: str = "redteam") -> list[Finding]:
    """Materialize chain steps as Finding objects."""
    return [c.to_finding(engine=engine) for c in chains]


__all__ = ["ChainStep", "build_chains", "chains_to_findings"]
