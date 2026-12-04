"""Round-trip tests for xuanjian.core.storage.

Sample data uses codenames: 10.0.0.x IPs, example.com,
<CLIENT> placeholder — never real fingerprints.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from xuanjian.core.contracts import (
    Confidence,
    Finding,
    Severity,
    Target,
    TargetKind,
)
from xuanjian.core.storage import Storage


@pytest.fixture
def storage(tmp_path: Path) -> Storage:
    return Storage(tmp_path / "test_xuanjian.db")


def _sample_findings(scan_id: str) -> list[Finding]:
    return [
        Finding(
            id=f"{scan_id}-f1",
            engine="semgrep",
            rule_id="SEC-001",
            title="Hardcoded secret in <CLIENT> module",
            severity=Severity.CRITICAL,
            confidence=Confidence.VERIFIED_LOCAL,
            target="10.0.0.50:8080",
            file="app/config.py",
            line=42,
            description="A <KEY-REDACTED> style token was found.",
            evidence=["line 42: token = '<KEY-REDACTED>'"],
            cwe="CWE-798",
            owasp="A05",
            remediation="Move secrets to env vars.",
            tags=["secret", "<CLIENT>"],
        ),
        Finding(
            id=f"{scan_id}-f2",
            engine="semgrep",
            rule_id="SEC-042",
            title="Weak crypto on https://example.com",
            severity=Severity.LOW,
            confidence=Confidence.SIMULATED,
            target="https://example.com",
            file=None,
            description="TLS config allows weak ciphers.",
            tags=["tls"],
        ),
    ]


def test_create_and_get_scan(storage: Storage) -> None:
    targets = [Target(kind=TargetKind.HOST, url="10.0.0.50:8080")]
    sid = storage.create_scan("scan-1", targets, ["semgrep", "good"])
    assert sid == "scan-1"
    got = storage.get_scan("scan-1")
    assert got is not None
    assert got["id"] == "scan-1"
    assert got["status"] == "running"
    assert got["engines"] == ["semgrep", "good"]
    assert len(got["targets"]) == 1
    assert got["targets"][0].kind == TargetKind.HOST


def test_update_scan_status(storage: Storage) -> None:
    storage.create_scan("scan-2", [], [])
    storage.update_scan_status("scan-2", "done")
    got = storage.get_scan("scan-2")
    assert got is not None
    assert got["status"] == "done"


def test_add_and_get_findings(storage: Storage) -> None:
    storage.create_scan("scan-3", [], ["semgrep"])
    findings = _sample_findings("scan-3")
    storage.add_findings("scan-3", findings)
    got = storage.get_findings("scan-3")
    assert len(got) == 2
    # field round-trip
    f1 = next(f for f in got if f.id == "scan-3-f1")
    assert f1.severity == Severity.CRITICAL
    assert f1.confidence == Confidence.VERIFIED_LOCAL
    assert f1.line == 42
    assert f1.cwe == "CWE-798"
    assert "<KEY-REDACTED>" in f1.evidence[0]
    assert "<CLIENT>" in f1.tags


def test_get_findings_severity_filter(storage: Storage) -> None:
    storage.create_scan("scan-4", [], ["semgrep"])
    storage.add_findings("scan-4", _sample_findings("scan-4"))
    only_critical = storage.get_findings("scan-4", severity_filter=Severity.CRITICAL)
    assert len(only_critical) == 1
    assert only_critical[0].severity == Severity.CRITICAL
    only_low = storage.get_findings("scan-4", severity_filter=Severity.LOW)
    assert len(only_low) == 1
    assert only_low[0].title.startswith("Weak crypto")


def test_list_scans(storage: Storage) -> None:
    storage.create_scan("scan-a", [], [])
    storage.create_scan("scan-b", [], [])
    rows = storage.list_scans(limit=10)
    assert len(rows) == 2
    ids = {r["id"] for r in rows}
    assert ids == {"scan-a", "scan-b"}


def test_get_scan_missing(storage: Storage) -> None:
    assert storage.get_scan("nope") is None


def test_get_findings_empty(storage: Storage) -> None:
    storage.create_scan("scan-empty", [], [])
    assert storage.get_findings("scan-empty") == []


def test_create_scan_idempotent(storage: Storage) -> None:
    storage.create_scan("scan-dup", [Target(kind=TargetKind.SOURCE, path="<CLIENT>/src")], ["e1"])
    # second call must not raise nor duplicate
    storage.create_scan("scan-dup", [], [])
    rows = storage.list_scans()
    assert len(rows) == 1
