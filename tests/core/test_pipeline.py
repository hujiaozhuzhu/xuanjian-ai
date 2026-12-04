"""Pipeline tests — engine isolation, graceful skip, progress emission, retry.

Uses stub Engine subclasses defined inline. Sample data uses codenames
(10.0.0.x, example.com, <CLIENT>, <KEY-REDACTED>).
"""
from __future__ import annotations

import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest

from xuanjian.core import registry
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
from xuanjian.core.pipeline import Pipeline
from xuanjian.core.storage import Storage

# ---- stub engines ----------------------------------------------------------


class _GoodEngine(Engine):
    name = "good"

    def capabilities(self) -> list[str]:
        return ["sast"]

    def is_available(self) -> bool:
        return True

    def run(self, ctx: ScanContext, emit: Any) -> Iterable[Finding]:
        emit(Progress(scan_id=ctx.scan_id, engine="good", phase="running", current=1, total=1))
        yield Finding(
            id="f-good-1",
            engine="good",
            rule_id="R-100",
            title="SQLi in <CLIENT> login handler",
            severity=Severity.HIGH,
            confidence=Confidence.VERIFIED_LOCAL,
            target="https://example.com",
            file="app/login.py",
            line=17,
            description="Unparameterized query on 10.0.0.50 backend.",
        )


class _CrashEngine(Engine):
    name = "crash"

    def capabilities(self) -> list[str]:
        return ["sast"]

    def is_available(self) -> bool:
        return True

    def run(self, ctx: ScanContext, emit: Any) -> Iterable[Finding]:
        raise RuntimeError("engine boom")


class _AbsentEngine(Engine):
    """is_available() == False → must be skipped gracefully."""

    name = "absent"

    def capabilities(self) -> list[str]:
        return ["sast"]

    def is_available(self) -> bool:
        return False

    def run(self, ctx: ScanContext, emit: Any) -> Iterable[Finding]:
        yield from ()


class _FlakyEngine(Engine):
    """Raises a retryable OSError on first call, succeeds on second."""

    name = "flaky"

    def __init__(self) -> None:
        self._calls = 0

    def capabilities(self) -> list[str]:
        return ["sast"]

    def is_available(self) -> bool:
        return True

    def run(self, ctx: ScanContext, emit: Any) -> Iterable[Finding]:
        self._calls += 1
        if self._calls < 2:
            raise OSError("transient network blip")
        yield Finding(
            id="f-flaky-1",
            engine="flaky",
            rule_id="R-200",
            title="Open redirect on https://example.com",
            severity=Severity.MEDIUM,
            confidence=Confidence.VERIFIED_LOCAL,
            target="https://example.com",
        )


class _AlwaysFailingEngine(Engine):
    """Raises a retryable error every time → exhausts retries, yields error finding."""

    name = "alwaysfail"

    def capabilities(self) -> list[str]:
        return ["sast"]

    def is_available(self) -> bool:
        return True

    def run(self, ctx: ScanContext, emit: Any) -> Iterable[Finding]:
        raise subprocess.SubprocessError("tool crashed")


# ---- fixtures --------------------------------------------------------------


@pytest.fixture(autouse=True)
def _register_stubs() -> Any:
    """Register stub engines before each test (idempotent overwrites)."""
    for cls in (_GoodEngine, _CrashEngine, _AbsentEngine, _FlakyEngine, _AlwaysFailingEngine):
        registry.register(cls)
    yield


@pytest.fixture
def tmp_workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    return ws


@pytest.fixture
def tmp_db(tmp_path: Path) -> Path:
    return tmp_path / "pipeline.db"


def _ctx(scan_id: str, engines: list[str], ws: Path) -> ScanContext:
    return ScanContext(
        scan_id=scan_id,
        targets=[Target(kind=TargetKind.URL, url="https://example.com")],
        engines=engines,
        workspace=ws,
        options={"retry_backoff_base": 0.01},
    )


# ---- tests -----------------------------------------------------------------


def test_isolation_crash_does_not_break_good(tmp_workspace: Path, tmp_db: Path) -> None:
    """One engine crashing must not abort the other."""
    pipe = Pipeline(storage=Storage(tmp_db))
    findings = list(pipe.run(_ctx("s1", ["crash", "good"], tmp_workspace)))
    engines = {f.engine for f in findings}
    assert "good" in engines  # good engine still ran
    assert "crash" in engines  # crash recorded as a finding
    good = [f for f in findings if f.engine == "good"]
    assert len(good) == 1
    assert good[0].rule_id == "R-100"


def test_crash_yields_manual_required_finding(tmp_workspace: Path, tmp_db: Path) -> None:
    pipe = Pipeline(storage=Storage(tmp_db))
    findings = list(pipe.run(_ctx("s2", ["crash"], tmp_workspace)))
    assert len(findings) == 1
    f = findings[0]
    assert f.engine == "crash"
    assert f.confidence == Confidence.MANUAL_REQUIRED
    assert f.severity == Severity.INFO
    assert "error" in f.tags or "manual-required" in f.tags


def test_unavailable_engine_skipped(tmp_workspace: Path, tmp_db: Path) -> None:
    pipe = Pipeline(storage=Storage(tmp_db))
    findings = list(pipe.run(_ctx("s3", ["absent"], tmp_workspace)))
    assert len(findings) == 1
    f = findings[0]
    assert f.engine == "absent"
    assert f.confidence == Confidence.MANUAL_REQUIRED
    assert "skipped" in f.tags


def test_progress_emission(tmp_workspace: Path, tmp_db: Path) -> None:
    pipe = Pipeline(storage=Storage(tmp_db))
    progresses: list[Progress] = []
    ctx = _ctx("s4", ["good"], tmp_workspace)
    list(pipe.run(ctx, emit=progresses.append))
    phases = [p.engine + ":" + p.phase for p in progresses]
    assert any("good:start" in p for p in phases)
    assert any("good:running" in p for p in phases)
    assert any("good:done" in p for p in phases)


def test_skipped_emits_skipped_progress(tmp_workspace: Path, tmp_db: Path) -> None:
    pipe = Pipeline(storage=Storage(tmp_db))
    progresses: list[Progress] = []
    list(pipe.run(_ctx("s5", ["absent"], tmp_workspace), emit=progresses.append))
    assert any(p.phase == "skipped" and p.engine == "absent" for p in progresses)


def test_retry_succeeds_after_transient_failure(tmp_workspace: Path, tmp_db: Path) -> None:
    pipe = Pipeline(storage=Storage(tmp_db))
    findings = list(pipe.run(_ctx("s6", ["flaky"], tmp_workspace)))
    assert len(findings) == 1
    assert findings[0].engine == "flaky"
    assert findings[0].rule_id == "R-200"


def test_retry_exhausted_yields_error_finding(tmp_workspace: Path, tmp_db: Path) -> None:
    pipe = Pipeline(storage=Storage(tmp_db))
    findings = list(pipe.run(_ctx("s7", ["alwaysfail"], tmp_workspace)))
    assert len(findings) == 1
    f = findings[0]
    assert f.engine == "alwaysfail"
    assert f.confidence == Confidence.MANUAL_REQUIRED


def test_unknown_engine_skipped(tmp_workspace: Path, tmp_db: Path) -> None:
    pipe = Pipeline(storage=Storage(tmp_db))
    findings = list(pipe.run(_ctx("s8", ["does-not-exist"], tmp_workspace)))
    assert len(findings) == 1
    assert findings[0].confidence == Confidence.MANUAL_REQUIRED
    assert "skipped" in findings[0].tags


def test_results_persisted_to_storage(tmp_workspace: Path, tmp_db: Path) -> None:
    storage = Storage(tmp_db)
    pipe = Pipeline(storage=storage)
    ctx = _ctx("s9", ["good", "absent"], tmp_workspace)
    list(pipe.run(ctx))
    scan = storage.get_scan("s9")
    assert scan is not None
    assert scan["status"] == "done"
    persisted = storage.get_findings("s9")
    assert len(persisted) == 2  # 1 from good + 1 skip from absent


def test_scan_status_partial_on_crash(tmp_workspace: Path, tmp_db: Path) -> None:
    storage = Storage(tmp_db)
    pipe = Pipeline(storage=storage)
    list(pipe.run(_ctx("s10", ["crash"], tmp_workspace)))
    scan = storage.get_scan("s10")
    assert scan is not None
    # crash is isolated → scan still completes as "done" (engine error is recorded, not scan failure)
    assert scan["status"] == "done"
