"""Pipeline orchestrator — isolated, retrying, streaming engine execution.

Design:
    * ``run`` is a **generator** that yields :class:`Finding` instances as each
      engine produces them, so CLI/web can render progress in real time.
      ``list(pipeline.run(ctx))`` materializes the full set.
    * Every engine is wrapped in try/except — one crash never aborts the scan;
      instead a single ``MANUAL_REQUIRED`` finding is yielded describing the skip.
    * ``is_available()`` == False degrades to ``Progress(phase="skipped")`` plus a
      MANUAL_REQUIRED finding ("external tool missing, skipped").
    * External-tool failures (subprocess / network) get **exponential-backoff
      retry** (up to 3 attempts). Retry only happens when no findings have been
      yielded yet for that engine, avoiding duplicate output.
    * Results are persisted to :class:`~xuanjian.core.storage.Storage`.
"""
from __future__ import annotations

import logging
import subprocess
import time
import uuid
from collections.abc import Generator, Iterable
from typing import Any

from . import registry
from .config import get_settings
from .contracts import (
    Confidence,
    Engine,
    EngineError,
    Finding,
    Progress,
    ScanContext,
    Severity,
)
from .storage import Storage

log = logging.getLogger(__name__)

_MAX_RETRIES = 3
_DEFAULT_BACKOFF = 0.2  # seconds; overridden by ctx.options["retry_backoff_base"]


# ---- internals -------------------------------------------------------------


def _emit(
    emit: Any,
    scan_id: str,
    engine: str,
    phase: str,
    current: int = 0,
    total: int = 0,
    message: str = "",
) -> None:
    """Best-effort progress emission; never raises."""
    if emit is None:
        return
    try:
        emit(
            Progress(
                scan_id=scan_id,
                engine=engine,
                phase=phase,
                current=current,
                total=total,
                message=message,
            )
        )
    except Exception as exc:  # noqa: BLE001 — emitter must not break the scan
        log.warning("progress emitter failed: %s", exc)


def _is_retryable(exc: Exception) -> bool:
    """True for subprocess / network / OS level failures worth retrying."""
    if isinstance(exc, (OSError, subprocess.SubprocessError)):
        return True
    try:
        import httpx

        if isinstance(exc, httpx.HTTPError):
            return True
    except ImportError:
        pass
    return False


def _skip_finding(ctx: ScanContext, engine: str, reason: str) -> Finding:
    """Build a MANUAL_REQUIRED finding describing a skip / degradation."""
    return Finding(
        id=f"skip-{engine}-{uuid.uuid4().hex[:8]}",
        engine=engine,
        rule_id="xuanjian.engine.skipped",
        title=f"Engine '{engine}' skipped: {reason}",
        severity=Severity.INFO,
        confidence=Confidence.MANUAL_REQUIRED,
        target=ctx.targets[0].url or ctx.targets[0].path if ctx.targets else None,
        description=f"Engine '{engine}' was not executed ({reason}). Manual review required.",
        remediation="Install/configure the external tool backing this engine and re-run.",
        tags=["skipped", "manual-required"],
    )


def _error_finding(ctx: ScanContext, engine: str, exc: Exception) -> Finding:
    """Build a MANUAL_REQUIRED finding describing an engine crash."""
    return Finding(
        id=f"err-{engine}-{uuid.uuid4().hex[:8]}",
        engine=engine,
        rule_id="xuanjian.engine.error",
        title=f"Engine '{engine}' raised an error",
        severity=Severity.INFO,
        confidence=Confidence.MANUAL_REQUIRED,
        target=ctx.targets[0].url or ctx.targets[0].path if ctx.targets else None,
        description=f"{type(exc).__name__}: {exc}",
        remediation="Inspect logs, fix the engine or its inputs, then re-run the scan.",
        tags=["error", "manual-required"],
    )


def _run_engine(
    engine: Engine,
    ctx: ScanContext,
    emit: Any,
) -> Generator[Finding, None, None]:
    """Drive a single engine with availability gate, retry and isolation."""
    name = engine.name
    # --- availability gate ---
    try:
        available = engine.is_available()
    except Exception as exc:  # noqa: BLE001
        log.warning("is_available crashed for %s: %s", name, exc)
        available = False

    if not available:
        _emit(emit, ctx.scan_id, name, "skipped", message="external tool missing")
        yield _skip_finding(ctx, name, "external tool missing")
        return

    # --- execute with retry ---
    backoff_base = float(ctx.options.get("retry_backoff_base", _DEFAULT_BACKOFF))
    yielded = 0
    attempt = 0
    _emit(emit, ctx.scan_id, name, "start")
    # engines call emit directly; guarantee a callable even when caller passed None
    engine_emit = emit if callable(emit) else (lambda _p: None)

    while attempt < _MAX_RETRIES:
        try:
            iterable: Iterable[Finding] = engine.run(ctx, engine_emit)
            for finding in iterable:
                yielded += 1
                yield finding
            _emit(emit, ctx.scan_id, name, "done", current=yielded, total=yielded)
            return
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:  # noqa: BLE001 — isolate every engine failure
            attempt += 1
            retryable = _is_retryable(exc)
            # retry only when nothing yielded yet and the error looks transient
            if retryable and attempt < _MAX_RETRIES and yielded == 0:
                delay = backoff_base * (2 ** (attempt - 1))
                log.info(
                    "retrying %s in %.2fs (attempt %d/%d): %s",
                    name, delay, attempt + 1, _MAX_RETRIES, exc,
                )
                _emit(
                    emit,
                    ctx.scan_id,
                    name,
                    "running",
                    message=f"retry {attempt}/{_MAX_RETRIES - 1} after {delay:.1f}s",
                )
                time.sleep(delay)
                continue
            log.error("engine %s failed: %s", name, exc)
            _emit(emit, ctx.scan_id, name, "error", message=str(exc))
            if yielded == 0:
                yield _error_finding(ctx, name, exc)
            return


# ---- public API ------------------------------------------------------------


class Pipeline:
    """Orchestrates engine execution for a :class:`ScanContext`.

    Parameters
    ----------
    storage:
        Optional pre-built :class:`Storage`. When ``None`` a default one is built
        from :func:`~xuanjian.core.config.get_settings`. Storage init failures are
        non-fatal — the scan still runs, just without persistence.
    """

    def __init__(self, storage: Storage | None = None) -> None:
        if storage is None:
            try:
                storage = Storage(get_settings().db_path)
            except Exception as exc:  # noqa: BLE001
                log.warning("storage init failed; running without persistence: %s", exc)
                storage = None
        self._storage = storage

    def run(
        self,
        ctx: ScanContext,
        emit: Any = None,
    ) -> Generator[Finding, None, None]:
        """Run ``ctx.engines`` in order, yielding findings as they arrive.

        Side effects:
            * emits :class:`Progress` via ``emit`` (start/running/done/error/skipped)
            * persists scan + findings to storage when available
            * creates workspace dir
        """
        ctx.workspace.mkdir(parents=True, exist_ok=True)
        if self._storage is not None:
            try:
                self._storage.create_scan(ctx.scan_id, ctx.targets, ctx.engines)
                self._storage.update_scan_status(ctx.scan_id, "running")
            except Exception as exc:  # noqa: BLE001
                log.warning("storage create_scan failed: %s", exc)

        final_status = "done"
        for name in ctx.engines:
            engine = registry.get(name)
            if engine is None:
                _emit(emit, ctx.scan_id, name, "skipped", message="engine not registered")
                skip = _skip_finding(ctx, name, "engine not registered")
                self._persist(ctx.scan_id, [skip])
                yield skip
                continue

            batch: list[Finding] = []
            try:
                for finding in _run_engine(engine, ctx, emit):
                    batch.append(finding)
                    yield finding
            except (KeyboardInterrupt, SystemExit):
                final_status = "interrupted"
                raise
            except Exception as exc:  # noqa: BLE001 — last-resort isolation
                final_status = "partial"
                err = _error_finding(ctx, name, exc)
                batch.append(err)
                yield err
            self._persist(ctx.scan_id, batch)

        if self._storage is not None:
            try:
                self._storage.update_scan_status(ctx.scan_id, final_status)
            except Exception as exc:  # noqa: BLE001
                log.warning("storage status update failed: %s", exc)

    def _persist(self, scan_id: str, findings: list[Finding]) -> None:
        if self._storage is None or not findings:
            return
        try:
            self._storage.add_findings(scan_id, findings)
        except Exception as exc:  # noqa: BLE001
            log.warning("storage add_findings failed: %s", exc)


__all__ = ["Pipeline", "EngineError"]
