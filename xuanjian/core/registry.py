"""Engine registry — name → Engine subclass, lazily discovered from ``xuanjian.engines``.

Discovery is lazy and fail-safe: if ``xuanjian.engines.ENGINES`` cannot be imported
(engines not yet written by another agent), the registry silently returns an empty
list instead of crashing the core.
"""
from __future__ import annotations

import logging

from .contracts import Engine

log = logging.getLogger(__name__)

_REGISTRY: dict[str, type[Engine]] = {}
_DISCOVERED: bool = False


def register(cls: type[Engine]) -> type[Engine]:
    """Register an ``Engine`` subclass under its ``name``. Usable as a decorator."""
    name = getattr(cls, "name", cls.__name__) or cls.__name__
    _REGISTRY[name] = cls
    log.debug("registered engine: %s", name)
    return cls


def _discover() -> None:
    """Import ``xuanjian.engines.ENGINES`` once and register every class. Failures are non-fatal."""
    global _DISCOVERED
    if _DISCOVERED:
        return
    _DISCOVERED = True
    try:
        from ..engines import ENGINES  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001 — engines may not exist yet
        log.info("engine discovery skipped (engines not available yet): %s", exc)
        return
    for cls in ENGINES:
        try:
            register(cls)
        except Exception as exc:  # noqa: BLE001
            log.warning("failed to register engine %r: %s", cls, exc)


def get(name: str) -> Engine | None:
    """Return a fresh instance of the named engine, or ``None`` if unknown."""
    _discover()
    cls = _REGISTRY.get(name)
    return cls() if cls is not None else None


def all_engines() -> list[type[Engine]]:
    """Return all registered engine classes (triggers discovery)."""
    _discover()
    return list(_REGISTRY.values())


def available_engines() -> list[str]:
    """Return names of engines whose ``is_available()`` is True. Never raises."""
    _discover()
    out: list[str] = []
    for cls in _REGISTRY.values():
        try:
            inst = cls()
            if inst.is_available():
                out.append(inst.name)
        except Exception:  # noqa: BLE001 — one broken engine must not hide others
            continue
    return out


__all__ = ["register", "get", "all_engines", "available_engines"]
