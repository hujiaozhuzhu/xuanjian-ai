"""xuanjian.engines — pluggable, isolated, gracefully-degrading adapters.

The :data:`ENGINES` list is the canonical registry consumed by the pipeline.
Each import is wrapped in try/except so a missing optional dependency (e.g.
``frida`` for the mobile extras) cannot break unrelated engines — the failing
class simply is omitted from the list.
"""
from __future__ import annotations

import logging

log = logging.getLogger(__name__)

ENGINES: list[type] = []

# Static — builtin SAST with no external deps. Always present.
try:
    from xuanjian.engines.static.engine import StaticEngine
    ENGINES.append(StaticEngine)
except Exception as exc:  # noqa: BLE001 — keep loading other engines
    log.warning("static engine failed to load: %s", exc)

# Dynamic — needs only httpx (core dep). Always present.
try:
    from xuanjian.engines.dynamic.engine import DynamicEngine
    ENGINES.append(DynamicEngine)
except Exception as exc:  # noqa: BLE001
    log.warning("dynamic engine failed to load: %s", exc)

# Blackbox — needs only httpx. Always present.
try:
    from xuanjian.engines.blackbox.engine import BlackboxEngine
    ENGINES.append(BlackboxEngine)
except Exception as exc:  # noqa: BLE001
    log.warning("blackbox engine failed to load: %s", exc)

# Redteam — stdlib + httpx. Always present.
try:
    from xuanjian.engines.redteam.engine import RedteamEngine
    ENGINES.append(RedteamEngine)
except Exception as exc:  # noqa: BLE001
    log.warning("redteam engine failed to load: %s", exc)

# Mobile — builtin zip checks need only stdlib; apktool/jadx optional.
try:
    from xuanjian.engines.mobile.engine import MobileEngine
    ENGINES.append(MobileEngine)
except Exception as exc:  # noqa: BLE001
    log.warning("mobile engine failed to load: %s", exc)


__all__ = ["ENGINES"]
