"""Global async event bus for the web console.

Supports 9 event types (inherited from v3.1.0 plan):
``scan_progress`` / ``finding_new`` / ``scan_completed`` / ``system_status``
``engine_skipped`` / ``report_ready`` / ``config_changed`` / ``pentest_chain``
``mobile_unpacked``.

``publish()`` is async; ``subscribe()`` returns an async iterator that
yields events as they arrive. The WebSocket endpoint in :mod:`app` bridges
this to connected clients.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

# ---- event types ---------------------------------------------------------

EVENT_TYPES = frozenset(
    {
        "scan_progress",
        "finding_new",
        "scan_completed",
        "system_status",
        "engine_skipped",
        "report_ready",
        "config_changed",
        "pentest_chain",
        "mobile_unpacked",
    }
)


@dataclass
class Event:
    """A single event published to the bus."""

    type: str
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(tz=UTC).isoformat() + "Z")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, default=str)


class EventBus:
    """In-process async event bus with bounded replay buffer.

    New subscribers receive the last *replay_size* events on connect so
    page refreshes don't lose recent state.
    """

    def __init__(self, replay_size: int = 50) -> None:
        self._subscribers: list[asyncio.Queue[Event]] = []
        self._replay: deque[Event] = deque(maxlen=replay_size)
        self._lock = asyncio.Lock()

    async def publish(self, event_type: str, data: dict[str, Any] | None = None) -> Event:
        """Publish an event to all subscribers."""
        if event_type not in EVENT_TYPES:
            raise ValueError(f"Unknown event type: {event_type}. Valid: {EVENT_TYPES}")
        event = Event(type=event_type, data=data or {})
        self._replay.append(event)
        async with self._lock:
            for q in self._subscribers:
                with contextlib.suppress(asyncio.QueueFull):
                    q.put_nowait(event)
        return event

    async def subscribe(self) -> asyncio.Queue[Event]:
        """Subscribe to events. Returns a queue that yields :class:`Event`."""
        q: asyncio.Queue[Event] = asyncio.Queue(maxsize=200)
        # replay recent events
        for event in self._replay:
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                break
        async with self._lock:
            self._subscribers.append(q)
        return q

    async def unsubscribe(self, q: asyncio.Queue[Event]) -> None:
        """Remove a subscriber queue."""
        async with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def subscriber_count(self) -> int:
        """Return the number of active subscribers."""
        return len(self._subscribers)


# ---- singleton -----------------------------------------------------------

_bus: EventBus | None = None


def get_bus() -> EventBus:
    """Get the global event bus singleton."""
    global _bus
    if _bus is None:
        _bus = EventBus()
    return _bus


async def publish(event_type: str, data: dict[str, Any] | None = None) -> Event:
    """Publish to the global bus."""
    return await get_bus().publish(event_type, data)


__all__ = [
    "EVENT_TYPES",
    "Event",
    "EventBus",
    "get_bus",
    "publish",
]
