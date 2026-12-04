"""xuanjian core contracts — the stable API every engine and consumer builds against.

Design tenets
-------------
- Strong typing via pydantic v2.
- Honest labeling: every Finding carries a Confidence tri-state
  (verified_local / simulated / manual_required). No downstream layer
  (CLI, MCP, web, report) may promote a lower-confidence result to a higher one.
- Engines are isolated: one engine crashing must never abort the whole scan.
- External tools are optional: ``Engine.is_available()`` gates execution;
  missing tools degrade gracefully (yield a single MANUAL_REQUIRED finding
  describing the skip) instead of raising.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

# ---- enums ---------------------------------------------------------------


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    """Honest-labeling tri-state. Never silently promoted upstream."""

    VERIFIED_LOCAL = "verified_local"  # reproduced / executed / verified locally
    SIMULATED = "simulated"  # reasoned but not executed
    MANUAL_REQUIRED = "manual_required"  # needs human confirmation


class TargetKind(StrEnum):
    SOURCE = "source"  # source tree / file
    URL = "url"  # web endpoint (black-box / dynamic)
    HOST = "host"  # host:port (red-team recon)
    APK = "apk"  # android package
    IPA = "ipa"  # ios package
    BINARY = "binary"  # compiled binary / ELF / PE


# ---- models --------------------------------------------------------------


class Target(BaseModel):
    kind: TargetKind
    path: str | None = None
    url: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str
    engine: str
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence = Confidence.MANUAL_REQUIRED
    target: str | None = None  # which target this finding is against
    file: str | None = None
    line: int | None = None
    end_line: int | None = None
    snippet: str | None = None
    description: str = ""
    evidence: list[str] = Field(default_factory=list)
    cwe: str | None = None
    owasp: str | None = None
    remediation: str = ""
    poc: str | None = None  # proof-of-concept (text/markdown)
    tags: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ScanContext(BaseModel):
    scan_id: str
    targets: list[Target]
    engines: list[str]  # engine names to run
    options: dict[str, Any] = Field(default_factory=dict)
    workspace: Path = Field(default=Path(".xuanjian-runs"))

    model_config = {"arbitrary_types_allowed": True}


class Progress(BaseModel):
    scan_id: str
    engine: str
    phase: str  # "start" | "running" | "done" | "error" | "skipped"
    current: int = 0
    total: int = 0
    message: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


# ---- engine contract -----------------------------------------------------

ProgressEmitter = Callable[[Progress], None]


class Engine(ABC):
    """Base class for every xuanjian engine.

    Subclasses MUST set ``name`` and implement ``capabilities``,
    ``is_available``, ``run``. ``run`` yields :class:`Finding` instances and
    reports progress via ``emit``. Never raise a fatal exception out of
    ``run`` — wrap external-tool failures and yield nothing or a single
    MANUAL_REQUIRED finding describing the skip.
    """

    name: str = "base"

    @abstractmethod
    def capabilities(self) -> list[str]:
        """Return capability tags, e.g. ['sast', 'java', 'weak-crypto']."""

    @abstractmethod
    def is_available(self) -> bool:
        """True if all required external tools are present. False → graceful skip."""

    @abstractmethod
    def run(self, ctx: ScanContext, emit: ProgressEmitter) -> Iterable[Finding]:
        """Execute against ``ctx.targets``, emit progress, yield findings."""


class EngineError(Exception):
    """Non-fatal engine failure. The pipeline catches and records it."""


__all__ = [
    "Severity",
    "Confidence",
    "TargetKind",
    "Target",
    "Finding",
    "ScanContext",
    "Progress",
    "Engine",
    "EngineError",
    "ProgressEmitter",
]
