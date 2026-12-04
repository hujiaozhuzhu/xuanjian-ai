"""SQLite storage via sqlmodel — persists scan metadata and finding records.

Tables:
    Scan          — one row per scan (id, targets, status, engines).
    FindingRecord — one row per Finding, fully serialized.

All datetime/enum fields are stored as ISO strings / enum values; JSON list fields
(``evidence``, ``tags``) are serialized to ``*_json`` columns. Round-trip helpers
convert between :class:`~xuanjian.core.contracts.Finding` and :class:`FindingRecord`.
"""
from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlmodel import Field, Session, SQLModel, create_engine, select

from .contracts import Confidence, Finding, Severity, Target

log = logging.getLogger(__name__)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _parse_dt(raw: str) -> datetime:
    try:
        return datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        return datetime.now(UTC)


# ---- models ----------------------------------------------------------------


class Scan(SQLModel, table=True):
    id: str = Field(primary_key=True)
    created_at: str = Field(default_factory=_now_iso)
    targets_json: str = "[]"
    status: str = "running"
    engines_json: str = "[]"


class FindingRecord(SQLModel, table=True):
    id: str = Field(primary_key=True)
    scan_id: str = Field(foreign_key="scan.id", index=True)
    engine: str
    rule_id: str
    title: str
    severity: str
    confidence: str
    target: str | None = None
    file: str | None = None
    line: int | None = None
    end_line: int | None = None
    snippet: str | None = None
    description: str = ""
    evidence_json: str = "[]"
    cwe: str | None = None
    owasp: str | None = None
    remediation: str = ""
    poc: str | None = None
    tags_json: str = "[]"
    created_at: str = Field(default_factory=_now_iso)


# ---- helpers ---------------------------------------------------------------


def _targets_to_json(targets: list[Target]) -> str:
    return json.dumps([t.model_dump(mode="json") for t in targets], ensure_ascii=False)


def _json_to_targets(raw: str) -> list[Target]:
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return []
    return [Target(**d) for d in data]


def _finding_to_record(f: Finding, scan_id: str) -> FindingRecord:
    return FindingRecord(
        id=f.id,
        scan_id=scan_id,
        engine=f.engine,
        rule_id=f.rule_id,
        title=f.title,
        severity=f.severity.value,
        confidence=f.confidence.value,
        target=f.target,
        file=f.file,
        line=f.line,
        end_line=f.end_line,
        snippet=f.snippet,
        description=f.description,
        evidence_json=json.dumps(f.evidence, ensure_ascii=False),
        cwe=f.cwe,
        owasp=f.owasp,
        remediation=f.remediation,
        poc=f.poc,
        tags_json=json.dumps(f.tags, ensure_ascii=False),
        created_at=f.created_at.isoformat(),
    )


def _record_to_finding(rec: FindingRecord) -> Finding:
    return Finding(
        id=rec.id,
        engine=rec.engine,
        rule_id=rec.rule_id,
        title=rec.title,
        severity=Severity(rec.severity),
        confidence=Confidence(rec.confidence),
        target=rec.target,
        file=rec.file,
        line=rec.line,
        end_line=rec.end_line,
        snippet=rec.snippet,
        description=rec.description,
        evidence=json.loads(rec.evidence_json) if rec.evidence_json else [],
        cwe=rec.cwe,
        owasp=rec.owasp,
        remediation=rec.remediation,
        poc=rec.poc,
        tags=json.loads(rec.tags_json) if rec.tags_json else [],
        created_at=_parse_dt(rec.created_at),
    )


# ---- storage ---------------------------------------------------------------


class Storage:
    """Thin wrapper around a sqlite/sqlmodel engine. Thread-unsafe by design."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._engine = create_engine(f"sqlite:///{self.db_path}", echo=False)
        SQLModel.metadata.create_all(self._engine)

    # -- scan ---------------------------------------------------------------
    def create_scan(
        self, scan_id: str, targets: list[Target], engines: list[str]
    ) -> str:
        with Session(self._engine) as session:
            existing = session.get(Scan, scan_id)
            if existing is not None:
                return scan_id
            session.add(
                Scan(
                    id=scan_id,
                    targets_json=_targets_to_json(targets),
                    engines_json=json.dumps(engines, ensure_ascii=False),
                    status="running",
                )
            )
            session.commit()
        return scan_id

    def update_scan_status(self, scan_id: str, status: str) -> None:
        with Session(self._engine) as session:
            row = session.get(Scan, scan_id)
            if row is None:
                return
            row.status = status
            session.add(row)
            session.commit()

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with Session(self._engine) as session:
            row = session.get(Scan, scan_id)
            if row is None:
                return None
            return {
                "id": row.id,
                "created_at": _parse_dt(row.created_at),
                "status": row.status,
                "engines": json.loads(row.engines_json) if row.engines_json else [],
                "targets": [t for t in _json_to_targets(row.targets_json)],
            }

    def list_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        with Session(self._engine) as session:
            rows = session.exec(
                select(Scan).order_by(Scan.created_at.desc()).limit(limit)
            ).all()
            return [
                {
                    "id": r.id,
                    "created_at": _parse_dt(r.created_at),
                    "status": r.status,
                    "engines": json.loads(r.engines_json) if r.engines_json else [],
                }
                for r in rows
            ]

    # -- findings -----------------------------------------------------------
    def add_findings(self, scan_id: str, findings: list[Finding]) -> None:
        if not findings:
            return
        with Session(self._engine) as session:
            for f in findings:
                session.add(_finding_to_record(f, scan_id))
            session.commit()

    def get_findings(
        self, scan_id: str, severity_filter: Severity | None = None
    ) -> list[Finding]:
        with Session(self._engine) as session:
            stmt = select(FindingRecord).where(FindingRecord.scan_id == scan_id)
            if severity_filter is not None:
                stmt = stmt.where(FindingRecord.severity == severity_filter.value)
            rows = session.exec(stmt).all()
            return [_record_to_finding(r) for r in rows]


__all__ = ["Storage", "Scan", "FindingRecord"]
