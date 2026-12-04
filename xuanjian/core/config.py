"""xuanjian configuration — environment-driven, no secrets in code."""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel

from .contracts import Confidence


class Settings(BaseModel):
    workspace: Path = Path(".xuanjian-runs")
    db_path: Path = Path(".xuanjian-runs/xuanjian.db")
    api_key: str = ""  # XUANJIAN_API_KEY env (web/mcp auth)
    web_host: str = "127.0.0.1"  # bind loopback only by default
    web_port: int = 18080
    enable_poc_gen: bool = False  # red-team PoC generation default OFF (safety)
    confidence_floor: Confidence = Confidence.MANUAL_REQUIRED

    @classmethod
    def load(cls) -> Settings:
        return cls(
            workspace=Path(os.getenv("XUANJIAN_WORKSPACE", ".xuanjian-runs")),
            db_path=Path(os.getenv("XUANJIAN_DB", ".xuanjian-runs/xuanjian.db")),
            api_key=os.getenv("XUANJIAN_API_KEY", ""),
            web_host=os.getenv("XUANJIAN_WEB_HOST", "127.0.0.1"),
            web_port=int(os.getenv("XUANJIAN_WEB_PORT", "18080")),
            enable_poc_gen=os.getenv("XUANJIAN_ENABLE_POC", "0") in ("1", "true", "yes"),
        )


@lru_cache
def get_settings() -> Settings:
    return Settings.load()


__all__ = ["Settings", "get_settings"]
