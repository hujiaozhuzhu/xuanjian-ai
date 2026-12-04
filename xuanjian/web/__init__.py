"""xuanjian web — FastAPI control + feedback console, zero-build SPA.

Run with::

    python -m xuanjian.web

Or programmatically::

    from xuanjian.web.app import create_app
    app = create_app()
"""
from xuanjian.web.app import create_app, get_settings
from xuanjian.web.events import EventBus, get_bus, publish

__all__ = ["create_app", "get_settings", "EventBus", "get_bus", "publish"]
