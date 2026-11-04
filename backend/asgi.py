"""ASGI entrypoint used by uvicorn and Docker."""

from __future__ import annotations

from backend.config import load_settings
from backend.logging_config import configure_logging
from backend.main import create_app

_settings = load_settings()
configure_logging(_settings.log_level)
app = create_app(_settings)
