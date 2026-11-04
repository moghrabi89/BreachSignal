"""
Local development / bare-metal launcher.

Usage:
    python run_server.py [--host 127.0.0.1] [--port 8000] [--reload]
"""
from __future__ import annotations

import argparse

import uvicorn

from backend.config import load_settings
from backend.logging_config import configure_logging


def main() -> None:
    settings = load_settings()
    parser = argparse.ArgumentParser(description="Run the BreachSignal API")
    parser.add_argument("--host", default=settings.host)
    parser.add_argument("--port", type=int, default=settings.port)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    configure_logging(settings.log_level)
    if settings.generated_api_key:
        print("\n" + "=" * 72)
        print("DEVELOPMENT API KEY (set BREACHSIGNAL_API_KEY in .env to persist):")
        print(settings.api_key)
        print("=" * 72 + "\n")

    uvicorn.run(
        "backend.asgi:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_config=None,
    )


if __name__ == "__main__":
    main()
