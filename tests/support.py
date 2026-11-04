"""Shared stdlib-only test harness.

No pytest, httpx, requests or external network access is required. Every scan
in the suite disables the live surface/CT collectors and uses reserved
documentation domains only.
"""
from __future__ import annotations

import json
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

import uvicorn

from backend.config import PROJECT_ROOT, Settings, load_settings
from backend.main import create_app

TEST_API_KEY = "test-key-0123456789abcdef"


@dataclass
class Response:
    status: int
    headers: Dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class TestServer:
    def __init__(self, **overrides: Any) -> None:
        self.tempdir = tempfile.TemporaryDirectory(prefix="breachsignal-test-")
        root = Path(self.tempdir.name)
        defaults: Dict[str, Any] = {
            "db_path": root / "test.db",
            "audit_log_path": root / "audit.log",
            "frontend_dir": PROJECT_ROOT / "frontend",
            "api_key": TEST_API_KEY,
            "require_api_key": True,
            "log_level": "CRITICAL",
            "demo_mode": True,
            "seed_demo_data": False,
            "allow_real_targets_in_demo": False,
            "allowed_origins": ("http://allowed.test",),
            "allowed_hosts": ("127.0.0.1", "localhost"),
            "rate_limit_per_minute": 1000,
            "max_body_bytes": 1_048_576,
            "scan_timeout_seconds": 5.0,
            "outbound_timeout_seconds": 2.0,
            "webhook_allowed_hosts": (),
            "webhook_signing_secret": None,
            "metrics_public": False,
        }
        defaults.update(overrides)
        self.settings: Settings = load_settings(defaults)
        self.app = create_app(self.settings)
        self._server = uvicorn.Server(
            uvicorn.Config(
                self.app,
                host="127.0.0.1",
                port=0,
                log_config=None,
                log_level="CRITICAL",
                access_log=False,
            )
        )
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def __enter__(self) -> "TestServer":
        self._thread.start()
        deadline = time.time() + 15
        while time.time() < deadline:
            if self._server.started:
                break
            time.sleep(0.02)
        if not self._server.started:
            raise RuntimeError("Test server did not start")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=10)
        self.tempdir.cleanup()

    @property
    def port(self) -> int:
        return int(self._server.servers[0].sockets[0].getsockname()[1])

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        body: Any = None,
        key: Optional[str] = TEST_API_KEY,
        headers: Optional[Mapping[str, str]] = None,
        raw: bool = False,
    ) -> Response:
        if body is None:
            data = None
        elif raw or isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        else:
            data = json.dumps(body).encode("utf-8")
        request_headers: Dict[str, str] = {"Content-Type": "application/json"}
        if key:
            request_headers["X-API-Key"] = key
        if headers:
            request_headers.update(headers)
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            headers=request_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return Response(
                    response.status,
                    {key.lower(): value for key, value in response.headers.items()},
                    response.read(),
                )
        except urllib.error.HTTPError as exc:
            headers = {key.lower(): value for key, value in exc.headers.items()}
            body = exc.read()
            exc.close()
            return Response(exc.code, headers, body)
