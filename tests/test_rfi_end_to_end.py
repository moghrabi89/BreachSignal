"""Closed-loop RFI and retest-scope integration tests.

The RFI test uses two local HTTP servers: an authorized target fixture and an
operator-controlled remote canary fixture. No third-party target is contacted.
"""

from __future__ import annotations

import asyncio
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from backend.adaptive.graph import EvidenceGraphService
from backend.adaptive.input_surface import InputLocation, InputParameter
from backend.adaptive.normalizer import ObservationNormalizer
from backend.adaptive.workers.retest_executor import _default_executor
from backend.collectors.registry import run_adaptive_collector
from backend.config import Settings
from backend.database import Database


class _Server:
    def __init__(self, handler: type[BaseHTTPRequestHandler]) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_Server":
        self.thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)

    @property
    def url(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"


class _QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        del format, args


class RfiEndToEndTests(unittest.TestCase):
    def test_real_remote_canary_target_to_sqlite(self) -> None:
        marker = "BS_RFI_REMOTE_EXECUTION_CANARY_4C7D"

        class Canary(_QuietHandler):
            def do_GET(self) -> None:
                body = marker.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with _Server(Canary) as canary:
            canary_url = f"{canary.url}/controlled-rfi-canary.txt"

            class VulnerableIncludeTarget(_QuietHandler):
                def do_GET(self) -> None:
                    params = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                    include_url = (params.get("file") or [""])[0]
                    if include_url.startswith(canary.url):
                        with urllib.request.urlopen(include_url, timeout=2) as response:  # nosec B310
                            included = response.read()
                        body = b"server-side included remote content: " + included
                        self.send_response(200)
                    else:
                        body = b"remote include not performed"
                        self.send_response(404)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            with _Server(VulnerableIncludeTarget) as target:
                def executor(
                    url: str,
                    method: str = "GET",
                    headers: dict[str, str] | None = None,
                    **kwargs: Any,
                ) -> tuple[int, dict[str, str], str, float]:
                    del kwargs
                    req = urllib.request.Request(url, method=method, headers=headers or {})
                    try:
                        with urllib.request.urlopen(req, timeout=2) as response:  # nosec B310
                            return (
                                int(response.status),
                                dict(response.headers),
                                response.read().decode(),
                                1.0,
                            )
                    except urllib.error.HTTPError as exc:
                        return (
                            int(exc.code),
                            dict(exc.headers),
                            exc.read().decode(),
                            1.0,
                        )

                parameter = InputParameter.create(
                    f"{target.url}/include",
                    "file",
                    InputLocation.QUERY,
                )
                outcome = asyncio.run(
                    run_adaptive_collector(
                        "RfiValidator",
                        f"{target.url}/include",
                        Settings(),
                        context={
                            "parameters": [parameter],
                            "request_executor": executor,
                            "rfi_probe_url": canary_url,
                            "rfi_canary_marker": marker,
                        },
                    )
                )
                self.assertEqual(outcome.status, "ok")
                self.assertEqual(len(outcome.findings), 1)
                self.assertIn("Remote File Inclusion confirmed", outcome.findings[0]["proof_summary"])

                with tempfile.TemporaryDirectory(prefix="bs-rfi-e2e-") as tmp:
                    db = Database(Path(tmp) / "rfi.db", Path(tmp) / "audit.jsonl")
                    db.init()
                    graph = EvidenceGraphService(db)
                    bundle = ObservationNormalizer().normalize_outcomes(
                        target=f"{target.url}/include",
                        run_id="run-rfi-e2e",
                        outcomes=[outcome],
                    )
                    graph.commit(bundle)
                    snapshot = db.adaptive_graph_snapshot("run-rfi-e2e")
                    signals = [
                        row
                        for row in snapshot["observations"]
                        if row["observation_type"] == "INJECTION_SIGNAL_OBSERVED"
                    ]
                    self.assertEqual(len(signals), 1)
                    self.assertEqual(signals[0]["collector"], "RfiValidator")

    def test_retest_blocks_cross_origin_redirect(self) -> None:
        reached_second_origin: list[str] = []

        class SecondOrigin(_QuietHandler):
            def do_GET(self) -> None:
                reached_second_origin.append(self.path)
                body = b"other origin"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with _Server(SecondOrigin) as second:
            class Redirector(_QuietHandler):
                def do_GET(self) -> None:
                    self.send_response(302)
                    self.send_header("Location", f"{second.url}/different")
                    self.end_headers()

            with _Server(Redirector) as first:
                result = _default_executor(f"{first.url}/original")
                self.assertEqual(result["status"], 0)
                self.assertEqual(reached_second_origin, [])
                self.assertIn("Cross-origin redirect blocked", result["text"])


if __name__ == "__main__":
    unittest.main()
