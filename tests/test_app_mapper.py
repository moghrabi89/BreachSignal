"""Unit tests for Phase 2 Passive Application Mapper."""

from __future__ import annotations

import json
import unittest
from typing import Any

from backend.adaptive.workers.app_mapper import ApplicationMapper, MappingLimits
from backend.security import SafeRequestError


class MockHttpClient:
    """Mock HTTP client for deterministic mapper tests."""

    def __init__(self, routes: dict[str, dict[str, Any]]) -> None:
        self.routes = routes
        self.requested_urls: list[str] = []

    def __call__(self, url: str, **kwargs: Any) -> dict[str, Any]:
        self.requested_urls.append(url)
        resp = self.routes.get(url)
        if resp is None:
            alt_url = url[:-1] if url.endswith("/") else url + "/"
            resp = self.routes.get(alt_url)
        if resp is not None:
            if "exception" in resp:
                raise resp["exception"]
            return resp
        return {
            "status": 404,
            "headers": {"content-type": "text/html"},
            "text": "<html><body>Not Found</body></html>",
            "url": url,
        }


class ApplicationMapperTests(unittest.TestCase):
    """Verify application crawler, HTML parsing, boundary enforcement, and JS analysis."""

    def test_internal_link_discovery(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": """
                <html>
                  <head><title>Home</title></head>
                  <body>
                    <a href="/about">About Us</a>
                    <a href="/contact">Contact</a>
                  </body>
                </html>
                """,
                "url": "https://example.com",
            },
            "https://example.com/about": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": "<html><head><title>About</title></head><body>About Page</body></html>",
                "url": "https://example.com/about",
            },
            "https://example.com/contact": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": "<html><head><title>Contact</title></head><body>Contact Page</body></html>",
                "url": "https://example.com/contact",
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("example.com")

        self.assertEqual(result.completeness, "COMPLETE")
        self.assertEqual(len(result.pages), 3)
        page_urls = [p.discovered_url for p in result.pages]
        self.assertIn("https://example.com", page_urls)
        self.assertIn("https://example.com/about", page_urls)
        self.assertIn("https://example.com/contact", page_urls)

    def test_external_link_ignored(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": """
                <html>
                  <body>
                    <a href="https://external-site.com/docs">External</a>
                    <a href="https://evil.org/phish">Evil</a>
                    <a href="/internal">Internal</a>
                  </body>
                </html>
                """,
                "url": "https://example.com",
            },
            "https://example.com/internal": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": "<html><body>Internal</body></html>",
                "url": "https://example.com/internal",
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("example.com")

        self.assertEqual(len(result.pages), 2)
        for req in client.requested_urls:
            self.assertNotIn("external-site.com", req)
            self.assertNotIn("evil.org", req)

    def test_relative_url_resolution(self) -> None:
        routes = {
            "https://example.com/app/index.html": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": """
                <html>
                  <body>
                    <a href="../login">Parent Rel</a>
                    <a href="dashboard">Sibling Rel</a>
                  </body>
                </html>
                """,
                "url": "https://example.com/app/index.html",
            },
            "https://example.com/login": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": "<html><body>Login</body></html>",
                "url": "https://example.com/login",
            },
            "https://example.com/app/dashboard": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": "<html><body>Dashboard</body></html>",
                "url": "https://example.com/app/dashboard",
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("https://example.com/app/index.html")

        page_paths = [p.discovered_url for p in result.pages]
        self.assertIn("https://example.com/login", page_paths)
        self.assertIn("https://example.com/app/dashboard", page_paths)

    def test_forms_detected_and_auth_surface(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": """
                <html>
                  <body>
                    <form action="/auth/login" method="POST">
                      <input name="username" type="text" required>
                      <input name="password" type="password" required>
                      <input type="submit" value="Sign In">
                    </form>
                    <form action="/search" method="GET">
                      <input name="q" type="text">
                    </form>
                  </body>
                </html>
                """,
                "url": "https://example.com",
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("example.com")

        self.assertEqual(len(result.forms), 2)
        login_form = next(f for f in result.forms if f.method == "POST")
        self.assertTrue(login_form.has_password_field)
        self.assertTrue(login_form.is_auth_surface)

        self.assertEqual(len(result.auth_surfaces), 1)
        self.assertEqual(result.auth_surfaces[0].auth_type, "LOGIN_FORM")
        self.assertEqual(result.auth_surfaces[0].form_action, "https://example.com/auth/login")

    def test_script_endpoint_extraction(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": """
                <html>
                  <head>
                    <script src="/static/app.bundle.js"></script>
                    <script src="https://cdn.example.org/tracker.js"></script>
                  </head>
                  <body>App Container</body>
                </html>
                """,
                "url": "https://example.com",
            },
            "https://example.com/static/app.bundle.js": {
                "status": 200,
                "headers": {"content-type": "application/javascript"},
                "text": """
                function loadData() {
                    fetch('/api/v1/users');
                    axios.get('/api/v1/settings');
                    const profilePath = '/api/v2/profile/me';
                }
                """,
                "url": "https://example.com/static/app.bundle.js",
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("example.com")

        self.assertEqual(len(result.scripts), 2)
        internal_script = next(s for s in result.scripts if not s.is_external)
        self.assertEqual(internal_script.script_url, "https://example.com/static/app.bundle.js")

        api_endpoints = [e.path for e in result.endpoints if e.is_api]
        self.assertIn("/api/v1/users", api_endpoints)
        self.assertIn("/api/v1/settings", api_endpoints)

    def test_openapi_detection_candidate(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": "<html><body>Home</body></html>",
                "url": "https://example.com",
            },
            "https://example.com/openapi.json": {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "text": json.dumps({
                    "openapi": "3.0.1",
                    "info": {"title": "Acme API"},
                    "paths": {"/api/items": {}, "/api/orders": {}},
                }),
                "url": "https://example.com/openapi.json",
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("example.com")

        self.assertEqual(len(result.openapi_docs), 1)
        doc = result.openapi_docs[0]
        self.assertEqual(doc.spec_version, "3.0.1")
        self.assertEqual(doc.title, "Acme API")
        self.assertEqual(doc.endpoints_count, 2)

    def test_duplicate_endpoint_suppression(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": '<a href="/api/data">Link 1</a><a href="/api/data">Link 2</a>',
                "url": "https://example.com",
            },
            "https://example.com/api/data": {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "text": '{"result": 1}',
                "url": "https://example.com/api/data",
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("example.com")

        data_endpoints = [e for e in result.endpoints if e.path == "/api/data"]
        self.assertEqual(len(data_endpoints), 1)

    def test_private_ip_ssrf_rejection(self) -> None:
        routes = {
            "https://example.com": {
                "exception": SafeRequestError("Destination resolves to a non-public address and is blocked"),
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("example.com")

        self.assertEqual(result.completeness, "FAILED")
        self.assertEqual(len(result.failures), 1)
        self.assertEqual(result.failures[0].error_type, "SSRF_BLOCKED")

    def test_depth_limit(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": '<a href="/level1">Level 1</a>',
                "url": "https://example.com",
            },
            "https://example.com/level1": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": '<a href="/level2">Level 2</a>',
                "url": "https://example.com/level1",
            },
            "https://example.com/level2": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": '<a href="/level3">Level 3</a>',
                "url": "https://example.com/level2",
            },
            "https://example.com/level3": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": '<html><body>Deep</body></html>',
                "url": "https://example.com/level3",
            },
        }
        client = MockHttpClient(routes)
        # max_depth=1 should only visit root (0) and level1 (1)
        mapper = ApplicationMapper(limits=MappingLimits(max_depth=1), http_client=client)
        result = mapper.map_target("example.com")

        page_paths = [p.discovered_url for p in result.pages]
        self.assertIn("https://example.com", page_paths)
        self.assertIn("https://example.com/level1", page_paths)
        self.assertNotIn("https://example.com/level2", page_paths)
        self.assertNotIn("https://example.com/level3", page_paths)

    def test_page_limit(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": '<a href="/p1">1</a><a href="/p2">2</a><a href="/p3">3</a><a href="/p4">4</a>',
                "url": "https://example.com",
            },
            "https://example.com/p1": {"status": 200, "headers": {}, "text": "p1", "url": "https://example.com/p1"},
            "https://example.com/p2": {"status": 200, "headers": {}, "text": "p2", "url": "https://example.com/p2"},
            "https://example.com/p3": {"status": 200, "headers": {}, "text": "p3", "url": "https://example.com/p3"},
            "https://example.com/p4": {"status": 200, "headers": {}, "text": "p4", "url": "https://example.com/p4"},
        }
        client = MockHttpClient(routes)
        # Limit to 2 pages maximum
        mapper = ApplicationMapper(limits=MappingLimits(max_pages=2), http_client=client)
        result = mapper.map_target("example.com")

        self.assertEqual(len(result.pages), 2)
        self.assertEqual(result.completeness, "LIMIT_REACHED")

    def test_cancellation(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": '<a href="/p1">1</a>',
                "url": "https://example.com",
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("example.com", is_cancelled=lambda: True)

        self.assertEqual(result.completeness, "PARTIAL")

    def test_malformed_html(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": """
                <broken <<< html >>>
                <title>Malformed Test
                <a href="/safe-link">Link</a>
                <form action="/bad-form"
                <input name="test"
                """,
                "url": "https://example.com",
            },
            "https://example.com/safe-link": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": "<html><body>Safe</body></html>",
                "url": "https://example.com/safe-link",
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("example.com")

        # Parser handles malformed HTML gracefully without throwing
        self.assertGreaterEqual(len(result.pages), 1)

    def test_oversized_response_limit_passed(self) -> None:
        passed_kwargs: dict[str, Any] = {}

        def spy_client(url: str, **kwargs: Any) -> dict[str, Any]:
            passed_kwargs.update(kwargs)
            return {"status": 200, "headers": {}, "text": "OK", "url": url}

        mapper = ApplicationMapper(
            limits=MappingLimits(max_response_bytes=1024, per_request_timeout=2.5),
            http_client=spy_client,
        )
        mapper.map_target("example.com")
        self.assertEqual(passed_kwargs.get("max_bytes"), 1024)
        self.assertEqual(passed_kwargs.get("timeout"), 2.5)

    def test_total_mapping_timeout_breaks_loop(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": '<a href="/p1">1</a><a href="/p2">2</a>',
                "url": "https://example.com",
            },
            "https://example.com/p1": {"status": 200, "headers": {}, "text": "p1", "url": "https://example.com/p1"},
        }
        client = MockHttpClient(routes)
        # 0.0s budget ensures timeout is triggered immediately
        mapper = ApplicationMapper(limits=MappingLimits(total_mapping_timeout=0.0), http_client=client)
        result = mapper.map_target("example.com")

        self.assertEqual(result.completeness, "FAILED")
        timeout_failures = [f for f in result.failures if f.error_type == "TIMEOUT"]
        self.assertEqual(len(timeout_failures), 1)

    def test_as_collector_outcome(self) -> None:
        routes = {
            "https://example.com": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": '<title>Home</title><a href="/info">Info</a>',
                "url": "https://example.com",
            },
            "https://example.com/info": {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "text": "Info Page",
                "url": "https://example.com/info",
            },
        }
        client = MockHttpClient(routes)
        mapper = ApplicationMapper(http_client=client)
        result = mapper.map_target("example.com")

        outcome = result.as_collector_outcome(layer=1)
        self.assertEqual(outcome.name, "ApplicationMapper")
        self.assertEqual(outcome.status, "live")
        self.assertEqual(outcome.data_origin, "LIVE")
        self.assertIn("COMPLETE", outcome.notes)
        self.assertEqual(outcome.details["pages_count"], 2)


if __name__ == "__main__":
    unittest.main()
