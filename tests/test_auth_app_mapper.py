from __future__ import annotations

import asyncio
import unittest

from backend.adaptive.auth_context import PersonaRole, create_bearer_context
from backend.adaptive.auth_nav import AuthenticatedNavigationContext, RequestClass
from backend.adaptive.workers.auth_app_mapper import (
    AuthenticatedApplicationMapper,
    AuthMappingLimits,
    _AuthHtmlParser,
)


class MockResponse:
    def __init__(self, url: str, status_code: int = 200, text: str = "", content_type: str = "text/html") -> None:
        self.url = url
        self.status_code = status_code
        self.text = text
        self.content = text.encode("utf-8")
        self.headers = {"content-type": content_type}


class TestAuthenticatedApplicationMapper(unittest.TestCase):
    def setUp(self) -> None:
        self.target = "portal.example.com"
        self.auth_ctx = create_bearer_context(
            name="Alice Auditor",
            token="alice-token-999",
            target_domain=self.target,
            persona_role=PersonaRole.PRIVILEGED_USER,
        )
        self.nav_ctx = AuthenticatedNavigationContext.create(self.auth_ctx)

    def test_parser_extracts_links_forms_and_role_elements(self) -> None:
        html = """
        <!DOCTYPE html>
        <html>
        <head><title>Admin Portal</title></head>
        <body>
            <a href="/dashboard">Dashboard</a>
            <a href="https://portal.example.com/reports">Reports</a>
            <a href="javascript:void(0)">Ignored</a>
            <div data-role="finance-admin">Finance Controls</div>
            <form action="/api/users/create" method="POST">
                <input type="text" name="username" required>
                <input type="password" name="password">
                <button type="submit">Create User</button>
            </form>
            <form action="/search" method="GET">
                <input type="text" name="q">
            </form>
        </body>
        </html>
        """
        parser = _AuthHtmlParser()
        parser.feed(html)

        self.assertEqual(parser.title, "Admin Portal")
        self.assertIn("/dashboard", parser.links)
        self.assertIn("https://portal.example.com/reports", parser.links)
        self.assertNotIn("javascript:void(0)", parser.links)
        self.assertEqual(len(parser.forms), 2)

        # POST form
        post_form = parser.forms[0]
        self.assertEqual(post_form["action"], "/api/users/create")
        self.assertEqual(post_form["method"], "POST")
        self.assertEqual(len(post_form["inputs"]), 3)

        # Role element
        self.assertTrue(any("finance-admin" in elem for elem in parser.role_elements))

    def test_mapper_out_of_scope(self) -> None:
        mapper = AuthenticatedApplicationMapper(self.nav_ctx)
        res = asyncio.run(mapper.map_application("https://evil.com/login"))
        self.assertEqual(res.status, "TARGET_OUT_OF_SCOPE")
        self.assertEqual(len(res.pages), 0)

    def test_mapper_crawls_and_classifies_forms(self) -> None:
        pages_content = {
            "https://portal.example.com/": """
                <html>
                <head><title>Home</title></head>
                <body>
                    <a href="/profile">My Profile</a>
                    <a href="/settings">Settings</a>
                </body>
                </html>
            """,
            "https://portal.example.com/profile": """
                <html>
                <head><title>Profile</title></head>
                <body>
                    <form action="/profile/update" method="POST">
                        <input type="text" name="display_name">
                        <button type="submit">Save</button>
                    </form>
                </body>
                </html>
            """,
            "https://portal.example.com/settings": """
                <html>
                <head><title>Settings</title></head>
                <body>
                    <form action="/search" method="GET">
                        <input type="text" name="query">
                    </form>
                </body>
                </html>
            """,
        }

        def mock_client(url: str, **kwargs):
            clean_url = url.split("?")[0]
            if clean_url in pages_content:
                return MockResponse(clean_url, 200, pages_content[clean_url], "text/html")
            return MockResponse(clean_url, 404, "Not Found", "text/html")

        limits = AuthMappingLimits(max_pages=5, max_depth=2)
        mapper = AuthenticatedApplicationMapper(self.nav_ctx, limits=limits, http_client=mock_client)

        result = asyncio.run(mapper.map_application("https://portal.example.com/"))
        self.assertEqual(result.status, "COMPLETED")
        self.assertEqual(len(result.pages), 3)
        self.assertEqual(len(result.routes), 3)
        self.assertEqual(len(result.forms), 2)

        # Check form mutation classification
        post_form = next(f for f in result.forms if f["method"] == "POST")
        self.assertEqual(post_form["mutation_class"], RequestClass.MUTATION_CAPABLE.value)
        self.assertEqual(post_form["policy_requirement"], "ACTION_REQUIRES_POLICY")

        get_form = next(f for f in result.forms if f["method"] == "GET")
        self.assertEqual(get_form["mutation_class"], RequestClass.SAFE_NAVIGATION.value)
        self.assertEqual(get_form["policy_requirement"], "SAFE")

        # Check CollectorOutcome conversion
        outcome = result.as_collector_outcome()
        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 1)  # 1 mutation-capable form finding


if __name__ == "__main__":
    unittest.main()
