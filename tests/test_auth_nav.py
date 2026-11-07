from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta

from backend.adaptive.auth_context import (
    AuthSecurityError,
    PersonaRole,
    create_anonymous_context,
    create_bearer_context,
    create_cookie_context,
)
from backend.adaptive.auth_nav import (
    AuthenticatedNavigationContext,
    AuthenticatedPageState,
    NavigationRequest,
    NavigationResult,
    RequestClass,
    SessionBoundary,
    SessionState,
    compute_response_fingerprint,
)


class TestAuthenticatedNavigation(unittest.TestCase):
    def setUp(self) -> None:
        self.target = "app.example.com"
        self.bearer_ctx = create_bearer_context(
            name="Test User",
            token="secret-token-xyz-123",
            target_domain=self.target,
            persona_role=PersonaRole.STANDARD_USER,
        )
        self.nav_ctx = AuthenticatedNavigationContext.create(self.bearer_ctx)

    def test_navigation_request_and_page_state(self) -> None:
        req = NavigationRequest(
            url="https://app.example.com/settings",
            target_domain=self.target,
            request_class=RequestClass.SAFE_NAVIGATION,
        )
        self.assertEqual(req.method, "GET")
        self.assertEqual(req.target_domain, self.target)

        page = AuthenticatedPageState(
            url="https://app.example.com/settings",
            persona_id="test-p1",
            persona_role="STANDARD_USER",
            title="Settings Page",
            discovered_links=["https://app.example.com/profile"],
            role_visible_elements=["button.save-preferences"],
        )
        self.assertEqual(page.title, "Settings Page")
        self.assertIn("https://app.example.com/profile", page.discovered_links)

    def test_cookie_context_navigation(self) -> None:
        cookie_ctx = create_cookie_context(
            name="Cookie Persona",
            cookie_value="sess-abc-789",
            target_domain=self.target,
            cookie_name="sessionid",
        )
        cookie_nav = AuthenticatedNavigationContext.create(cookie_ctx)
        headers = cookie_nav.build_navigation_headers("https://app.example.com/api/me")
        self.assertIn("Cookie", headers)
        self.assertEqual(headers["Cookie"], "sessionid=sess-abc-789")

    def test_session_boundary_same_origin(self) -> None:
        boundary = SessionBoundary(target_domain="app.example.com", enforce_same_origin=True)
        self.assertTrue(boundary.is_in_scope("https://app.example.com/dashboard"))
        self.assertTrue(boundary.is_in_scope("http://app.example.com:8080/api/v1/data"))
        self.assertFalse(boundary.is_in_scope("https://evil.com/phishing"))
        self.assertFalse(boundary.is_in_scope("https://sub.app.example.com/other"))
        self.assertFalse(boundary.is_in_scope("ftp://app.example.com/files"))
        self.assertFalse(boundary.is_in_scope("javascript:alert(1)"))
        self.assertFalse(boundary.is_in_scope(""))

    def test_session_boundary_subdomains(self) -> None:
        boundary = SessionBoundary(
            target_domain="example.com", enforce_same_origin=True, allow_subdomains=True
        )
        self.assertTrue(boundary.is_in_scope("https://example.com/"))
        self.assertTrue(boundary.is_in_scope("https://api.example.com/v1"))
        self.assertTrue(boundary.is_in_scope("https://auth.sub.example.com/login"))
        self.assertFalse(boundary.is_in_scope("https://notexample.com/"))

    def test_navigation_context_headers_valid(self) -> None:
        headers = self.nav_ctx.build_navigation_headers("https://app.example.com/profile")
        self.assertIn("Authorization", headers)
        self.assertEqual(headers["Authorization"], "Bearer secret-token-xyz-123")

    def test_navigation_context_headers_out_of_scope_blocked(self) -> None:
        with self.assertRaises(AuthSecurityError):
            self.nav_ctx.build_navigation_headers("https://attacker.com/steal")

    def test_navigation_context_expired_session(self) -> None:
        past = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        expired_auth = create_bearer_context(
            name="Expired User",
            token="exp-tok",
            target_domain=self.target,
            expires_at=past,
        )
        expired_nav = AuthenticatedNavigationContext.create(expired_auth)
        self.assertEqual(expired_nav.session_state, SessionState.EXPIRED)
        with self.assertRaises(AuthSecurityError):
            expired_nav.build_navigation_headers("https://app.example.com/page")

    def test_navigation_context_anonymous(self) -> None:
        anon_auth = create_anonymous_context(self.target)
        anon_nav = AuthenticatedNavigationContext.create(anon_auth)
        self.assertEqual(anon_nav.session_state, SessionState.UNAUTHENTICATED)
        headers = anon_nav.build_navigation_headers("https://app.example.com/home")
        self.assertEqual(headers, {})

    def test_request_classification(self) -> None:
        self.assertEqual(
            self.nav_ctx.classify_request("GET", "https://app.example.com/items"),
            RequestClass.SAFE_NAVIGATION,
        )
        self.assertEqual(
            self.nav_ctx.classify_request("HEAD", "https://app.example.com/items"),
            RequestClass.SAFE_NAVIGATION,
        )
        self.assertEqual(
            self.nav_ctx.classify_request("OPTIONS", "https://app.example.com/items"),
            RequestClass.SAFE_NAVIGATION,
        )
        self.assertEqual(
            self.nav_ctx.classify_request("POST", "https://app.example.com/submit"),
            RequestClass.MUTATION_CAPABLE,
        )
        self.assertEqual(
            self.nav_ctx.classify_request("PUT", "https://app.example.com/update"),
            RequestClass.MUTATION_CAPABLE,
        )
        self.assertEqual(
            self.nav_ctx.classify_request("PATCH", "https://app.example.com/patch"),
            RequestClass.MUTATION_CAPABLE,
        )
        self.assertEqual(
            self.nav_ctx.classify_request("DELETE", "https://app.example.com/purge"),
            RequestClass.DESTRUCTIVE,
        )
        self.assertEqual(
            self.nav_ctx.classify_request("UNKNOWN_VERB", "https://app.example.com/foo"),
            RequestClass.UNKNOWN,
        )

    def test_redirect_validation(self) -> None:
        self.assertTrue(
            self.nav_ctx.validate_redirect(
                "https://app.example.com/login", "https://app.example.com/dashboard"
            )
        )
        # Cross origin redirect must be rejected
        self.assertFalse(
            self.nav_ctx.validate_redirect(
                "https://app.example.com/login", "https://oauth.thirdparty.com/callback"
            )
        )

    def test_navigation_evidence_no_raw_secret(self) -> None:
        result = NavigationResult(
            url="https://app.example.com/orders",
            final_url="https://app.example.com/orders",
            status_code=200,
            request_class=RequestClass.SAFE_NAVIGATION,
            duration_ms=45.2,
        )
        evidence = self.nav_ctx.build_navigation_evidence("run-test-1", result)
        self.assertNotIn("secret-token-xyz-123", str(evidence.model_dump()))
        self.assertEqual(evidence.status_code, 200)
        self.assertEqual(evidence.session_state, SessionState.ACTIVE)
        self.assertTrue(evidence.evidence_id.startswith("nav-ev-"))

    def test_response_fingerprint(self) -> None:
        fp1 = compute_response_fingerprint(b"<html><body>User A</body></html>")
        fp2 = compute_response_fingerprint(b"<html><body>User A</body></html>")
        fp3 = compute_response_fingerprint(b"<html><body>User B</body></html>")
        self.assertEqual(fp1, fp2)
        self.assertNotEqual(fp1, fp3)


if __name__ == "__main__":
    unittest.main()
