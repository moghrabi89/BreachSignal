from __future__ import annotations

import asyncio
import unittest

from backend.adaptive.auth_context import PersonaRole, create_bearer_context
from backend.adaptive.auth_nav import AuthenticatedNavigationContext
from backend.adaptive.workers.auth_diff_validator import (
    AuthenticatedDifferentialValidator,
    DifferentialVerdict,
)


class TestAuthDiffValidator(unittest.TestCase):
    def setUp(self) -> None:
        self.target = "app.example.com"
        self.admin_ctx = AuthenticatedNavigationContext.create(
            create_bearer_context("Admin P1", "admin-tok", self.target, persona_role=PersonaRole.ADMINISTRATOR)
        )
        self.user_ctx = AuthenticatedNavigationContext.create(
            create_bearer_context("User P2", "user-tok", self.target, persona_role=PersonaRole.STANDARD_USER)
        )

    def test_privileged_route_properly_restricted(self) -> None:
        def mock_client(url: str, headers: dict[str, str], **kwargs):
            auth = headers.get("Authorization", "")
            if "admin-tok" in auth:
                return {"status_code": 200, "text": "<html>Admin Secret Dashboard</html>"}
            return {"status_code": 403, "text": "<html>Forbidden</html>"}

        validator = AuthenticatedDifferentialValidator(self.target, http_client=mock_client)
        result = asyncio.run(
            validator.compare_personas(
                "https://app.example.com/admin/settings",
                self.admin_ctx,
                self.user_ctx,
                is_privileged_route=True,
            )
        )
        self.assertEqual(result.verdict, DifferentialVerdict.EXPECTED_DIFFERENTIAL_OBSERVED)
        self.assertFalse(result.has_violations)
        self.assertIn("Role restriction enforced", result.rationale)

    def test_privileged_route_unauthorized_access_violation(self) -> None:
        def mock_client(url: str, headers: dict[str, str], **kwargs):
            # Vulnerable backend: both admin and regular user get 200 on privileged route
            return {"status_code": 200, "text": "<html>Admin Secret Dashboard</html>"}

        validator = AuthenticatedDifferentialValidator(self.target, http_client=mock_client)
        result = asyncio.run(
            validator.compare_personas(
                "https://app.example.com/admin/settings",
                self.admin_ctx,
                self.user_ctx,
                is_privileged_route=True,
            )
        )
        self.assertEqual(result.verdict, DifferentialVerdict.UNEXPECTED_ACCESS_OBSERVED)
        self.assertTrue(result.has_violations)
        self.assertIn("Privilege violation", result.rationale)

        # Check outcome findings
        outcome = result.as_collector_outcome()
        self.assertEqual(len(outcome.findings), 1)
        self.assertEqual(outcome.findings[0]["severity"], "HIGH")

    def test_standard_route_different_views(self) -> None:
        def mock_client(url: str, headers: dict[str, str], **kwargs):
            auth = headers.get("Authorization", "")
            if "admin-tok" in auth:
                return {"status_code": 200, "text": "<html>Welcome Admin, you have 10 tabs</html>"}
            return {"status_code": 200, "text": "<html>Welcome User, you have 2 tabs</html>"}

        validator = AuthenticatedDifferentialValidator(self.target, http_client=mock_client)
        result = asyncio.run(
            validator.compare_personas(
                "https://app.example.com/dashboard",
                self.admin_ctx,
                self.user_ctx,
                is_privileged_route=False,
            )
        )
        self.assertEqual(result.verdict, DifferentialVerdict.EXPECTED_DIFFERENTIAL_OBSERVED)
        self.assertFalse(result.has_violations)
        self.assertIn("Divergent role-specific view", result.rationale)

    def test_out_of_scope_route_blocked(self) -> None:
        validator = AuthenticatedDifferentialValidator(self.target)
        result = asyncio.run(
            validator.compare_personas(
                "https://otherdomain.com/admin",
                self.admin_ctx,
                self.user_ctx,
            )
        )
        self.assertEqual(result.verdict, DifferentialVerdict.POLICY_BLOCKED)


if __name__ == "__main__":
    unittest.main()
