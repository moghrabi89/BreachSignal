from __future__ import annotations

import asyncio
import unittest

from backend.adaptive.auth_context import PersonaRole, create_bearer_context
from backend.adaptive.auth_nav import AuthenticatedNavigationContext
from backend.adaptive.workers.boundary_validator import BoundaryValidator
from backend.adaptive.workflow import (
    TransitionExpectation,
    TransitionTrigger,
    TransitionVerificationStatus,
    WorkflowTransition,
)


class TestBoundaryValidator(unittest.TestCase):
    def setUp(self) -> None:
        self.target = "app.example.com"
        self.auth_ctx = create_bearer_context(
            name="Test User",
            token="test-token-boundary",
            target_domain=self.target,
            persona_role=PersonaRole.STANDARD_USER,
        )
        self.nav_ctx = AuthenticatedNavigationContext.create(self.auth_ctx)

    def test_session_invalidation_detected(self) -> None:
        def mock_client(url: str, **kwargs):
            headers = kwargs.get("headers") or {}
            if headers.get("X-Simulate-Post-Logout"):
                # Vulnerable server still accepts token
                return {"status_code": 200, "text": "OK"}
            return {"status_code": 200, "text": "OK"}

        validator = BoundaryValidator(self.target, http_client=mock_client)
        result = asyncio.run(
            validator.validate_session_invalidation(
                "https://app.example.com/api/user/info",
                self.nav_ctx,
                simulate_post_logout=True,
            )
        )
        self.assertFalse(result.is_invalidated_on_logout)
        self.assertEqual(len(result.findings), 1)
        self.assertIn("remains active after logout", result.findings[0]["title"])

    def test_session_invalidation_enforced(self) -> None:
        def mock_client(url: str, **kwargs):
            headers = kwargs.get("headers") or {}
            if headers.get("X-Simulate-Post-Logout"):
                return {"status_code": 401, "text": "Unauthorized"}
            return {"status_code": 200, "text": "OK"}

        validator = BoundaryValidator(self.target, http_client=mock_client)
        result = asyncio.run(
            validator.validate_session_invalidation(
                "https://app.example.com/api/user/info",
                self.nav_ctx,
                simulate_post_logout=True,
            )
        )
        self.assertTrue(result.is_invalidated_on_logout)
        self.assertEqual(len(result.findings), 0)

    def test_csrf_boundary_with_token(self) -> None:
        validator = BoundaryValidator(self.target)
        form_data = {
            "action": "/api/profile/update",
            "method": "POST",
            "inputs": [{"name": "display_name"}, {"name": "csrf_token"}],
        }
        res = validator.validate_csrf_boundary(form_data, cookie_attributes={"samesite": "None"})
        self.assertTrue(res.is_protected)
        self.assertTrue(res.has_csrf_token)
        self.assertEqual(len(res.findings), 0)

    def test_csrf_boundary_with_samesite_cookie(self) -> None:
        validator = BoundaryValidator(self.target)
        form_data = {
            "action": "/api/profile/update",
            "method": "POST",
            "inputs": [{"name": "display_name"}],
        }
        res = validator.validate_csrf_boundary(form_data, cookie_attributes={"samesite": "Lax"})
        self.assertTrue(res.is_protected)
        self.assertFalse(res.has_csrf_token)
        self.assertTrue(res.has_same_site)
        self.assertEqual(len(res.findings), 0)

    def test_csrf_boundary_deficit_flagged(self) -> None:
        validator = BoundaryValidator(self.target)
        form_data = {
            "action": "/api/billing/charge",
            "method": "POST",
            "inputs": [{"name": "amount"}],
        }
        res = validator.validate_csrf_boundary(form_data, cookie_attributes={"samesite": "None"})
        self.assertFalse(res.is_protected)
        self.assertEqual(len(res.findings), 1)
        self.assertIn("CSRF defense deficit", res.findings[0]["title"])

    def test_workflow_transition_boundary_violation(self) -> None:
        # User transition to /admin/approve-order should be DENY
        trans = WorkflowTransition(
            transition_id="tr-approve-1",
            source_state_id="st-review",
            destination_state_id="st-approved",
            trigger=TransitionTrigger.FORM_SUBMISSION,
            observed_route="https://app.example.com/admin/approve-order",
            persona_id=self.nav_ctx.persona_id,
            persona_role=self.nav_ctx.persona_role.value,
            status=TransitionVerificationStatus.UNVERIFIED,
            expectation=TransitionExpectation.DENY,
        )

        def mock_client(url: str, **kwargs):
            # Broken backend returns 200
            return {"status_code": 200, "text": "Order approved"}

        validator = BoundaryValidator(self.target, http_client=mock_client)
        res = asyncio.run(validator.validate_workflow_transition(trans, self.nav_ctx))
        self.assertTrue(res.is_violation)
        self.assertEqual(len(res.findings), 1)
        self.assertIn("Workflow transition authorization violation", res.findings[0]["title"])

        # Check outcome
        outcome = validator.to_collector_outcome(transition_results=[res])
        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 1)


if __name__ == "__main__":
    unittest.main()
