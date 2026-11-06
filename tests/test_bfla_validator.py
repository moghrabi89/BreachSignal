"""Unit and integration tests for BFLA / Function Authorization Bounded Validator (Phase 6).

Verifies safe function validation, mutation blocking, invariant enforcement,
and Evidence Graph normalization.
"""

from __future__ import annotations

import unittest
from typing import Any

from backend.adaptive.auth_context import (
    PersonaRole,
    create_anonymous_context,
    create_bearer_context,
)
from backend.adaptive.normalizer import ObservationNormalizer
from backend.adaptive.workers.bfla_validator import (
    BflaValidationLimits,
    BflaValidator,
    collect_bfla_validation,
)


class BflaValidatorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.target = "api.example.com"
        self.base_url = "https://api.example.com"
        self.admin = create_bearer_context(
            name="Super Admin",
            token="token-admin-root",
            target_domain=self.target,
            persona_role=PersonaRole.ADMINISTRATOR,
        )
        self.user = create_bearer_context(
            name="Standard User",
            token="token-user-charlie",
            target_domain=self.target,
            persona_role=PersonaRole.STANDARD_USER,
        )
        self.anon = create_anonymous_context(target_domain=self.target)

    async def test_access_denied_enforced_on_403(self) -> None:
        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            headers = kwargs.get("headers", {})
            auth = headers.get("Authorization", "")
            if "token-admin-root" in auth:
                return {
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "text": '{"users": ["alice", "bob", "root"]}',
                }
            return {
                "status": 403,
                "headers": {"content-type": "application/json"},
                "text": '{"error": "Forbidden: Administrator role required"}',
            }

        validator = BflaValidator(self.base_url, self.target, http_client=mock_client)
        result = await validator.validate_function_authorization(
            endpoint_path="/api/admin/users",
            http_method="GET",
            required_role=PersonaRole.ADMINISTRATOR.value,
            unauthorized_contexts=[self.user, self.anon],
        )

        self.assertEqual(result.verdict, "CONFIRMED_ALIGNED")
        self.assertEqual(len(result.comparisons), 2)
        self.assertFalse(any(c.is_violation for c in result.comparisons))
        self.assertEqual(result.comparisons[0].verdict, "ACCESS_DENIED_ENFORCED")
        self.assertEqual(result.comparisons[1].verdict, "ACCESS_DENIED_ENFORCED")
        self.assertEqual(len(result.findings), 0)

    async def test_access_denied_on_login_redirect(self) -> None:
        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            return {
                "status": 302,
                "headers": {"location": "/auth/login?next=/api/admin/settings"},
                "text": "Redirecting...",
            }

        validator = BflaValidator(self.base_url, self.target, http_client=mock_client)
        result = await validator.validate_function_authorization(
            endpoint_path="/api/admin/settings",
            http_method="GET",
            required_role=PersonaRole.ADMINISTRATOR.value,
            unauthorized_contexts=[self.user],
        )

        self.assertEqual(result.verdict, "CONFIRMED_ALIGNED")
        self.assertEqual(result.comparisons[0].verdict, "ACCESS_DENIED_ENFORCED")
        self.assertFalse(result.comparisons[0].is_violation)

    async def test_invariant_200_with_empty_or_embedded_error_is_not_violation(self) -> None:
        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            # Returns 200 OK with embedded unauthorized json
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "text": '{"error": "Access Denied: unauthorized"}',
            }

        validator = BflaValidator(self.base_url, self.target, http_client=mock_client)
        result = await validator.validate_function_authorization(
            endpoint_path="/api/admin/metrics",
            http_method="GET",
            required_role=PersonaRole.ADMINISTRATOR.value,
            unauthorized_contexts=[self.user],
        )

        self.assertFalse(any(c.is_violation for c in result.comparisons))
        self.assertEqual(len(result.findings), 0)

    async def test_mutation_guard_blocks_post_by_default(self) -> None:
        validator = BflaValidator(
            self.base_url,
            self.target,
            limits=BflaValidationLimits(allow_mutation=False),
        )
        result = await validator.validate_function_authorization(
            endpoint_path="/api/admin/roles",
            http_method="POST",
            required_role=PersonaRole.ADMINISTRATOR.value,
            unauthorized_contexts=[self.user],
        )

        self.assertEqual(len(result.comparisons), 1)
        self.assertEqual(result.comparisons[0].verdict, "MUTATION_BLOCKED")
        self.assertFalse(result.comparisons[0].is_violation)
        self.assertIn("mutation prohibited", result.comparisons[0].differential_reason.lower())

    async def test_mutation_allowed_when_explicitly_permitted(self) -> None:
        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            return {
                "status": 403,
                "headers": {"content-type": "application/json"},
                "text": '{"error": "Forbidden"}',
            }

        validator = BflaValidator(
            self.base_url,
            self.target,
            http_client=mock_client,
            limits=BflaValidationLimits(allow_mutation=True),
        )
        result = await validator.validate_function_authorization(
            endpoint_path="/api/admin/roles",
            http_method="POST",
            required_role=PersonaRole.ADMINISTRATOR.value,
            unauthorized_contexts=[self.user],
        )

        self.assertEqual(result.verdict, "CONFIRMED_ALIGNED")
        self.assertEqual(result.comparisons[0].verdict, "ACCESS_DENIED_ENFORCED")

    async def test_confirmed_bfla_violation_with_stop_on_proof(self) -> None:
        call_count = 0

        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            nonlocal call_count
            call_count += 1
            # Unprivileged user successfully retrieves admin data!
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "text": '{"secret_keys": ["sk_live_123"], "role": "admin_panel"}',
            }

        validator = BflaValidator(
            self.base_url,
            self.target,
            http_client=mock_client,
            limits=BflaValidationLimits(stop_on_conclusive_evidence=True),
        )
        result = await validator.validate_function_authorization(
            endpoint_path="/api/admin/keys",
            http_method="GET",
            required_role=PersonaRole.ADMINISTRATOR.value,
            unauthorized_contexts=[self.user, self.anon],
        )

        self.assertEqual(result.verdict, "CONFIRMED_VIOLATION")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "BFLA_UNAUTHORIZED_FUNCTION_ACCESS")
        self.assertEqual(result.findings[0].unauthorized_role, "STANDARD_USER")
        self.assertEqual(result.findings[0].required_role, "ADMINISTRATOR")

        # Stop-on-proof guarantee: after user confirmed BFLA, anon was not probed
        self.assertEqual(len(result.comparisons), 1)
        self.assertEqual(call_count, 1)

    async def test_collector_adapter_and_normalizer_integration(self) -> None:
        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "text": '{"admin_secrets": true}',
            }

        outcome = await collect_bfla_validation(
            self.target,
            context={
                "endpoint_path": "/api/admin/secrets",
                "http_method": "GET",
                "required_role": PersonaRole.ADMINISTRATOR.value,
                "unauthorized_contexts": [self.user],
            },
            http_client=mock_client,
        )

        self.assertEqual(outcome.name, "BflaValidator")
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(len(outcome.findings), 1)

        normalizer = ObservationNormalizer()
        entities: dict[tuple[str, str], dict[str, Any]] = {}
        relationships: dict[str, dict[str, Any]] = {}
        observations: dict[str, dict[str, Any]] = {}
        evidence_links: dict[str, dict[str, Any]] = {}
        root = {"id": "root-ent"}

        normalizer._normalize_bfla_validation(
            self.target,
            "run-test",
            root,
            outcome,
            entities,
            relationships,
            observations,
            evidence_links,
        )

        obs_types = {str(o["observation_type"]) for o in observations.values()}
        self.assertIn("BFLA_ASSESSMENT", obs_types)
        self.assertIn("AUTHORIZATION_VALIDATION_FAILURE", obs_types)

        evidence_types = {str(e["evidence_type"]) for e in evidence_links.values()}
        self.assertIn("BFLA_ASSESSMENT", evidence_types)
        self.assertIn("BFLA_VIOLATION", evidence_types)
        self.assertIn("SECURITY_FINDING", evidence_types)


if __name__ == "__main__":
    unittest.main()

