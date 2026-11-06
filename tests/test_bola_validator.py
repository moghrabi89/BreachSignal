"""Unit and integration tests for BOLA / IDOR Bounded Validator (Phase 5).

Verifies safe, bounded differential authorization validation, invariant enforcement,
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
from backend.adaptive.auth_matrix import create_object_identity
from backend.adaptive.normalizer import ObservationNormalizer
from backend.adaptive.workers.bola_validator import (
    BolaValidationLimits,
    BolaValidator,
    collect_bola_validation,
)


class BolaValidatorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.target = "api.example.com"
        self.base_url = "https://api.example.com"
        self.owner = create_bearer_context(
            name="Alice Owner",
            token="token-owner-alice",
            target_domain=self.target,
            persona_role=PersonaRole.STANDARD_USER,
        )
        self.challenger = create_bearer_context(
            name="Bob Challenger",
            token="token-challenger-bob",
            target_domain=self.target,
            persona_role=PersonaRole.CUSTOM,
        )
        self.anon = create_anonymous_context(target_domain=self.target)
        self.object_identity = create_object_identity(
            target_domain=self.target,
            resource_type="order",
            object_id="ord-99",
            owner_persona_id=self.owner.id,
        )

    async def test_url_template_substitution(self) -> None:
        validator = BolaValidator(self.base_url, self.target)
        url1 = validator._build_probe_url("/api/orders/{id}", "ord-99")
        self.assertEqual(url1, "https://api.example.com/api/orders/ord-99")

        url2 = validator._build_probe_url("/api/users/{userId}", "usr-12")
        self.assertEqual(url2, "https://api.example.com/api/users/usr-12")

        url3 = validator._build_probe_url("/api/documents", "doc-44")
        self.assertEqual(url3, "https://api.example.com/api/documents/doc-44")

    async def test_access_denied_enforced_on_403(self) -> None:
        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            headers = kwargs.get("headers", {})
            auth = headers.get("Authorization", "")
            if "token-owner-alice" in auth:
                return {
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "text": '{"id": "ord-99", "item": "Widget", "owner": "alice"}',
                }
            return {
                "status": 403,
                "headers": {"content-type": "application/json"},
                "text": '{"error": "Forbidden: not object owner"}',
            }

        validator = BolaValidator(self.base_url, self.target, http_client=mock_client)
        result = await validator.validate_object_authorization(
            endpoint_template="/api/orders/{id}",
            object_identity=self.object_identity,
            owner_context=self.owner,
            challenger_contexts=[self.challenger, self.anon],
        )

        self.assertEqual(result.verdict, "CONFIRMED_ALIGNED")
        self.assertEqual(len(result.comparisons), 2)
        self.assertFalse(any(c.is_violation for c in result.comparisons))
        self.assertEqual(len(result.findings), 0)
        self.assertEqual(result.comparisons[0].verdict, "ACCESS_DENIED_ENFORCED")
        self.assertEqual(result.comparisons[1].verdict, "ACCESS_DENIED_ENFORCED")

    async def test_access_denied_on_login_redirect(self) -> None:
        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            headers = kwargs.get("headers", {})
            auth = headers.get("Authorization", "")
            if "token-owner-alice" in auth:
                return {
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "text": '{"id": "ord-99", "item": "Widget"}',
                }
            return {
                "status": 302,
                "headers": {"location": "/login?redirect=/api/orders/ord-99"},
                "text": "Redirecting...",
            }

        validator = BolaValidator(self.base_url, self.target, http_client=mock_client)
        result = await validator.validate_object_authorization(
            endpoint_template="/api/orders/{id}",
            object_identity=self.object_identity,
            owner_context=self.owner,
            challenger_contexts=[self.challenger],
        )

        self.assertEqual(result.verdict, "CONFIRMED_ALIGNED")
        self.assertEqual(result.comparisons[0].verdict, "ACCESS_DENIED_ENFORCED")
        self.assertFalse(result.comparisons[0].is_violation)

    async def test_invariant_200_with_empty_or_error_body_is_not_violation(self) -> None:
        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            headers = kwargs.get("headers", {})
            auth = headers.get("Authorization", "")
            if "token-owner-alice" in auth:
                return {
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "text": '{"id": "ord-99", "item": "Widget"}',
                }
            # Challenger receives 200 OK with empty object or error message
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "text": "{}",
            }

        validator = BolaValidator(self.base_url, self.target, http_client=mock_client)
        result = await validator.validate_object_authorization(
            endpoint_template="/api/orders/{id}",
            object_identity=self.object_identity,
            owner_context=self.owner,
            challenger_contexts=[self.challenger],
        )

        # Must NOT be classified as violation under invariant: HTTP 200 != Unauthorized Access
        self.assertEqual(result.verdict, "INCONCLUSIVE")
        self.assertEqual(result.comparisons[0].verdict, "INCONCLUSIVE")
        self.assertFalse(result.comparisons[0].is_violation)
        self.assertEqual(len(result.findings), 0)

    async def test_confirmed_bola_violation_with_stop_on_proof(self) -> None:
        call_count = 0

        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            nonlocal call_count
            call_count += 1
            headers = kwargs.get("headers", {})
            auth = headers.get("Authorization", "")
            if "token-owner-alice" in auth:
                return {
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "text": '{"id": "ord-99", "item": "Secret Widget", "owner": "alice"}',
                }
            if "token-challenger-bob" in auth:
                # Bob gets Alice's object with 200 OK and object identifier!
                return {
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "text": '{"id": "ord-99", "item": "Secret Widget", "owner": "alice"}',
                }
            return {"status": 403, "headers": {}, "text": "Forbidden"}

        validator = BolaValidator(
            self.base_url,
            self.target,
            http_client=mock_client,
            limits=BolaValidationLimits(stop_on_conclusive_evidence=True),
        )
        result = await validator.validate_object_authorization(
            endpoint_template="/api/orders/{id}",
            object_identity=self.object_identity,
            owner_context=self.owner,
            challenger_contexts=[self.challenger, self.anon],
        )

        self.assertEqual(result.verdict, "CONFIRMED_VIOLATION")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "BOLA_UNAUTHORIZED_OBJECT_ACCESS")
        self.assertEqual(result.findings[0].object_id, "ord-99")
        self.assertEqual(result.findings[0].challenger_role, "CUSTOM")

        # Stop-on-proof guarantee: after Bob confirmed BOLA, Anon was NOT probed!
        self.assertEqual(len(result.comparisons), 1)
        self.assertEqual(call_count, 2)  # 1 owner + 1 challenger

    async def test_collector_adapter_and_normalizer_integration(self) -> None:
        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            headers = kwargs.get("headers", {})
            auth = headers.get("Authorization", "")
            if "token-owner-alice" in auth:
                return {
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "text": '{"id": "ord-99", "item": "Secret Widget"}',
                }
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "text": '{"id": "ord-99", "item": "Secret Widget"}',
            }

        outcome = await collect_bola_validation(
            self.target,
            context={
                "endpoint_template": "/api/orders/{id}",
                "object_identity": self.object_identity,
                "owner_context": self.owner,
                "challenger_contexts": [self.challenger],
            },
            http_client=mock_client,
        )

        self.assertEqual(outcome.name, "BolaValidator")
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(len(outcome.findings), 1)

        # Test normalizer integration
        normalizer = ObservationNormalizer()
        entities: dict[tuple[str, str], dict[str, Any]] = {}
        relationships: dict[str, dict[str, Any]] = {}
        observations: dict[str, dict[str, Any]] = {}
        evidence_links: dict[str, dict[str, Any]] = {}
        root = {"id": "root-ent"}

        normalizer._normalize_bola_validation(
            self.target,
            "run-test",
            root,
            outcome,
            entities,
            relationships,
            observations,
            evidence_links,
        )

        # Must have created APPLICATION entity, BOLA_ASSESSMENT obs, and AUTHORIZATION_VALIDATION_FAILURE obs
        obs_types = {str(o["observation_type"]) for o in observations.values()}
        self.assertIn("BOLA_ASSESSMENT", obs_types)
        self.assertIn("AUTHORIZATION_VALIDATION_FAILURE", obs_types)

        evidence_types = {str(e["evidence_type"]) for e in evidence_links.values()}
        self.assertIn("BOLA_ASSESSMENT", evidence_types)
        self.assertIn("BOLA_VIOLATION", evidence_types)
        self.assertIn("SECURITY_FINDING", evidence_types)


if __name__ == "__main__":
    unittest.main()
