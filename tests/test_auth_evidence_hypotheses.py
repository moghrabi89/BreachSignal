"""Unit tests for Phase 3 Authorization Evidence & Hypothesis Integration.

Verifies:
- AuthObservationType and structured observation payloads
- Observation builders for objects, role hints, responses, differentials
- Deterministic hypothesis generation in HypothesisEngine:
  * OBJECT_AUTHORIZATION_REQUIRES_VALIDATION
  * FUNCTION_AUTHORIZATION_REQUIRES_VALIDATION
  * ROLE_BOUNDARY_REQUIRES_VALIDATION
  * API_AUTH_DECLARATION_MISMATCH
- Strict invariant preservation:
  * Structural evidence generates hypotheses, NOT confirmed findings
  * OpenAPI auth required + HTTP 200 anonymously is evidence deserving validation,
    never an automatic confirmed bypass
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from backend.adaptive.auth_context import (
    PersonaRole,
    build_auth_context_entity,
    build_auth_context_evidence_link,
    build_auth_context_observation,
    create_bearer_context,
)
from backend.adaptive.auth_evidence import (
    AuthObservationType,
    AuthorizationDifferentialPayload,
    AuthorizationValidationFailurePayload,
    AuthResponseObservedPayload,
    ObjectReferenceObservedPayload,
    RoleHintObservedPayload,
    build_auth_differential_observation,
    build_auth_evidence_link,
    build_auth_response_observation,
    build_object_reference_observation,
    build_role_hint_observation,
)
from backend.adaptive.contracts import (
    AdaptiveRun,
    HypothesisStatus,
    HypothesisType,
    Observation,
)
from backend.adaptive.graph import EvidenceGraphService
from backend.adaptive.hypotheses import HypothesisEngine
from backend.adaptive.normalizer import EvidenceBundle
from backend.database import Database


class AuthEvidenceAndHypothesesTests(unittest.TestCase):
    """Test suite for authorization evidence contracts and hypothesis engine rules."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        db_path = Path(self.temp_dir.name) / "test_auth_hypo.db"
        audit_path = Path(self.temp_dir.name) / "audit.jsonl"
        self.db = Database(db_path, audit_path)
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.engine = HypothesisEngine(self.db, actor="TEST_ANALYST")
        self.target = "api.example.com"
        self.run_id = "run-auth-hypo-1"

    def _commit_bundle(
        self,
        *,
        entities: list[Any] | None = None,
        observations: list[Any] | None = None,
        links: list[Any] | None = None,
    ) -> None:
        bundle = EvidenceBundle(
            run=AdaptiveRun(id=self.run_id, target=self.target).model_dump(),
            entities=[e.model_dump() if hasattr(e, "model_dump") else e for e in (entities or [])],
            relationships=[],
            observations=[o.model_dump() if hasattr(o, "model_dump") else o for o in (observations or [])],
            evidence_links=[
                item.model_dump() if hasattr(item, "model_dump") else item for item in (links or [])
            ],
        )
        self.graph.commit(bundle)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_auth_observation_payloads(self) -> None:
        obj_payload = ObjectReferenceObservedPayload(
            object_id="inv-900",
            resource_type="invoice",
            canonical_uri="/api/invoices/inv-900",
            target_domain=self.target,
            owner_persona_id="persona-1",
        )
        self.assertEqual(obj_payload.object_id, "inv-900")
        self.assertEqual(obj_payload.resource_type, "invoice")

        role_payload = RoleHintObservedPayload(
            endpoint_path="/api/admin/users",
            role_hint="admin",
            target_domain=self.target,
        )
        self.assertEqual(role_payload.role_hint, "admin")

        resp_payload = AuthResponseObservedPayload(
            endpoint_path="/api/orders/1",
            http_method="GET",
            status_code=200,
            persona_id="user-a",
            persona_role="STANDARD_USER",
            data_disclosed=True,
            duration_ms=45.2,
        )
        self.assertEqual(resp_payload.status_code, 200)

        diff_payload = AuthorizationDifferentialPayload(
            endpoint_path="/api/orders/1",
            http_method="GET",
            object_id="1",
            baseline_persona_id="user-a",
            comparative_persona_id="user-b",
            baseline_status_code=200,
            comparative_status_code=403,
            data_exposure_detected=False,
            evidence_summary="Access denied for unauthorized persona",
        )
        self.assertFalse(diff_payload.data_exposure_detected)

        fail_payload = AuthorizationValidationFailurePayload(
            endpoint_path="/api/test",
            http_method="GET",
            error_type="TIMEOUT",
            message="Request timed out after 10.0s",
        )
        self.assertEqual(fail_payload.error_type, "TIMEOUT")

    def test_observation_builders(self) -> None:
        obj_obs = build_object_reference_observation(
            run_id=self.run_id,
            target_domain=self.target,
            resource_type="order",
            object_id="ord-555",
            canonical_uri="/api/orders/ord-555",
            owner_persona_id="persona-a",
        )
        self.assertEqual(obj_obs.observation_type, AuthObservationType.OBJECT_REFERENCE_OBSERVED.value)
        self.assertEqual(obj_obs.value["object_id"], "ord-555")

        role_obs = build_role_hint_observation(
            run_id=self.run_id,
            target_domain=self.target,
            endpoint_path="/api/billing/invoices",
            role_hint="finance",
        )
        self.assertEqual(role_obs.observation_type, AuthObservationType.ROLE_HINT_OBSERVED.value)
        self.assertEqual(role_obs.value["role_hint"], "finance")

        resp_obs = build_auth_response_observation(
            run_id=self.run_id,
            endpoint_path="/api/users/me",
            http_method="GET",
            status_code=200,
            persona_id="persona-b",
            persona_role="STANDARD_USER",
        )
        self.assertEqual(resp_obs.observation_type, AuthObservationType.AUTH_RESPONSE_OBSERVED.value)

        diff_obs = build_auth_differential_observation(
            run_id=self.run_id,
            endpoint_path="/api/accounts/acc-1",
            http_method="GET",
            baseline_persona_id="p-1",
            comparative_persona_id="p-2",
            baseline_status_code=200,
            comparative_status_code=200,
            data_exposure_detected=True,
            evidence_summary="Cross-tenant access observed",
        )
        self.assertEqual(diff_obs.observation_type, AuthObservationType.AUTHORIZATION_DIFFERENTIAL.value)

        link = build_auth_evidence_link(self.run_id, diff_obs, "DIFFERENTIAL_EVIDENCE")
        self.assertEqual(link.observation_id, diff_obs.id)

    def test_object_authorization_hypothesis_generation(self) -> None:
        # Register two distinct authenticated personas
        p_a = create_bearer_context(
            name="Persona A",
            token="token-a",
            target_domain=self.target,
            persona_role=PersonaRole.STANDARD_USER,
        )
        p_b = create_bearer_context(
            name="Persona B",
            token="token-b",
            target_domain=self.target,
            persona_role=PersonaRole.STANDARD_USER,
        )

        obs_a = build_auth_context_observation(self.run_id, p_a)
        obs_b = build_auth_context_observation(self.run_id, p_b)
        ent_a = build_auth_context_entity(self.run_id, p_a)
        ent_b = build_auth_context_entity(self.run_id, p_b)
        link_a = build_auth_context_evidence_link(self.run_id, obs_a, p_a, entity_id=ent_a.id)

        # Discovered object reference
        obj_obs = build_object_reference_observation(
            run_id=self.run_id,
            target_domain=self.target,
            resource_type="document",
            object_id="doc-404",
            owner_persona_id=p_a.id,
        )
        link_obj = build_auth_evidence_link(self.run_id, obj_obs, "OBJECT_DISCOVERY")

        # Persist into database via EvidenceBundle commit
        self._commit_bundle(
            entities=[ent_a, ent_b],
            observations=[obs_a, obs_b, obj_obs],
            links=[link_a, link_obj],
        )

        # Run hypothesis generation
        summaries = self.engine.generate_for_run(run_id=self.run_id, target=self.target)

        # Assert OBJECT_AUTHORIZATION_REQUIRES_VALIDATION is produced
        obj_hypo = next(
            (
                s for s in summaries
                if s["type"] == HypothesisType.OBJECT_AUTHORIZATION_REQUIRES_VALIDATION.value
            ),
            None,
        )
        self.assertIsNotNone(obj_hypo)
        assert obj_hypo is not None
        self.assertIn("obj-auth", obj_hypo["entity"])
        # Invariant: Must NOT be CONFIRMED automatically! Must be SUPPORTED hypothesis
        self.assertEqual(obj_hypo["state"], HypothesisStatus.SUPPORTED.value)

    def test_function_authorization_and_role_boundary_hypothesis_generation(self) -> None:
        # Register standard user and administrator
        user = create_bearer_context(
            name="Standard User",
            token="token-user",
            target_domain=self.target,
            role_hint="customer",
            persona_role=PersonaRole.STANDARD_USER,
        )
        admin = create_bearer_context(
            name="Administrator",
            token="token-admin",
            target_domain=self.target,
            role_hint="admin",
            persona_role=PersonaRole.ADMINISTRATOR,
        )

        obs_user = build_auth_context_observation(self.run_id, user)
        obs_admin = build_auth_context_observation(self.run_id, admin)
        link_user = build_auth_context_evidence_link(self.run_id, obs_user, user)

        # Endpoint with administrative path
        admin_ep_obs = Observation(
            id="obs-ep-admin",
            run_id=self.run_id,
            collector="ApplicationMapper",
            observation_type="APPLICATION_ENDPOINT_DISCOVERED",
            natural_key="GET /api/admin/system",
            value={"path": "/api/admin/system", "method": "GET", "is_api": True},
        )
        link_ep = build_auth_evidence_link(self.run_id, admin_ep_obs, "ENDPOINT_DISCOVERY")

        self._commit_bundle(
            observations=[obs_user, obs_admin, admin_ep_obs],
            links=[link_user, link_ep],
        )

        summaries = self.engine.generate_for_run(run_id=self.run_id, target=self.target)

        # 1. FUNCTION_AUTHORIZATION_REQUIRES_VALIDATION
        func_hypo = next(
            (
                s for s in summaries
                if s["type"] == HypothesisType.FUNCTION_AUTHORIZATION_REQUIRES_VALIDATION.value
            ),
            None,
        )
        self.assertIsNotNone(func_hypo)
        assert func_hypo is not None
        self.assertEqual(func_hypo["state"], HypothesisStatus.SUPPORTED.value)

        # 2. ROLE_BOUNDARY_REQUIRES_VALIDATION
        role_hypo = next(
            (
                s for s in summaries
                if s["type"] == HypothesisType.ROLE_BOUNDARY_REQUIRES_VALIDATION.value
            ),
            None,
        )
        self.assertIsNotNone(role_hypo)
        assert role_hypo is not None
        self.assertEqual(role_hypo["state"], HypothesisStatus.SUPPORTED.value)

    def test_api_auth_declaration_mismatch_hypothesis_generation(self) -> None:
        # Endpoint declared as requiring auth, but crawled with HTTP 200 without auth
        mismatch_ep_obs = Observation(
            id="obs-ep-mismatch",
            run_id=self.run_id,
            collector="ApplicationMapper",
            observation_type="APPLICATION_ENDPOINT_DISCOVERED",
            natural_key="GET /api/secret-docs",
            value={
                "path": "/api/secret-docs",
                "method": "GET",
                "is_api": True,
                "requires_auth_hint": True,
                "status_code": 200,
            },
        )
        link = build_auth_evidence_link(self.run_id, mismatch_ep_obs, "CRAWL_OBSERVATION")
        self._commit_bundle(
            observations=[mismatch_ep_obs],
            links=[link],
        )

        summaries = self.engine.generate_for_run(run_id=self.run_id, target=self.target)

        mismatch_hypo = next(
            (
                s for s in summaries
                if s["type"] == HypothesisType.API_AUTH_DECLARATION_MISMATCH.value
            ),
            None,
        )
        self.assertIsNotNone(mismatch_hypo)
        assert mismatch_hypo is not None
        # Strict Invariant: Must be a hypothesis requiring verification, NOT a confirmed vulnerability
        self.assertEqual(mismatch_hypo["state"], HypothesisStatus.SUPPORTED.value)
        self.assertIn("Declared auth requirement contradicted", mismatch_hypo["rationale"])


if __name__ == "__main__":
    unittest.main()
