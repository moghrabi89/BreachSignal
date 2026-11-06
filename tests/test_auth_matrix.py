"""Unit tests for Phase 2 Authorization Matrix & Object Identity Model.

Verifies:
- ObjectIdentity data contracts and deterministic identity generation
- Trivalent expectation deduction (EXPECTED_ALLOW, EXPECTED_DENY, UNKNOWN)
- Authorization matrix compilation across multi-persona topology
- Alignment evaluation (EXPECTED_ALIGNMENT, POTENTIAL_VIOLATION, ANOMALY, REQUIRES_REVIEW)
- Matrix query filters and aggregate summaries
- Evidence Graph Entity and Observation transformations
- Pure analytical representation without active network calls
"""

from __future__ import annotations

import unittest

from backend.adaptive.auth_context import (
    PersonaRole,
    create_anonymous_context,
    create_bearer_context,
)
from backend.adaptive.auth_matrix import (
    AuthorizationExpectation,
    AuthorizationMatrix,
    AuthorizationMatrixEntry,
    AuthorizationObservationStatus,
    AuthorizationOperation,
    AuthorizationResource,
    AuthorizationSubject,
    MatrixEntryStatus,
    build_authorization_matrix,
    create_object_identity,
    make_object_identity_id,
    resolve_authorization_expectation,
)


class AuthMatrixTests(unittest.TestCase):
    """Test suite for Authorization Matrix and Object Identity modeling."""

    def setUp(self) -> None:
        self.target = "app.example.com"
        self.persona_a = create_bearer_context(
            name="Persona A",
            token="token-a-12345",
            target_domain=self.target,
            role_hint="customer",
            persona_role=PersonaRole.STANDARD_USER,
        )
        self.persona_b = create_bearer_context(
            name="Persona B",
            token="token-b-67890",
            target_domain=self.target,
            role_hint="customer",
            persona_role=PersonaRole.STANDARD_USER,
        )
        self.persona_admin = create_bearer_context(
            name="Admin Persona",
            token="admin-token-9999",
            target_domain=self.target,
            role_hint="admin",
            persona_role=PersonaRole.ADMINISTRATOR,
        )
        self.anonymous = create_anonymous_context(self.target)

    def test_object_identity_creation_and_deterministic_id(self) -> None:
        obj = create_object_identity(
            target_domain=self.target,
            resource_type="order",
            object_id="ord-1001",
            owner_persona_id=self.persona_a.id,
            owner_role_hint="customer",
            canonical_uri="/api/orders/ord-1001",
            discovery_source="OPENAPI_PARAM",
        )
        self.assertTrue(obj.id.startswith("obj-id-"))
        self.assertEqual(obj.resource_type, "order")
        self.assertEqual(obj.object_id, "ord-1001")
        self.assertEqual(obj.owner_persona_id, self.persona_a.id)

        # Determinism check
        same_id = make_object_identity_id(self.target, "order", "ord-1001")
        self.assertEqual(obj.id, same_id)

    def test_expectation_resolution_anonymous(self) -> None:
        # Protected endpoint without auth -> EXPECTED_DENY
        exp_deny, r1 = resolve_authorization_expectation(
            self.anonymous, "/api/profile", "GET", requires_auth=True
        )
        self.assertEqual(exp_deny, AuthorizationExpectation.EXPECTED_DENY)

        # Public endpoint -> EXPECTED_ALLOW
        exp_allow, r2 = resolve_authorization_expectation(
            self.anonymous, "/api/health", "GET", requires_auth=False
        )
        self.assertEqual(exp_allow, AuthorizationExpectation.EXPECTED_ALLOW)

    def test_expectation_resolution_object_ownership_bola(self) -> None:
        order_a = create_object_identity(
            target_domain=self.target,
            resource_type="order",
            object_id="ord-1001",
            owner_persona_id=self.persona_a.id,
        )

        # Owner accessing own object -> EXPECTED_ALLOW
        exp_owner, _ = resolve_authorization_expectation(
            self.persona_a, "/api/orders/ord-1001", "GET", object_identity=order_a
        )
        self.assertEqual(exp_owner, AuthorizationExpectation.EXPECTED_ALLOW)

        # Other user accessing object -> EXPECTED_DENY
        exp_other, _ = resolve_authorization_expectation(
            self.persona_b, "/api/orders/ord-1001", "GET", object_identity=order_a
        )
        self.assertEqual(exp_other, AuthorizationExpectation.EXPECTED_DENY)

        # Administrator accessing object -> EXPECTED_ALLOW
        exp_admin, _ = resolve_authorization_expectation(
            self.persona_admin, "/api/orders/ord-1001", "GET", object_identity=order_a
        )
        self.assertEqual(exp_admin, AuthorizationExpectation.EXPECTED_ALLOW)

    def test_expectation_resolution_function_privilege_bfla(self) -> None:
        # Standard user accessing admin endpoint -> EXPECTED_DENY
        exp_user, _ = resolve_authorization_expectation(
            self.persona_a,
            "/api/admin/users",
            "GET",
            endpoint_role_hint="admin",
        )
        self.assertEqual(exp_user, AuthorizationExpectation.EXPECTED_DENY)

        # Admin user accessing admin endpoint -> EXPECTED_ALLOW
        exp_admin, _ = resolve_authorization_expectation(
            self.persona_admin,
            "/api/admin/users",
            "GET",
            endpoint_role_hint="admin",
        )
        self.assertEqual(exp_admin, AuthorizationExpectation.EXPECTED_ALLOW)

    def test_expectation_resolution_unknown_when_evidence_insufficient(self) -> None:
        # Ambiguous route with no object, no role hint, and authenticated persona -> UNKNOWN
        exp, rationale = resolve_authorization_expectation(
            self.persona_a,
            "/api/items/unknown",
            "GET",
            requires_auth=True,
            endpoint_role_hint=None,
        )
        self.assertEqual(exp, AuthorizationExpectation.UNKNOWN)
        self.assertIn("Insufficient explicit permission evidence", rationale)

    def test_matrix_compilation(self) -> None:
        personas = [self.persona_a, self.persona_b, self.persona_admin, self.anonymous]
        endpoints = [
            {"path": "/api/orders/{order_id}", "method": "GET", "is_api": True, "requires_auth_hint": True},
            {"path": "/api/admin/settings", "method": "GET", "is_api": True, "required_role": "admin"},
            {"path": "/api/public/status", "method": "GET", "is_api": True, "requires_auth_hint": False},
        ]
        order_a = create_object_identity(
            target_domain=self.target,
            resource_type="order",
            object_id="ord-777",
            owner_persona_id=self.persona_a.id,
            canonical_uri="/api/orders/ord-777",
        )

        matrix = build_authorization_matrix(
            run_id="run-matrix-1",
            target=self.target,
            personas=personas,
            endpoints=endpoints,
            known_objects=[order_a],
        )

        # 3 endpoints * 4 personas = 12 matrix cells
        self.assertEqual(len(matrix.entries), 12)

        # Query filters
        entries_a = matrix.find_by_subject(self.persona_a.id)
        self.assertEqual(len(entries_a), 3)

        entries_orders = matrix.find_by_path("/api/orders/ord-777")
        self.assertEqual(len(entries_orders), 4)

        entries_by_obj = matrix.find_by_object("ord-777")
        self.assertEqual(len(entries_by_obj), 4)

        # Summary check
        summary = matrix.get_summary()
        self.assertEqual(summary["total_entries"], 12)
        self.assertEqual(summary["subjects_count"], 4)
        self.assertEqual(summary["objects_count"], 1)
        self.assertIn("NOT_EVALUATED", summary["statuses"])

    def test_matrix_entry_alignment_evaluation(self) -> None:
        subj = AuthorizationSubject(
            persona_id=self.persona_b.id,
            persona_name=self.persona_b.name,
            persona_role=self.persona_b.persona_role,
            role_hint=self.persona_b.role_hint,
            is_owner=False,
        )
        res = AuthorizationResource(
            endpoint_path="/api/orders/ord-1001",
            target_domain=self.target,
        )
        op = AuthorizationOperation(http_method="GET")

        entry = AuthorizationMatrixEntry(
            id="cell-1",
            matrix_id="mat-1",
            subject=subj,
            resource=res,
            operation=op,
            expectation=AuthorizationExpectation.EXPECTED_DENY,
        )

        # Initial unobserved state
        self.assertEqual(entry.evaluate_alignment(), MatrixEntryStatus.NOT_EVALUATED)

        # Observed DENY matches EXPECTED_DENY -> EXPECTED_ALIGNMENT
        entry.observation.status = AuthorizationObservationStatus.DENY_OBSERVED
        self.assertEqual(entry.evaluate_alignment(), MatrixEntryStatus.EXPECTED_ALIGNMENT)

        # Observed ALLOW mismatches EXPECTED_DENY -> POTENTIAL_VIOLATION (Unauthorized access!)
        entry.observation.status = AuthorizationObservationStatus.ALLOW_OBSERVED
        self.assertEqual(entry.evaluate_alignment(), MatrixEntryStatus.POTENTIAL_VIOLATION)

        # When expectation is EXPECTED_ALLOW and observed is DENY -> ANOMALY
        object.__setattr__(entry, "expectation", AuthorizationExpectation.EXPECTED_ALLOW)
        entry.observation.status = AuthorizationObservationStatus.DENY_OBSERVED
        self.assertEqual(entry.evaluate_alignment(), MatrixEntryStatus.ANOMALY)

    def test_evidence_graph_matrix_entities_and_observations(self) -> None:
        matrix = AuthorizationMatrix(
            id="mat-ev-test",
            run_id="run-ev-1",
            target=self.target,
        )
        # Entity transformation
        ent = matrix.to_entity("run-ev-1")
        self.assertEqual(ent.entity_type, "AUTHORIZATION_MATRIX")
        self.assertEqual(ent.target, self.target)

        # Observation transformation
        obs = matrix.to_evidence_observation("run-ev-1")
        self.assertEqual(obs.observation_type, "AUTHORIZATION_MATRIX_COMPILED")
        self.assertEqual(obs.collector, "AuthorizationMatrixManager")
        self.assertEqual(obs.value["matrix_id"], "mat-ev-test")


if __name__ == "__main__":
    unittest.main()
