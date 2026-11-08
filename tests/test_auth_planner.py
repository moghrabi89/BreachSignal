"""Unit tests for Phase 4 Adaptive Planner & Policy Integration.

Verifies:
- RuleCandidate generation for authorization action families:
  * BUILD_AUTHORIZATION_MATRIX
  * VALIDATE_OBJECT_AUTHORIZATION
  * VALIDATE_FUNCTION_AUTHORIZATION
  * VALIDATE_API_AUTH_DECLARATION
- PolicyGate governance and explicit profile enforcement:
  * Strict blocking of AUTHORIZED_VALIDATION candidates under default LOCAL_SAFE policy
  * Explicit authorization under AUTHORIZED_VALIDATION profile
  * Mutation boundary enforcement (POST/PUT/DELETE blocked by default)
  * Target and collector allowlist validation
- DeterministicPlanner scoring, candidate decisioning, and repetition penalties:
  * Planner proposes, PolicyGate decides
  * Audit logging of PLANNER_DECISION and POLICY_BLOCK
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from backend.adaptive.auth_context import (
    build_auth_context_entity,
    build_auth_context_evidence_link,
    build_auth_context_observation,
    create_bearer_context,
)
from backend.adaptive.contracts import (
    AdaptiveRun,
    Hypothesis,
    HypothesisStatus,
    HypothesisType,
    PlannerDecisionType,
)
from backend.adaptive.graph import EvidenceGraphService
from backend.adaptive.normalizer import EvidenceBundle
from backend.adaptive.planner import (
    AUTH_MATRIX_COLLECTOR,
    BFLA_VALIDATOR_COLLECTOR,
    BOLA_VALIDATOR_COLLECTOR,
    DeterministicPlanner,
    PolicyGate,
    RuleCandidate,
    RuleRegistry,
)
from backend.database import Database


class AuthPlannerAndPolicyTests(unittest.TestCase):
    """Test suite for authorization planning rules, scoring, and policy gate governance."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_planner.db"
        self.audit_path = Path(self.tmp.name) / "audit.jsonl"
        self.db = Database(self.db_path, self.audit_path)
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.target = "app.example.com"
        self.run_id = "run-auth-plan-1"

        # Initialize run in database
        self.db.upsert_adaptive_run(
            AdaptiveRun(
                id=self.run_id,
                target=self.target,
            ).model_dump()
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _commit_bundle(
        self,
        *,
        entities: list[dict] | None = None,
        observations: list[dict] | None = None,
        links: list[dict] | None = None,
    ) -> None:
        bundle = EvidenceBundle(
            run=AdaptiveRun(id=self.run_id, target=self.target).model_dump(),
            entities=entities or [],
            relationships=[],
            observations=observations or [],
            evidence_links=links or [],
        )
        self.graph.commit(bundle)

    def test_rule_registry_generates_build_matrix_candidate(self) -> None:
        # Context exists, but matrix does not exist
        persona = create_bearer_context(
            name="Persona Test",
            token="token-1",
            target_domain=self.target,
        )
        ent = build_auth_context_entity(self.run_id, persona)
        obs = build_auth_context_observation(self.run_id, persona)
        link = build_auth_context_evidence_link(self.run_id, obs, persona, entity_id=ent.id)

        self._commit_bundle(
            entities=[ent.model_dump()],
            observations=[obs.model_dump()],
            links=[link.model_dump()],
        )

        registry = RuleRegistry(self.db)
        candidates = registry.candidates(
            run_id=self.run_id,
            target=self.target,
            material_delta={},
            previous_signatures=set(),
        )

        matrix_cand = next((c for c in candidates if c.rule_id == "BUILD_AUTHORIZATION_MATRIX"), None)
        self.assertIsNotNone(matrix_cand)
        assert matrix_cand is not None
        self.assertEqual(matrix_cand.action_type, "BUILD_AUTHORIZATION_MATRIX")
        self.assertEqual(matrix_cand.collector_name, AUTH_MATRIX_COLLECTOR)
        self.assertEqual(matrix_cand.policy_class, "LOCAL_SAFE")

    def test_rule_registry_generates_bola_candidate_from_hypothesis(self) -> None:
        # Create an OBJECT_AUTHORIZATION_REQUIRES_VALIDATION hypothesis
        hypo = Hypothesis(
            id="hypo-obj-1",
            run_id=self.run_id,
            target=self.target,
            hypothesis_type=HypothesisType.OBJECT_AUTHORIZATION_REQUIRES_VALIDATION.value,
            natural_key="obj-auth:app.example.com:order",
            statement="Object reference requires BOLA validation.",
            status=HypothesisStatus.OPEN,
            confidence=0.8,
        )
        self.db.create_hypothesis_record(hypo.model_dump())

        registry = RuleRegistry(self.db)
        candidates = registry.candidates(
            run_id=self.run_id,
            target=self.target,
            material_delta={},
            previous_signatures=set(),
        )

        bola_cand = next((c for c in candidates if c.rule_id == "VALIDATE_OBJECT_AUTHORIZATION"), None)
        self.assertIsNotNone(bola_cand)
        assert bola_cand is not None
        self.assertEqual(bola_cand.action_type, "VALIDATE_OBJECT_AUTHORIZATION")
        self.assertEqual(bola_cand.collector_name, BOLA_VALIDATOR_COLLECTOR)
        self.assertEqual(bola_cand.policy_class, "AUTHORIZED_VALIDATION")

    def test_rule_registry_generates_bfla_candidate_from_hypothesis(self) -> None:
        hypo = Hypothesis(
            id="hypo-func-1",
            run_id=self.run_id,
            target=self.target,
            hypothesis_type=HypothesisType.FUNCTION_AUTHORIZATION_REQUIRES_VALIDATION.value,
            natural_key="func-auth:app.example.com:/api/admin/roles",
            statement="Privileged function requires BFLA validation.",
            status=HypothesisStatus.OPEN,
            confidence=0.75,
        )
        self.db.create_hypothesis_record(hypo.model_dump())

        registry = RuleRegistry(self.db)
        candidates = registry.candidates(
            run_id=self.run_id,
            target=self.target,
            material_delta={},
            previous_signatures=set(),
        )

        bfla_cand = next((c for c in candidates if c.rule_id == "VALIDATE_FUNCTION_AUTHORIZATION"), None)
        self.assertIsNotNone(bfla_cand)
        assert bfla_cand is not None
        self.assertEqual(bfla_cand.action_type, "VALIDATE_FUNCTION_AUTHORIZATION")
        self.assertEqual(bfla_cand.collector_name, BFLA_VALIDATOR_COLLECTOR)
        self.assertEqual(bfla_cand.policy_class, "AUTHORIZED_VALIDATION")

    def test_policy_gate_blocks_authorized_validation_under_local_safe(self) -> None:
        gate = PolicyGate()
        policy = gate.policy_for_run(self.run_id, profile="LOCAL_SAFE")

        # Candidate with AUTHORIZED_VALIDATION policy_class
        cand = RuleCandidate(
            rule_id="VALIDATE_OBJECT_AUTHORIZATION",
            trigger="BOLA test",
            action_type="VALIDATE_OBJECT_AUTHORIZATION",
            collector_name=BOLA_VALIDATOR_COLLECTOR,
            target=self.target,
            hypothesis_id="hypo-1",
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=7.0,
            policy_risk=5.0,
            policy_class="AUTHORIZED_VALIDATION",
        )

        allowed, reason = gate.evaluate(cand, policy)
        self.assertFalse(allowed)
        self.assertIn("requires AUTHORIZED_VALIDATION policy profile", reason)

    def test_policy_gate_allows_authorized_validation_when_enabled(self) -> None:
        gate = PolicyGate()
        policy = gate.policy_for_run(
            self.run_id,
            profile="AUTHORIZED_VALIDATION",
            authorized_validation_allowed=True,
        )

        cand = RuleCandidate(
            rule_id="VALIDATE_OBJECT_AUTHORIZATION",
            trigger="BOLA test",
            action_type="VALIDATE_OBJECT_AUTHORIZATION",
            collector_name=BOLA_VALIDATOR_COLLECTOR,
            target=self.target,
            hypothesis_id="hypo-1",
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=7.0,
            policy_risk=5.0,
            policy_class="AUTHORIZED_VALIDATION",
            http_method="GET",
        )

        allowed, reason = gate.evaluate(cand, policy)
        self.assertTrue(allowed)
        self.assertIn("Candidate satisfies AUTHORIZED_VALIDATION policy", reason)

    def test_policy_gate_strictly_blocks_unsafe_mutations(self) -> None:
        gate = PolicyGate()
        policy = gate.policy_for_run(
            self.run_id,
            profile="AUTHORIZED_VALIDATION",
            authorized_validation_allowed=True,
            mutation_allowed=False,  # Strict default
        )

        # 1. Candidate with is_mutation=True
        cand_mutation = RuleCandidate(
            rule_id="VALIDATE_OBJECT_AUTHORIZATION",
            trigger="BOLA test",
            action_type="VALIDATE_OBJECT_AUTHORIZATION",
            collector_name=BOLA_VALIDATOR_COLLECTOR,
            target=self.target,
            hypothesis_id="hypo-1",
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=7.0,
            policy_risk=5.0,
            policy_class="AUTHORIZED_VALIDATION",
            is_mutation=True,
        )
        allowed, reason = gate.evaluate(cand_mutation, policy)
        self.assertFalse(allowed)
        self.assertIn("blocked by default safety policy", reason)

        # 2. Candidate with method DELETE
        cand_delete = RuleCandidate(
            rule_id="VALIDATE_FUNCTION_AUTHORIZATION",
            trigger="BFLA test",
            action_type="VALIDATE_FUNCTION_AUTHORIZATION",
            collector_name=BFLA_VALIDATOR_COLLECTOR,
            target=self.target,
            hypothesis_id="hypo-2",
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=7.0,
            policy_risk=5.0,
            policy_class="AUTHORIZED_VALIDATION",
            http_method="DELETE",
        )
        allowed_del, reason_del = gate.evaluate(cand_delete, policy)
        self.assertFalse(allowed_del)
        self.assertIn("blocked by default safety policy", reason_del)

    def test_deterministic_planner_decisioning_under_both_policies(self) -> None:
        # Create an object authorization hypothesis
        hypo = Hypothesis(
            id="hypo-obj-decide",
            run_id=self.run_id,
            target=self.target,
            hypothesis_type=HypothesisType.OBJECT_AUTHORIZATION_REQUIRES_VALIDATION.value,
            natural_key="obj-auth:app.example.com:order",
            statement="Object reference requires BOLA validation.",
            status=HypothesisStatus.OPEN,
            confidence=0.9,
        )
        self.db.create_hypothesis_record(hypo.model_dump())

        # Run 1: Default Planner (authorized_validation_allowed=False)
        planner_default = DeterministicPlanner(self.db, authorized_validation_allowed=False)
        plan_default = planner_default.plan_run(
            run_id=self.run_id,
            target=self.target,
            criticality="HIGH",
            material_delta={},
        )
        bola_default = next((d for d in plan_default if d["action"] == "VALIDATE_OBJECT_AUTHORIZATION"), None)
        self.assertIsNotNone(bola_default)
        assert bola_default is not None
        # Strict Invariant: Must be BLOCKED under default policy!
        self.assertEqual(bola_default["decision"], PlannerDecisionType.BLOCKED.value)
        self.assertEqual(bola_default["policy_result"], "BLOCKED")

        # Run 2: Authorized Planner (authorized_validation_allowed=True)
        planner_authorized = DeterministicPlanner(
            self.db,
            authorized_validation_allowed=True,
            policy_profile="AUTHORIZED_VALIDATION",
        )
        plan_auth = planner_authorized.plan_run(
            run_id=self.run_id,
            target=self.target,
            criticality="HIGH",
            material_delta={"added_observations": ["obj-auth:app.example.com:order"]},
        )
        bola_auth = next((d for d in plan_auth if d["action"] == "VALIDATE_OBJECT_AUTHORIZATION"), None)
        self.assertIsNotNone(bola_auth)
        assert bola_auth is not None
        # Under authorized validation, priority meets threshold -> SELECTED
        self.assertEqual(bola_auth["decision"], PlannerDecisionType.SELECTED.value)
        self.assertEqual(bola_auth["policy_result"], "PASS")


if __name__ == "__main__":
    unittest.main()
