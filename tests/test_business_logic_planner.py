"""Unit tests for BreachSignal Business Logic Planner & Policy Gate Integration (Phase A7)."""

import unittest
from unittest.mock import MagicMock

from backend.adaptive.contracts import HypothesisType
from backend.adaptive.planner import (
    APPROVAL_STATE_VALIDATOR_COLLECTOR,
    LIMIT_BOUNDARY_VALIDATOR_COLLECTOR,
    REPLAY_IDEMPOTENCY_VALIDATOR_COLLECTOR,
    SEQUENCE_PREREQ_VALIDATOR_COLLECTOR,
    DeterministicPlanner,
    PolicyGate,
    RuleCandidate,
    RuleRegistry,
)


class TestBusinessLogicPlanner(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_db = MagicMock()
        self.mock_db.adaptive_graph_snapshot.return_value = {
            "run": {
                "id": "run_test_bl",
                "scope_preset": "BUSINESS_LOGIC_VALIDATION",
                "provenance": {"business_logic_validation": True},
            },
            "entities": [],
        }
        self.mock_db.adaptive_evidence_for_run.return_value = []
        self.mock_db.planner_candidate_signatures_for_run.return_value = set()

    def test_candidate_generation_for_business_logic_hypotheses(self) -> None:
        hypotheses = [
            {
                "id": "hypo-1",
                "status": "OPEN",
                "hypothesis_type": HypothesisType.SEQUENCE_INVARIANT_SUSPECTED.value,
                "natural_key": "example.com:/checkout/confirm",
                "confidence": 0.85,
            },
            {
                "id": "hypo-2",
                "status": "OPEN",
                "hypothesis_type": HypothesisType.REPLAY_SUSPECTED.value,
                "natural_key": "example.com:/promotions/redeem",
                "confidence": 0.9,
            },
            {
                "id": "hypo-3",
                "status": "OPEN",
                "hypothesis_type": HypothesisType.LIMIT_INVARIANT_SUSPECTED.value,
                "natural_key": "example.com:/cart/items",
                "confidence": 0.8,
            },
            {
                "id": "hypo-4",
                "status": "OPEN",
                "hypothesis_type": HypothesisType.APPROVAL_CHAIN_SUSPECTED.value,
                "natural_key": "example.com:/po/approve",
                "confidence": 0.95,
            },
        ]
        self.mock_db.list_hypotheses_for_run.return_value = hypotheses

        registry = RuleRegistry(self.mock_db)
        candidates = registry.candidates(
            run_id="run_test_bl",
            target="example.com",
            material_delta={"business_logic_validation": True},
            previous_signatures=set(),
        )

        rule_ids = {c.rule_id for c in candidates}
        self.assertIn("VALIDATE_SEQUENCE_INVARIANT", rule_ids)
        self.assertIn("VALIDATE_REPLAY", rule_ids)
        self.assertIn("VALIDATE_LIMIT_INVARIANT", rule_ids)
        self.assertIn("VALIDATE_APPROVAL_CHAIN", rule_ids)

        seq_cand = next(c for c in candidates if c.rule_id == "VALIDATE_SEQUENCE_INVARIANT")
        self.assertEqual(seq_cand.collector_name, SEQUENCE_PREREQ_VALIDATOR_COLLECTOR)
        self.assertEqual(seq_cand.policy_class, "BUSINESS_LOGIC_VALIDATION")
        self.assertEqual(seq_cand.operation_methods, ("POST",))
        self.assertTrue(seq_cand.is_mutation)

    def test_policy_gate_business_logic_profile(self) -> None:
        gate = PolicyGate()
        policy = gate.policy_for_run(
            "run_test_bl", profile="BUSINESS_LOGIC_VALIDATION",
            mutation_allowed=True, execution_grant_id="grant-test-bl",
        )

        self.assertEqual(policy["profile"], "BUSINESS_LOGIC_VALIDATION")
        allowed = policy["allowed_collectors"]
        self.assertIn(SEQUENCE_PREREQ_VALIDATOR_COLLECTOR, allowed)
        self.assertIn(REPLAY_IDEMPOTENCY_VALIDATOR_COLLECTOR, allowed)
        self.assertIn(LIMIT_BOUNDARY_VALIDATOR_COLLECTOR, allowed)
        self.assertIn(APPROVAL_STATE_VALIDATOR_COLLECTOR, allowed)

        candidate = RuleCandidate(
            rule_id="VALIDATE_SEQUENCE_INVARIANT",
            trigger="Sequence test",
            action_type="VALIDATE_SEQUENCE_INVARIANT",
            collector_name=SEQUENCE_PREREQ_VALIDATOR_COLLECTOR,
            target="example.com",
            hypothesis_id="hypo-1",
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=20.0,
            expected_information_gain=20.0,
            execution_cost=4.0,
            policy_risk=1.0,
            policy_class="BUSINESS_LOGIC_VALIDATION",
            http_method="POST", operation_methods=("POST",), is_mutation=True,
        )

        allowed_bool, reason = gate.evaluate(candidate, policy)
        self.assertTrue(allowed_bool)
        self.assertIn("satisfies BUSINESS_LOGIC_VALIDATION policy", reason)

    def test_deterministic_planner_selection(self) -> None:
        hypotheses = [
            {
                "id": "hypo-1",
                "status": "OPEN",
                "hypothesis_type": HypothesisType.SEQUENCE_INVARIANT_SUSPECTED.value,
                "natural_key": "example.com:/checkout/confirm",
                "confidence": 0.95,
            }
        ]
        self.mock_db.list_hypotheses_for_run.return_value = hypotheses
        self.mock_db.adaptive_evidence_for_run.return_value = []
        self.mock_db.planner_candidate_signatures_for_run.return_value = set()

        planner = DeterministicPlanner(
            db=self.mock_db,
            policy_profile="BUSINESS_LOGIC_VALIDATION",
            authorized_validation_allowed=True,
            mutation_allowed=True,
            execution_grant_id="grant-test-bl",
        )

        planner.plan_run(
            run_id="run_test_bl",
            target="example.com",
            criticality="HIGH",
            material_delta={"is_first_run": True, "added_observations": []},
            iteration=0,
        )

        self.mock_db.persist_planner_plan.assert_called_once()
        persisted = self.mock_db.persist_planner_plan.call_args[0][0]
        decisions = persisted["decisions"]
        candidates = persisted["candidates"]
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0]["decision"], "SELECTED")
        self.assertEqual(candidates[0]["collector_name"], SEQUENCE_PREREQ_VALIDATOR_COLLECTOR)


if __name__ == "__main__":
    unittest.main()
