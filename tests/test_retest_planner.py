"""Unit tests for Continuous Retest Planner, Policy Gate & Normalizer Integration (Phases C7, C8)."""

import unittest
from unittest.mock import MagicMock

from backend.adaptive.contracts import HypothesisType
from backend.adaptive.normalizer import ObservationNormalizer
from backend.adaptive.planner import (
    RETEST_EXECUTOR_COLLECTOR,
    DeterministicPlanner,
    PolicyGate,
    RuleCandidate,
    RuleRegistry,
)
from backend.collectors.base import CollectorOutcome


class TestRetestPlanner(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_db = MagicMock()
        self.mock_db.adaptive_graph_snapshot.return_value = {
            "run": {
                "id": "run_test_retest",
                "scope_preset": "CONTINUOUS_RETEST",
                "provenance": {"continuous_retest": True},
            },
            "entities": [],
        }
        self.mock_db.adaptive_evidence_for_run.return_value = []
        self.mock_db.planner_candidate_signatures_for_run.return_value = set()

    def test_candidate_generation_for_retest_hypothesis(self) -> None:
        hypotheses = [
            {
                "id": "hypo-retest-1",
                "status": "OPEN",
                "hypothesis_type": HypothesisType.RETEST_PENDING_REQUIRES_VALIDATION.value,
                "natural_key": "example.com:finding-1",
                "confidence": 0.95,
            }
        ]
        self.mock_db.list_hypotheses_for_run.return_value = hypotheses

        registry = RuleRegistry(self.mock_db)
        candidates = registry.candidates(
            run_id="run_test_retest",
            target="example.com",
            material_delta={"continuous_retest": True},
            previous_signatures=set(),
        )

        rule_ids = {c.rule_id for c in candidates}
        self.assertIn("RETEST_TARGETED_FINDING", rule_ids)
        cand = next(c for c in candidates if c.rule_id == "RETEST_TARGETED_FINDING")
        self.assertEqual(cand.collector_name, RETEST_EXECUTOR_COLLECTOR)
        self.assertEqual(cand.policy_class, "CONTINUOUS_RETEST")

    def test_candidate_generation_for_delta_retest_request(self) -> None:
        self.mock_db.list_hypotheses_for_run.return_value = []

        registry = RuleRegistry(self.mock_db)
        candidates = registry.candidates(
            run_id="run_test_retest",
            target="example.com",
            material_delta={"retest_requested": True},
            previous_signatures=set(),
        )

        rule_ids = {c.rule_id for c in candidates}
        self.assertIn("RETEST_TARGETED_FINDING", rule_ids)

    def test_policy_gate_continuous_retest_profile(self) -> None:
        gate = PolicyGate()
        policy = gate.policy_for_run(
            "run_test_retest", profile="CONTINUOUS_RETEST",
            mutation_allowed=True, execution_grant_id="grant-test-retest",
        )

        self.assertEqual(policy["profile"], "CONTINUOUS_RETEST")
        self.assertIn(RETEST_EXECUTOR_COLLECTOR, policy["allowed_collectors"])

        candidate = RuleCandidate(
            rule_id="RETEST_TARGETED_FINDING",
            trigger="Remediation claim reported",
            action_type="RETEST_TARGETED_FINDING",
            collector_name=RETEST_EXECUTOR_COLLECTOR,
            target="example.com",
            hypothesis_id="hypo-retest-1",
            target_entity_id=None,
            evidence_strength=24.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=4.0,
            policy_risk=1.0,
            policy_class="CONTINUOUS_RETEST",
            http_method="POST",
            operation_methods=("GET", "POST"),
            is_mutation=True,
        )

        allowed, reason = gate.evaluate(candidate, policy)
        self.assertTrue(allowed)
        self.assertIn("CONTINUOUS_RETEST", reason)

        # Blocked in LOCAL_SAFE without authorization
        local_policy = gate.policy_for_run("run_test_retest", profile="LOCAL_SAFE")
        blocked, block_reason = gate.evaluate(candidate, local_policy)
        self.assertFalse(blocked)
        self.assertIn("requires CONTINUOUS_RETEST", block_reason)

    def test_deterministic_planner_retest_decision(self) -> None:
        planner = DeterministicPlanner(
            self.mock_db,
            policy_profile="CONTINUOUS_RETEST",
            authorized_validation_allowed=True,
            mutation_allowed=True,
            execution_grant_id="grant-test-retest",
        )

        hypotheses = [
            {
                "id": "hypo-retest-1",
                "status": "OPEN",
                "hypothesis_type": HypothesisType.RETEST_PENDING_REQUIRES_VALIDATION.value,
                "natural_key": "example.com:finding-1",
                "confidence": 0.95,
            }
        ]
        self.mock_db.list_hypotheses_for_run.return_value = hypotheses

        plan = planner.plan_run(
            run_id="run_test_retest",
            target="example.com",
            criticality="HIGH",
            material_delta={"continuous_retest": True},
        )
        self.mock_db.persist_planner_plan.assert_called_once()
        self.assertIsInstance(plan, list)

    def test_normalizer_retest_and_regression_observations(self) -> None:
        normalizer = ObservationNormalizer()
        outcome = CollectorOutcome(
            name="targeted_retest_executor",
            layer=11,
            status="SUCCESS",
            data_origin="ADAPTIVE_RETEST",
            findings=[
                {
                    "title": "Regressed SQL Injection",
                    "summary": "Flaw reproduced after fix",
                    "confidence": 0.95,
                    "metadata": {"finding_id": "find-101"},
                }
            ],
            notes="Retest completed with 1 closure and 1 regression",
            duration_ms=45.2,
            details={
                "retest_verdicts": [
                    {
                        "finding_id": "find-100",
                        "verdict": "VERIFIED_FIXED",
                        "initial_lifecycle_state": "REMEDIATION_REPORTED",
                        "new_lifecycle_state": "CLOSED_VERIFIED",
                        "reasoning": "Authoritative probe confirmed patch applied",
                        "confidence": 0.98,
                    }
                ],
                "regression_events": [
                    {
                        "event_id": "reg-101",
                        "finding_id": "find-101",
                        "previous_state": "CLOSED_VERIFIED",
                        "trigger_surface_change": "Commit abc123 altered parameter sanitation",
                        "evidence_summary": "Payload returned SQL error signature",
                    }
                ],
            },
        )

        bundle = normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-retest-norm-1",
            outcomes=[outcome],
        )

        obs_types = {obs["observation_type"] for obs in bundle.observations}
        self.assertIn("RETEST_VERDICT_OBSERVED", obs_types)
        self.assertIn("REGRESSION_ALERT_OBSERVED", obs_types)
        self.assertIn("RETEST_SIGNAL_OBSERVED", obs_types)

        verdict_obs = next(o for o in bundle.observations if o["observation_type"] == "RETEST_VERDICT_OBSERVED")
        self.assertEqual(verdict_obs["value"]["verdict"], "VERIFIED_FIXED")
        self.assertEqual(verdict_obs["value"]["new_lifecycle_state"], "CLOSED_VERIFIED")

        reg_obs = next(o for o in bundle.observations if o["observation_type"] == "REGRESSION_ALERT_OBSERVED")
        self.assertEqual(reg_obs["value"]["finding_id"], "find-101")
        self.assertEqual(reg_obs["value"]["previous_state"], "CLOSED_VERIFIED")


if __name__ == "__main__":
    unittest.main()
