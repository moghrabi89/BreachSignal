from __future__ import annotations

import unittest
from pathlib import Path

from backend.adaptive.contracts import HypothesisType
from backend.adaptive.planner import (
    AUTH_APP_MAPPER_COLLECTOR,
    AUTH_DIFF_VALIDATOR_COLLECTOR,
    BOUNDARY_VALIDATOR_COLLECTOR,
    DeterministicPlanner,
    PolicyGate,
    RuleCandidate,
    RuleRegistry,
)
from backend.database import Database


class TestAuthAppPlanner(unittest.TestCase):
    def setUp(self) -> None:
        self.db_path = Path("test_auth_planner.db")
        self.audit_path = Path("test_auth_planner_audit.jsonl")
        self.db = Database(self.db_path, self.audit_path)
        self.db.init()
        self.run_id = "run-auth-planner-1"
        self.target = "app.example.com"

        self.db.persist_adaptive_evidence({
            "run": {
                "id": self.run_id,
                "target": self.target,
                "status": "RUNNING",
                "trigger": "MANUAL",
                "provenance": {},
            },
            "entities": [],
            "relationships": [],
            "observations": [],
            "evidence_links": [],
        })
        self.registry = RuleRegistry(self.db)
        self.policy_gate = PolicyGate()

    def tearDown(self) -> None:
        for p in (self.db_path, self.audit_path):
            if p.exists():
                p.unlink()

    def test_rule_candidates_for_auth_app_hypotheses(self) -> None:
        hypo = {
            "id": "hypo-role-vis-1",
            "run_id": self.run_id,
            "target": self.target,
            "hypothesis_type": HypothesisType.ROLE_VISIBILITY_REQUIRES_VALIDATION.value,
            "natural_key": "role-vis:app.example.com",
            "statement": "Role visibility check required",
            "status": "OPEN",
            "confidence": 0.8,
            "supporting_evidence_count": 1,
            "contradicting_evidence_count": 0,
            "weakening_evidence_count": 0,
            "rationale": "Test",
            "created_at": "2026-11-07T00:00:00Z",
            "updated_at": "2026-11-07T00:00:00Z",
        }
        self.db.create_hypothesis_record(hypo)

        candidates = self.registry.candidates(
            run_id=self.run_id,
            target=self.target,
            material_delta={"added_observations": ["dummy"]},
            previous_signatures=set(),
        )
        actions = {c.action_type for c in candidates}
        self.assertIn("COMPARE_ROLE_VISIBILITY", actions)
        cand = next(c for c in candidates if c.action_type == "COMPARE_ROLE_VISIBILITY")
        self.assertEqual(cand.collector_name, AUTH_DIFF_VALIDATOR_COLLECTOR)
        self.assertEqual(cand.policy_class, "AUTHENTICATED_APP_VALIDATION")

    def test_policy_gate_authenticated_app_validation(self) -> None:
        policy_safe = self.policy_gate.policy_for_run(self.run_id, profile="LOCAL_SAFE")
        policy_auth = self.policy_gate.policy_for_run(self.run_id, profile="AUTHENTICATED_APP_VALIDATION")

        cand = RuleCandidate(
            rule_id="COMPARE_ROLE_VISIBILITY",
            trigger="role visibility test",
            action_type="COMPARE_ROLE_VISIBILITY",
            collector_name=AUTH_DIFF_VALIDATOR_COLLECTOR,
            target=self.target,
            hypothesis_id="hypo-1",
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=5.0,
            policy_risk=2.0,
            policy_class="AUTHENTICATED_APP_VALIDATION",
        )

        # Blocked under LOCAL_SAFE
        allowed_safe, reason_safe = self.policy_gate.evaluate(cand, policy_safe)
        self.assertFalse(allowed_safe)
        self.assertIn("requires AUTHENTICATED_APP_VALIDATION", reason_safe)

        # Allowed under AUTHENTICATED_APP_VALIDATION
        allowed_auth, reason_auth = self.policy_gate.evaluate(cand, policy_auth)
        self.assertTrue(allowed_auth)
        self.assertIn("satisfies AUTHENTICATED_APP_VALIDATION", reason_auth)
        self.assertIn(AUTH_APP_MAPPER_COLLECTOR, policy_auth["allowed_collectors"])

    def test_policy_gate_mutation_guard(self) -> None:
        policy_auth = self.policy_gate.policy_for_run(
            self.run_id, profile="AUTHENTICATED_APP_VALIDATION", mutation_allowed=False
        )

        cand_post = RuleCandidate(
            rule_id="VALIDATE_STATE_TRANSITION",
            trigger="transition test",
            action_type="VALIDATE_STATE_TRANSITION",
            collector_name=BOUNDARY_VALIDATOR_COLLECTOR,
            target=self.target,
            hypothesis_id="hypo-1",
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=5.0,
            policy_risk=5.0,
            policy_class="AUTHENTICATED_APP_VALIDATION",
            http_method="POST",
            is_mutation=True,
        )

        # Blocked by default mutation guard
        allowed, reason = self.policy_gate.evaluate(cand_post, policy_auth)
        self.assertFalse(allowed)
        self.assertIn("blocked by default safety policy", reason)

        # Allowed if mutation explicitly opted-in
        policy_mutation = self.policy_gate.policy_for_run(
            self.run_id, profile="AUTHENTICATED_APP_VALIDATION", mutation_allowed=True
        )
        allowed_mut, reason_mut = self.policy_gate.evaluate(cand_post, policy_mutation)
        self.assertTrue(allowed_mut)

    def test_planner_selection_with_auth_app_policy(self) -> None:
        hypo = {
            "id": "hypo-sess-1",
            "run_id": self.run_id,
            "target": self.target,
            "hypothesis_type": HypothesisType.SESSION_BOUNDARY_REQUIRES_VALIDATION.value,
            "natural_key": "sess:app.example.com",
            "statement": "Session boundary check",
            "status": "OPEN",
            "confidence": 0.85,
            "supporting_evidence_count": 1,
            "contradicting_evidence_count": 0,
            "weakening_evidence_count": 0,
            "rationale": "Test",
            "created_at": "2026-11-07T00:00:00Z",
            "updated_at": "2026-11-07T00:00:00Z",
        }
        self.db.create_hypothesis_record(hypo)

        planner = DeterministicPlanner(
            self.db,
            policy_profile="AUTHENTICATED_APP_VALIDATION",
            authorized_validation_allowed=True,
        )
        decisions = planner.plan_run(
            run_id=self.run_id,
            target=self.target,
            criticality="HIGH",
            material_delta={"added_observations": ["session_boundary:dummy"]},
        )
        self.assertGreater(len(decisions), 0)
        selected = [d for d in decisions if d["decision"] == "SELECTED"]
        self.assertTrue(any(d["action"] == "VALIDATE_SESSION_BOUNDARY" for d in selected))


if __name__ == "__main__":
    unittest.main()
