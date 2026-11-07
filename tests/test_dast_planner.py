"""Tests for BreachSignal DAST Planner & Policy Integration (Phase 7)."""

from __future__ import annotations

import unittest
from unittest.mock import MagicMock

from backend.adaptive.planner import (
    API_INPUT_VALIDATOR_COLLECTOR,
    CMD_VALIDATOR_COLLECTOR,
    GQL_VALIDATOR_COLLECTOR,
    LFI_VALIDATOR_COLLECTOR,
    SQLI_VALIDATOR_COLLECTOR,
    SSRF_VALIDATOR_COLLECTOR,
    SSTI_VALIDATOR_COLLECTOR,
    XSS_VALIDATOR_COLLECTOR,
    PolicyGate,
    RuleCandidate,
    RuleRegistry,
)


class TestDastPlanner(unittest.TestCase):
    def setUp(self) -> None:
        self.mock_db = MagicMock()
        self.registry = RuleRegistry(self.mock_db)
        self.policy_gate = PolicyGate()

    def test_dast_candidates_generated_from_hypotheses(self) -> None:
        self.mock_db.list_hypotheses_for_run.return_value = [
            {
                "id": "hyp-sqli-1",
                "status": "OPEN",
                "hypothesis_type": "SQL_INJECTION_SUSPECTED",
                "natural_key": "sqli:param-1",
                "confidence": 0.8,
            },
            {
                "id": "hyp-xss-1",
                "status": "OPEN",
                "hypothesis_type": "XSS_SUSPECTED",
                "natural_key": "xss:param-2",
                "confidence": 0.85,
            },
            {
                "id": "hyp-ssrf-1",
                "status": "OPEN",
                "hypothesis_type": "SSRF_SUSPECTED",
                "natural_key": "ssrf:param-3",
                "confidence": 0.75,
            },
            {
                "id": "hyp-cmd-1",
                "status": "OPEN",
                "hypothesis_type": "COMMAND_INJECTION_SUSPECTED",
                "natural_key": "cmd:param-4",
                "confidence": 0.9,
            },
        ]
        self.mock_db.adaptive_graph_snapshot.return_value = {"entities": []}
        self.mock_db.adaptive_evidence_for_run.return_value = []

        candidates = self.registry.candidates(
            run_id="run-1",
            target="https://target.local",
            material_delta={},
            previous_signatures=set(),
        )

        rule_ids = [c.rule_id for c in candidates]
        self.assertIn("VALIDATE_SQL_INJECTION", rule_ids)
        self.assertIn("VALIDATE_XSS", rule_ids)
        self.assertIn("VALIDATE_SSRF", rule_ids)
        self.assertIn("VALIDATE_COMMAND_INJECTION", rule_ids)

        for c in candidates:
            self.assertEqual(c.policy_class, "DAST_INJECTION_VALIDATION")

    def test_policy_gate_allowlist_for_dast(self) -> None:
        policy = self.policy_gate.policy_for_run("run-1", profile="DAST_INJECTION_VALIDATION")
        self.assertEqual(policy["profile"], "DAST_INJECTION_VALIDATION")
        allowed = policy["allowed_collectors"]

        self.assertIn(SQLI_VALIDATOR_COLLECTOR, allowed)
        self.assertIn(XSS_VALIDATOR_COLLECTOR, allowed)
        self.assertIn(SSTI_VALIDATOR_COLLECTOR, allowed)
        self.assertIn(SSRF_VALIDATOR_COLLECTOR, allowed)
        self.assertIn(LFI_VALIDATOR_COLLECTOR, allowed)
        self.assertIn(CMD_VALIDATOR_COLLECTOR, allowed)
        self.assertIn(API_INPUT_VALIDATOR_COLLECTOR, allowed)
        self.assertIn(GQL_VALIDATOR_COLLECTOR, allowed)

    def test_policy_gate_evaluation_permits_dast(self) -> None:
        candidate = RuleCandidate(
            rule_id="VALIDATE_SQL_INJECTION",
            trigger="test trigger",
            action_type="VALIDATE_SQL_INJECTION",
            collector_name=SQLI_VALIDATOR_COLLECTOR,
            target="https://target.local",
            hypothesis_id="hyp-1",
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=10.0,
            expected_information_gain=15.0,
            execution_cost=5.0,
            policy_risk=2.0,
            policy_class="DAST_INJECTION_VALIDATION",
        )

        # Under LOCAL_SAFE policy: blocked
        local_safe_policy = self.policy_gate.policy_for_run("run-1", profile="LOCAL_SAFE")
        allowed, reason = self.policy_gate.evaluate(candidate, local_safe_policy)
        self.assertFalse(allowed)
        self.assertIn("not permitted by current policy", reason)

        # Under DAST_INJECTION_VALIDATION policy: allowed
        dast_policy = self.policy_gate.policy_for_run("run-1", profile="DAST_INJECTION_VALIDATION")
        allowed_dast, reason_dast = self.policy_gate.evaluate(candidate, dast_policy)
        self.assertTrue(allowed_dast)


if __name__ == "__main__":
    unittest.main()
