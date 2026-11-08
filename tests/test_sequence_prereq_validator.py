"""Unit tests for BreachSignal Sequence & Prerequisite Validator (Phase A3)."""

import unittest
from typing import Any

from backend.adaptive.business_logic_contracts import (
    BusinessLogicVerdict,
    BusinessRuleType,
    WorkflowInvariant,
)
from backend.adaptive.workers.sequence_prereq_validator import (
    SequencePrerequisiteValidator,
)


class TestSequencePrerequisiteValidator(unittest.TestCase):
    def test_sequence_violation_confirmed(self) -> None:
        def fake_executor(url: str, method: str = "GET", **kwargs: Any) -> dict[str, Any]:
            # Directly invoking checkout confirmation succeeds with 200 without cart review
            return {"status": 200, "text": '{"status": "order_confirmed"}'}

        validator = SequencePrerequisiteValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.SEQUENCE,
            target_operation="/api/checkout/confirm",
            description="Checkout confirmation requires cart review",
            prerequisite_operation="/api/cart/review",
        )

        obs = validator.validate_invariant("http://testserver", inv)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.CONFIRMED_VIOLATION)
        self.assertTrue(obs.is_violation)
        self.assertEqual(obs.impact_estimate, "HIGH")
        self.assertIn("succeeded (HTTP 200)", obs.contradiction_detail or "")

    def test_sequence_enforced(self) -> None:
        def fake_executor(url: str, method: str = "GET", **kwargs: Any) -> dict[str, Any]:
            # Invoking checkout confirmation fails with 428 Precondition Required
            return {"status": 428, "text": '{"error": "Cart review required"}'}

        validator = SequencePrerequisiteValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.PREREQUISITE,
            target_operation="/api/checkout/confirm",
            description="Checkout confirmation requires cart review",
            prerequisite_operation="/api/cart/review",
        )

        obs = validator.validate_invariant("http://testserver", inv)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.ENFORCED)
        self.assertFalse(obs.is_violation)

    def test_collector_orchestration_and_findings(self) -> None:
        def fake_executor(url: str, method: str = "GET", **kwargs: Any) -> dict[str, Any]:
            if "cart/review" in url or "checkout/confirm" in url:
                return {"status": 200, "text": '{"workflow": "ok"}'}
            if "admin/deploy" in url:
                return {"status": 428, "text": '{"error": "staging verification required"}'}
            return {"status": 404, "text": '{"error": "not found"}'}

        validator = SequencePrerequisiteValidator(executor=fake_executor)
        invariants = [
            WorkflowInvariant.create(
                rule_type=BusinessRuleType.SEQUENCE,
                target_operation="/api/checkout/confirm",
                description="Checkout confirmation requires cart review",
                prerequisite_operation="/api/cart/review",
            ),
            WorkflowInvariant.create(
                rule_type=BusinessRuleType.PREREQUISITE,
                target_operation="/api/admin/deploy",
                description="Deploy requires staging verification",
                prerequisite_operation="/api/staging/verify",
            ),
        ]

        outcome = validator.run_collector("http://testserver", invariants)
        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 1)
        self.assertEqual(outcome.findings[0]["severity"], "HIGH")
        self.assertIn("Sequence Flaw", outcome.findings[0]["title"])


if __name__ == "__main__":
    unittest.main()
