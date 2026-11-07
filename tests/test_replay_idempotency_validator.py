"""Unit tests for BreachSignal Replay, Single-Use & Idempotency Validator (Phase A4)."""

import unittest
from typing import Any

from backend.adaptive.business_logic_contracts import (
    BusinessLogicVerdict,
    BusinessRuleType,
    WorkflowInvariant,
)
from backend.adaptive.workers.replay_idempotency_validator import (
    ReplayIdempotencyValidator,
)


class TestReplayIdempotencyValidator(unittest.TestCase):
    def test_single_use_violation_confirmed(self) -> None:
        call_count = 0

        def fake_executor(url: str, method: str = "POST", **kwargs: Any) -> dict[str, Any]:
            nonlocal call_count
            call_count += 1
            # Both first and second call succeed with 200 (duplicate coupon redeemed twice!)
            return {"status": 200, "text": '{"success": true, "credit_applied": 50}'}

        validator = ReplayIdempotencyValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.SINGLE_USE,
            target_operation="/api/promotions/redeem",
            description="Promotion voucher can only be used once",
            is_single_use=True,
        )

        obs = validator.validate_invariant("http://testserver", inv)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.CONFIRMED_VIOLATION)
        self.assertTrue(obs.is_violation)
        self.assertEqual(obs.impact_estimate, "HIGH")
        self.assertEqual(call_count, 2)

    def test_single_use_enforced(self) -> None:
        call_count = 0

        def fake_executor(url: str, method: str = "POST", **kwargs: Any) -> dict[str, Any]:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return {"status": 200, "text": '{"success": true}'}
            # Second duplicate attempt rejected with 409 Conflict
            return {"status": 409, "text": '{"error": "Voucher already redeemed"}'}

        validator = ReplayIdempotencyValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.SINGLE_USE,
            target_operation="/api/promotions/redeem",
            description="Promotion voucher can only be used once",
            is_single_use=True,
        )

        obs = validator.validate_invariant("http://testserver", inv)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.ENFORCED)
        self.assertFalse(obs.is_violation)
        self.assertEqual(call_count, 2)

    def test_idempotency_enforced(self) -> None:
        def fake_executor(url: str, method: str = "POST", **kwargs: Any) -> dict[str, Any]:
            return {"status": 200, "text": '{"charge_id": "ch_123", "status": "succeeded"}'}

        validator = ReplayIdempotencyValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.IDEMPOTENCY,
            target_operation="/api/charges/create",
            description="Charge endpoint must be idempotent under same Idempotency-Key",
            is_idempotent=True,
        )

        obs = validator.validate_invariant("http://testserver", inv)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.ENFORCED)
        self.assertFalse(obs.is_violation)

    def test_collector_orchestration_and_findings(self) -> None:
        def fake_executor(url: str, method: str = "POST", **kwargs: Any) -> dict[str, Any]:
            return {"status": 200, "text": '{"success": true}'}

        validator = ReplayIdempotencyValidator(executor=fake_executor)
        invariants = [
            WorkflowInvariant.create(
                rule_type=BusinessRuleType.SINGLE_USE,
                target_operation="/api/promotions/redeem",
                description="Promotion voucher can only be used once",
                is_single_use=True,
            )
        ]
        outcome = validator.run_collector("http://testserver", invariants)
        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 1)
        self.assertEqual(outcome.findings[0]["severity"], "HIGH")
        self.assertIn("Replay Flaw", outcome.findings[0]["title"])


if __name__ == "__main__":
    unittest.main()
