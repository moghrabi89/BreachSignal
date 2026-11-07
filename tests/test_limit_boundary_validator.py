"""Unit tests for BreachSignal Limit, Value & Quantity Boundary Validator (Phase A5)."""

import json
import unittest
from typing import Any

from backend.adaptive.business_logic_contracts import (
    BusinessLogicVerdict,
    BusinessRuleType,
    WorkflowInvariant,
)
from backend.adaptive.workers.limit_boundary_validator import (
    LimitBoundaryValidator,
)


class TestLimitBoundaryValidator(unittest.TestCase):
    def test_negative_quantity_violation_confirmed(self) -> None:
        def fake_executor(url: str, method: str = "POST", body: str | bytes | None = None, **kwargs: Any) -> dict[str, Any]:
            data = json.loads(body or "{}")
            # Vulnerable: Accepts negative quantity -1 and computes negative total
            if data.get("quantity") == -1:
                return {"status": 200, "text": '{"success": true, "items_added": -1, "total": -50.0}'}
            return {"status": 400, "text": '{"error": "Invalid quantity"}'}

        validator = LimitBoundaryValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.LIMIT,
            target_operation="/api/cart/update",
            description="Item quantity must be a positive integer",
            min_value=1.0,
            max_value=100.0,
            metadata={"param_name": "quantity"},
        )

        obs = validator.validate_invariant("http://testserver", inv)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.CONFIRMED_VIOLATION)
        self.assertTrue(obs.is_violation)
        self.assertEqual(obs.impact_estimate, "HIGH")
        self.assertIn("accepted negative value", obs.contradiction_detail or "")

    def test_boundary_enforced(self) -> None:
        def fake_executor(url: str, method: str = "POST", **kwargs: Any) -> dict[str, Any]:
            # Secure: Rejects negative or excessive boundaries with 422 Unprocessable Entity
            return {"status": 422, "text": '{"error": "Validation failed: out of bounds"}'}

        validator = LimitBoundaryValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.LIMIT,
            target_operation="/api/cart/update",
            description="Item quantity must be a positive integer",
            min_value=1.0,
            max_value=100.0,
            metadata={"param_name": "quantity"},
        )

        obs = validator.validate_invariant("http://testserver", inv)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.ENFORCED)
        self.assertFalse(obs.is_violation)

    def test_value_boundary_excessive_discount_violation(self) -> None:
        def fake_executor(url: str, method: str = "POST", body: str | bytes | None = None, **kwargs: Any) -> dict[str, Any]:
            data = json.loads(body or "{}")
            # Vulnerable: Accepts 150% discount
            if data.get("discount") == 150.0:
                return {"status": 200, "text": '{"success": true, "discount_applied": 150.0}'}
            return {"status": 400, "text": '{"error": "bad request"}'}

        validator = LimitBoundaryValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.VALUE_BOUNDARY,
            target_operation="/api/cart/discount",
            description="Discount percentage cannot exceed 100%",
            min_value=0.0,
            max_value=100.0,
            metadata={"param_name": "discount"},
        )

        obs = validator.validate_invariant("http://testserver", inv)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.CONFIRMED_VIOLATION)
        self.assertTrue(obs.is_violation)

    def test_collector_orchestration_and_findings(self) -> None:
        def fake_executor(url: str, method: str = "POST", body: str | bytes | None = None, **kwargs: Any) -> dict[str, Any]:
            return {"status": 200, "text": '{"success": true}'}

        validator = LimitBoundaryValidator(executor=fake_executor)
        invariants = [
            WorkflowInvariant.create(
                rule_type=BusinessRuleType.LIMIT,
                target_operation="/api/cart/update",
                description="Item quantity must be positive",
                min_value=1.0,
                max_value=100.0,
                metadata={"param_name": "quantity"},
            )
        ]
        outcome = validator.run_collector("http://testserver", invariants)
        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 1)
        self.assertEqual(outcome.findings[0]["severity"], "HIGH")
        self.assertIn("Limit/Boundary Flaw", outcome.findings[0]["title"])


if __name__ == "__main__":
    unittest.main()
