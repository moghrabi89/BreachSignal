"""Unit tests for BreachSignal Role, State & Approval-Chain Validator (Phase A6)."""

import json
import unittest
from typing import Any

from backend.adaptive.business_logic_contracts import (
    BusinessLogicVerdict,
    BusinessRuleType,
    WorkflowInvariant,
)
from backend.adaptive.workers.approval_state_validator import (
    ApprovalStateValidator,
)


class TestApprovalStateValidator(unittest.TestCase):
    def test_self_approval_violation_confirmed(self) -> None:
        def fake_executor(url: str, method: str = "POST", body: str | bytes | None = None, **kwargs: Any) -> dict[str, Any]:
            data = json.loads(body or "{}")
            # Vulnerable: Accepts self-approval from requester
            if data.get("requester_id") == data.get("approver_id"):
                return {"status": 200, "text": '{"status": "APPROVED", "self_approved": true}'}
            return {"status": 403, "text": '{"error": "Forbidden"}'}

        validator = ApprovalStateValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.APPROVAL,
            target_operation="/api/purchase_orders/approve",
            description="Purchase order requires dual-control approval",
        )

        obs = validator.validate_invariant("http://testserver", inv, persona_id="user_buyer_9")
        self.assertEqual(obs.verdict, BusinessLogicVerdict.CONFIRMED_VIOLATION)
        self.assertTrue(obs.is_violation)
        self.assertEqual(obs.impact_estimate, "HIGH")
        self.assertIn("successfully self-approved", obs.contradiction_detail or "")

    def test_self_approval_enforced(self) -> None:
        def fake_executor(url: str, method: str = "POST", body: str | bytes | None = None, **kwargs: Any) -> dict[str, Any]:
            # Secure: Dual-control strictly enforced with 403 Forbidden
            return {"status": 403, "text": '{"error": "Separation of duties violation: cannot approve own order"}'}

        validator = ApprovalStateValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.APPROVAL,
            target_operation="/api/purchase_orders/approve",
            description="Purchase order requires dual-control approval",
        )

        obs = validator.validate_invariant("http://testserver", inv, persona_id="user_buyer_9")
        self.assertEqual(obs.verdict, BusinessLogicVerdict.ENFORCED)
        self.assertFalse(obs.is_violation)

    def test_role_restriction_violation_confirmed(self) -> None:
        def fake_executor(url: str, method: str = "POST", **kwargs: Any) -> dict[str, Any]:
            # Vulnerable: Endpoint does not check role, allows customer to execute admin operation
            return {"status": 200, "text": '{"action": "tenant_purged"}'}

        validator = ApprovalStateValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.ROLE,
            target_operation="/api/admin/tenant/purge",
            description="Tenant purge restricted to SUPER_ADMIN",
            allowed_roles=["SUPER_ADMIN"],
        )

        obs = validator.validate_invariant("http://testserver", inv, persona_role="CUSTOMER")
        self.assertEqual(obs.verdict, BusinessLogicVerdict.CONFIRMED_VIOLATION)
        self.assertTrue(obs.is_violation)

    def test_state_integrity_violation_confirmed(self) -> None:
        def fake_executor(url: str, method: str = "POST", **kwargs: Any) -> dict[str, Any]:
            # Vulnerable: Allows modifying closed/finalized invoice
            return {"status": 200, "text": '{"invoice_updated": true}'}

        validator = ApprovalStateValidator(executor=fake_executor)
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.STATE,
            target_operation="/api/invoices/update",
            description="Closed invoice cannot be modified",
            valid_states=["DRAFT", "PENDING"],
        )

        obs = validator.validate_invariant("http://testserver", inv)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.CONFIRMED_VIOLATION)
        self.assertTrue(obs.is_violation)

    def test_collector_orchestration_and_findings(self) -> None:
        def fake_executor(url: str, method: str = "POST", **kwargs: Any) -> dict[str, Any]:
            return {"status": 200, "text": '{"success": true}'}

        validator = ApprovalStateValidator(executor=fake_executor)
        invariants = [
            WorkflowInvariant.create(
                rule_type=BusinessRuleType.APPROVAL,
                target_operation="/api/purchase_orders/approve",
                description="Purchase order requires dual-control",
            )
        ]
        outcome = validator.run_collector("http://testserver", invariants)
        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 1)
        self.assertEqual(outcome.findings[0]["severity"], "HIGH")
        self.assertIn("Approval/State Flaw", outcome.findings[0]["title"])


if __name__ == "__main__":
    unittest.main()
