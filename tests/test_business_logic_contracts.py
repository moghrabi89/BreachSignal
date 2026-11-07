"""Unit tests for BreachSignal Business Logic Intelligence & Validation v1 Contracts."""

import json
import unittest

from backend.adaptive.business_logic_contracts import (
    BusinessLogicHypothesis,
    BusinessLogicObservation,
    BusinessLogicVerdict,
    BusinessObject,
    BusinessOperation,
    BusinessRuleType,
    InvariantStatus,
    WorkflowInvariant,
)


class TestBusinessLogicContracts(unittest.TestCase):
    def test_enums_and_taxonomy(self) -> None:
        self.assertEqual(BusinessRuleType.SEQUENCE.value, "SEQUENCE")
        self.assertEqual(BusinessRuleType.PREREQUISITE.value, "PREREQUISITE")
        self.assertEqual(BusinessRuleType.APPROVAL.value, "APPROVAL")
        self.assertEqual(BusinessRuleType.SINGLE_USE.value, "SINGLE_USE")
        self.assertEqual(BusinessRuleType.IDEMPOTENCY.value, "IDEMPOTENCY")
        self.assertEqual(BusinessRuleType.LIMIT.value, "LIMIT")

        self.assertEqual(InvariantStatus.DECLARED.value, "DECLARED")
        self.assertEqual(InvariantStatus.OBSERVED.value, "OBSERVED")

        self.assertEqual(BusinessLogicVerdict.CONFIRMED_VIOLATION.value, "CONFIRMED_VIOLATION")
        self.assertEqual(BusinessLogicVerdict.ENFORCED.value, "ENFORCED")

    def test_business_object_and_operation(self) -> None:
        obj = BusinessObject(
            id="order-101",
            name="Checkout Order",
            entity_type="ORDER",
            current_state="DRAFT",
            owner_persona="buyer_1",
            attributes={"total_amount": 150.0},
        )
        self.assertEqual(obj.id, "order-101")
        self.assertEqual(obj.current_state, "DRAFT")

        op = BusinessOperation(
            name="confirm_payment",
            endpoint="/api/orders/confirm",
            method="POST",
            required_role="customer",
            required_state="PENDING_PAYMENT",
            parameters=["order_id", "token"],
        )
        self.assertEqual(op.method, "POST")
        self.assertEqual(op.required_state, "PENDING_PAYMENT")

    def test_workflow_invariant_creation_and_deterministic_id(self) -> None:
        inv1 = WorkflowInvariant.create(
            rule_type=BusinessRuleType.PREREQUISITE,
            target_operation="confirm_payment",
            description="Payment requires review_cart prior to confirmation",
            workflow_id="checkout_flow",
            prerequisite_operation="review_cart",
            status=InvariantStatus.OBSERVED,
        )
        inv2 = WorkflowInvariant.create(
            rule_type=BusinessRuleType.PREREQUISITE,
            target_operation="confirm_payment",
            description="Payment requires review_cart prior to confirmation",
            workflow_id="checkout_flow",
            prerequisite_operation="review_cart",
            status=InvariantStatus.OBSERVED,
        )
        self.assertEqual(inv1.id, inv2.id)
        self.assertTrue(inv1.id.startswith("inv-"))
        self.assertEqual(inv1.rule_type, BusinessRuleType.PREREQUISITE)

    def test_hypothesis_creation(self) -> None:
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.LIMIT,
            target_operation="apply_discount",
            description="Discount rate cannot exceed 30%",
            max_value=30.0,
        )
        hypo = BusinessLogicHypothesis.create(
            run_id="run_100",
            invariant=inv,
            rationale="Discount endpoint accepts negative or excessive values",
            confidence=0.85,
        )
        self.assertEqual(hypo.rule_type, BusinessRuleType.LIMIT)
        self.assertTrue(hypo.id.startswith("blhypo-"))
        self.assertEqual(hypo.status, "PROPOSED")

    def test_observation_creation_and_violation_flag(self) -> None:
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.APPROVAL,
            target_operation="approve_expense",
            description="Approver cannot be the same persona as requester",
        )
        obs_violation = BusinessLogicObservation.create(
            run_id="run_100",
            collector_name="approval_state_validator",
            invariant=inv,
            persona="requester_user",
            operation="approve_expense",
            expected_behavior="HTTP 403 Forbidden - self approval rejected",
            observed_behavior="HTTP 200 OK - expense approved by submitter",
            status_code=200,
            verdict=BusinessLogicVerdict.CONFIRMED_VIOLATION,
            contradiction_detail="Self-approval permitted contrary to dual-control rule",
            impact_estimate="HIGH",
        )
        self.assertTrue(obs_violation.is_violation)
        self.assertEqual(obs_violation.impact_estimate, "HIGH")

        obs_enforced = BusinessLogicObservation.create(
            run_id="run_100",
            collector_name="approval_state_validator",
            invariant=inv,
            persona="requester_user",
            operation="approve_expense",
            expected_behavior="HTTP 403 Forbidden - self approval rejected",
            observed_behavior="HTTP 403 Forbidden",
            status_code=403,
            verdict=BusinessLogicVerdict.ENFORCED,
        )
        self.assertFalse(obs_enforced.is_violation)

    def test_json_serialization(self) -> None:
        inv = WorkflowInvariant.create(
            rule_type=BusinessRuleType.SINGLE_USE,
            target_operation="redeem_voucher",
            description="Voucher can only be redeemed once",
            is_single_use=True,
        )
        data = json.loads(inv.model_dump_json())
        self.assertEqual(data["rule_type"], "SINGLE_USE")
        self.assertTrue(data["is_single_use"])
        self.assertEqual(data["id"], inv.id)


if __name__ == "__main__":
    unittest.main()
