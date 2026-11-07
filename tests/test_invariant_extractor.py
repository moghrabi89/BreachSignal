"""Unit tests for BreachSignal Workflow Invariant Extractor (Phase A2)."""

import unittest

from backend.adaptive.business_logic_contracts import (
    BusinessRuleType,
    InvariantStatus,
)
from backend.adaptive.dast_contracts import InputLocation
from backend.adaptive.input_surface import (
    InputConstraint,
    InputParameter,
    InputProvenance,
    InputSurface,
    InputType,
)
from backend.adaptive.invariant_extractor import WorkflowInvariantExtractor
from backend.adaptive.workflow import (
    ApplicationState,
    TransitionTrigger,
    Workflow,
)


class TestWorkflowInvariantExtractor(unittest.TestCase):
    def setUp(self) -> None:
        self.extractor = WorkflowInvariantExtractor()

    def test_extract_from_workflow_sequence_and_roles(self) -> None:
        wf = Workflow(
            workflow_id="wf_checkout",
            name="Checkout Workflow",
            target_domain="example.com",
            initial_state_id="state_cart",
        )

        s1 = ApplicationState(state_id="state_cart", name="Cart Review", target_domain="example.com", route="/cart")
        s2 = ApplicationState(state_id="state_shipping", name="Shipping Form", target_domain="example.com", route="/checkout/shipping")
        s3 = ApplicationState(state_id="state_pay", name="Payment Approval", target_domain="example.com", route="/checkout/approve-payment")

        wf.add_node(s1, step_index=1)
        wf.add_node(s2, step_index=2)
        wf.add_node(s3, step_index=3)

        wf.add_transition(
            source_state_id="state_cart",
            destination_state_id="state_shipping",
            trigger=TransitionTrigger.FORM_SUBMISSION,
            observed_route="/checkout/shipping",
            persona_id="persona_customer",
            persona_role="CUSTOMER",
        )
        wf.add_transition(
            source_state_id="state_shipping",
            destination_state_id="state_pay",
            trigger=TransitionTrigger.FORM_SUBMISSION,
            observed_route="/checkout/approve-payment",
            persona_id="persona_customer",
            persona_role="CUSTOMER",
        )

        invariants = self.extractor.extract_from_workflow(wf)
        self.assertGreaterEqual(len(invariants), 4)

        types = [inv.rule_type for inv in invariants]
        self.assertIn(BusinessRuleType.SEQUENCE, types)
        self.assertIn(BusinessRuleType.PREREQUISITE, types)
        self.assertIn(BusinessRuleType.ROLE, types)
        self.assertIn(BusinessRuleType.APPROVAL, types)

        role_inv = next(inv for inv in invariants if inv.rule_type == BusinessRuleType.ROLE)
        self.assertEqual(role_inv.status, InvariantStatus.OBSERVED)
        self.assertIn("CUSTOMER", role_inv.allowed_roles)

    def test_extract_from_input_surface(self) -> None:
        params = [
            InputParameter.create(
                endpoint_url="/api/v1/cart/items",
                name="quantity",
                location=InputLocation.JSON_BODY,
                input_type=InputType.INTEGER,
                provenance=InputProvenance.FORM_EXTRACTION,
                constraints=InputConstraint(min_value=1.0, max_value=100.0),
            ),
            InputParameter.create(
                endpoint_url="/api/v1/cart/items",
                name="discount_percent",
                location=InputLocation.QUERY,
                input_type=InputType.FLOAT,
                provenance=InputProvenance.AUTHENTICATED_CRAWL,
            ),
            InputParameter.create(
                endpoint_url="/api/v1/cart/items",
                name="promo_code",
                location=InputLocation.JSON_BODY,
                input_type=InputType.STRING,
                provenance=InputProvenance.FORM_EXTRACTION,
            ),
        ]
        surface = InputSurface.create(
            target_domain="example.com",
            route_path="/api/v1/cart/items",
            http_method="POST",
            parameters=params,
        )

        invariants = self.extractor.extract_from_input_surface(surface)
        self.assertEqual(len(invariants), 3)  # quantity (LIMIT), discount_percent (VALUE_BOUNDARY), promo_code (SINGLE_USE)
        rule_types = {inv.rule_type for inv in invariants}
        self.assertIn(BusinessRuleType.LIMIT, rule_types)
        self.assertIn(BusinessRuleType.VALUE_BOUNDARY, rule_types)
        self.assertIn(BusinessRuleType.SINGLE_USE, rule_types)

        qty_inv = next(inv for inv in invariants if inv.rule_type == BusinessRuleType.LIMIT)
        self.assertEqual(qty_inv.min_value, 1.0)
        self.assertEqual(qty_inv.status, InvariantStatus.INFERRED)

    def test_extract_from_declarations(self) -> None:
        declarations = [
            {
                "rule_type": "IDEMPOTENCY",
                "target_operation": "/api/payments/charge",
                "description": "Repeated charge requests with same idempotency key must not create multiple transactions",
                "is_idempotent": True,
            },
            {
                "rule_type": "APPROVAL",
                "target_operation": "/api/invoices/approve",
                "description": "Invoice approval requires manager role",
                "allowed_roles": ["MANAGER", "FINANCE_ADMIN"],
            },
        ]
        invariants = self.extractor.extract_from_declarations(declarations, workflow_id="finance_flow")
        self.assertEqual(len(invariants), 2)
        self.assertEqual(invariants[0].status, InvariantStatus.DECLARED)
        self.assertTrue(invariants[0].is_idempotent)
        self.assertEqual(invariants[1].allowed_roles, ["MANAGER", "FINANCE_ADMIN"])


if __name__ == "__main__":
    unittest.main()
