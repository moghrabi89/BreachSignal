from __future__ import annotations

import unittest

from backend.adaptive.workflow import (
    TransitionExpectation,
    TransitionObservation,
    TransitionTrigger,
    TransitionVerificationStatus,
    create_workflow,
    make_application_state,
)


class TestWorkflowModel(unittest.TestCase):
    def setUp(self) -> None:
        self.target = "crm.example.com"
        self.draft_state = make_application_state(
            target_domain=self.target,
            name="Draft Order",
            route="/orders/draft",
            persona_role="STANDARD_USER",
        )
        self.review_state = make_application_state(
            target_domain=self.target,
            name="Review Order",
            route="/orders/review",
            persona_role="STANDARD_USER",
        )
        self.approved_state = make_application_state(
            target_domain=self.target,
            name="Approved Order",
            route="/orders/approved",
            persona_role="ADMINISTRATOR",
            is_terminal=True,
        )

    def test_state_creation_and_attributes(self) -> None:
        self.assertTrue(self.draft_state.state_id.startswith("app-state-"))
        self.assertEqual(self.draft_state.name, "Draft Order")
        self.assertEqual(self.draft_state.target_domain, "crm.example.com")
        self.assertFalse(self.draft_state.is_terminal)
        self.assertTrue(self.approved_state.is_terminal)

    def test_workflow_construction_and_transitions(self) -> None:
        wf = create_workflow(
            workflow_id="order-fulfillment-v1",
            name="Order Fulfillment Process",
            target_domain=self.target,
            initial_state=self.draft_state,
        )
        wf.add_node(self.review_state, step_index=1)
        wf.add_node(self.approved_state, step_index=2)

        self.assertEqual(len(wf.nodes), 3)

        # Add safe transition: draft -> review
        t1 = wf.add_transition(
            source_state_id=self.draft_state.state_id,
            destination_state_id=self.review_state.state_id,
            trigger=TransitionTrigger.LINK_CLICK,
            observed_route="/orders/review",
            persona_id="persona-user-1",
            persona_role="STANDARD_USER",
            request_class="SAFE_NAVIGATION",
            status=TransitionVerificationStatus.OBSERVED,
            expectation=TransitionExpectation.ALLOW,
        )
        self.assertTrue(t1.transition_id.startswith("wf-trans-"))
        self.assertEqual(t1.status, TransitionVerificationStatus.OBSERVED)

        # Add privileged transition: review -> approved (Expected DENY for STANDARD_USER)
        t2 = wf.add_transition(
            source_state_id=self.review_state.state_id,
            destination_state_id=self.approved_state.state_id,
            trigger=TransitionTrigger.FORM_SUBMISSION,
            observed_route="/orders/approve",
            persona_id="persona-user-1",
            persona_role="STANDARD_USER",
            http_method="POST",
            request_class="MUTATION_CAPABLE",
            mutation_classification="MUTATION_CAPABLE",
            policy_requirement="ACTION_REQUIRES_POLICY",
            status=TransitionVerificationStatus.POLICY_BLOCKED,
            expectation=TransitionExpectation.DENY,
            rationale="Standard user cannot approve orders",
        )
        self.assertEqual(t2.expectation, TransitionExpectation.DENY)
        self.assertEqual(t2.status, TransitionVerificationStatus.POLICY_BLOCKED)

        # Query transitions
        review_transitions = wf.get_transitions_from(self.review_state.state_id)
        self.assertEqual(len(review_transitions), 1)
        self.assertEqual(review_transitions[0].destination_state_id, self.approved_state.state_id)

        self.assertTrue(
            wf.has_transition(self.draft_state.state_id, self.review_state.state_id, "STANDARD_USER")
        )
        self.assertFalse(
            wf.has_transition(self.draft_state.state_id, self.approved_state.state_id, "STANDARD_USER")
        )

    def test_transition_observation_serialization(self) -> None:
        obs = TransitionObservation(
            observation_id="trans-obs-100",
            transition_id="wf-trans-200",
            status_code=403,
            is_allowed=False,
            verification_status=TransitionVerificationStatus.POLICY_BLOCKED,
            details={"reason": "Role boundary enforced"},
        )
        dumped = obs.model_dump()
        self.assertEqual(dumped["status_code"], 403)
        self.assertFalse(dumped["is_allowed"])
        self.assertEqual(dumped["verification_status"], "POLICY_BLOCKED")


if __name__ == "__main__":
    unittest.main()
