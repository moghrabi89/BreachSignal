"""Adversarial business-logic regression tests derived from the independent forensic audit."""

from __future__ import annotations

import unittest
from typing import Any

from backend.adaptive.business_logic_contracts import (
    BusinessLogicVerdict,
    BusinessRuleType,
    WorkflowInvariant,
)
from backend.adaptive.workers.approval_state_validator import ApprovalStateValidator
from backend.adaptive.workers.limit_boundary_validator import LimitBoundaryValidator
from backend.adaptive.workers.replay_idempotency_validator import ReplayIdempotencyValidator
from backend.adaptive.workers.sequence_prereq_validator import SequencePrerequisiteValidator


class ForensicBusinessLogicRemediationTests(unittest.TestCase):
    def test_idempotency_two_201s_with_different_resources_is_violation(self) -> None:
        counter = 0

        def executor(url: str, **kwargs: Any) -> dict[str, Any]:
            nonlocal counter
            counter += 1
            return {"status": 201, "text": f'{{"id": "resource-{counter}"}}'}

        invariant = WorkflowInvariant.create(
            rule_type=BusinessRuleType.IDEMPOTENCY,
            target_operation="/api/orders",
            description="Same key must not create duplicate resources",
            is_idempotent=True,
        )
        obs = ReplayIdempotencyValidator(executor).validate_invariant("http://test", invariant)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.CONFIRMED_VIOLATION)
        self.assertEqual(obs.details["first_identity"], "id:resource-1")
        self.assertEqual(obs.details["second_identity"], "id:resource-2")

    def test_idempotency_second_503_is_inconclusive(self) -> None:
        calls = 0

        def executor(url: str, **kwargs: Any) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            if calls == 1:
                return {"status": 201, "text": '{"id": "resource-1"}'}
            return {"status": 503, "text": "unavailable"}

        invariant = WorkflowInvariant.create(
            rule_type=BusinessRuleType.IDEMPOTENCY,
            target_operation="/api/orders",
            description="Same key is idempotent",
            is_idempotent=True,
        )
        obs = ReplayIdempotencyValidator(executor).validate_invariant("http://test", invariant)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.INCONCLUSIVE)
        self.assertEqual(obs.status_code, 503)

    def test_boundary_503_is_inconclusive_and_not_synthetic_400(self) -> None:
        invariant = WorkflowInvariant.create(
            rule_type=BusinessRuleType.LIMIT,
            target_operation="/api/cart",
            description="Quantity bounded",
            min_value=1,
            max_value=10,
            metadata={"param_name": "quantity"},
        )
        obs = LimitBoundaryValidator(
            lambda *args, **kwargs: {"status": 503, "text": "unavailable"}
        ).validate_invariant("http://test", invariant)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.INCONCLUSIVE)
        self.assertEqual(obs.status_code, 503)

    def test_approval_transport_500_and_async_202_are_inconclusive(self) -> None:
        invariant = WorkflowInvariant.create(
            rule_type=BusinessRuleType.APPROVAL,
            target_operation="/api/approve",
            description="Requester cannot self approve",
        )
        for status in (0, 500, 503, 202):
            with self.subTest(status=status):
                obs = ApprovalStateValidator(
                    lambda *args, status=status, **kwargs: {"status": status, "text": "not authoritative"}
                ).validate_invariant("http://test", invariant)
                self.assertEqual(obs.verdict, BusinessLogicVerdict.INCONCLUSIVE)

    def test_sequence_404_and_202_are_inconclusive(self) -> None:
        invariant = WorkflowInvariant.create(
            rule_type=BusinessRuleType.SEQUENCE,
            target_operation="/checkout",
            prerequisite_operation="/review",
            description="Review before checkout",
        )
        for status in (404, 202):
            with self.subTest(status=status):
                obs = SequencePrerequisiteValidator(
                    lambda *args, status=status, **kwargs: {"status": status, "text": "not authoritative"}
                ).validate_invariant("http://test", invariant)
                self.assertEqual(obs.verdict, BusinessLogicVerdict.INCONCLUSIVE)

    def test_sequence_requires_positive_control_before_violation(self) -> None:
        calls: list[str] = []

        def executor(url: str, **kwargs: Any) -> dict[str, Any]:
            calls.append(url)
            if url.endswith("/checkout") and len(calls) == 1:
                return {"status": 200, "text": "skip accepted"}
            if url.endswith("/review"):
                return {"status": 200, "text": "review complete"}
            return {"status": 200, "text": "checkout complete"}

        invariant = WorkflowInvariant.create(
            rule_type=BusinessRuleType.SEQUENCE,
            target_operation="/checkout",
            prerequisite_operation="/review",
            description="Review before checkout",
        )
        obs = SequencePrerequisiteValidator(executor).validate_invariant("http://test", invariant)
        self.assertEqual(obs.verdict, BusinessLogicVerdict.CONFIRMED_VIOLATION)
        self.assertEqual(len(calls), 3)
        self.assertEqual(obs.details["prerequisite_status"], 200)
        self.assertEqual(obs.details["control_status"], 200)


if __name__ == "__main__":
    unittest.main()
