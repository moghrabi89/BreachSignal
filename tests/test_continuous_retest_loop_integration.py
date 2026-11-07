"""Integration tests for Continuous Retest & Verified Closure Lifecycle Loop (Phase C8)."""

import unittest

from backend.adaptive.retest_contracts import (
    FindingLifecycleRecord,
    FindingLifecycleState,
    RemediationClaim,
    RetestEvidence,
    RetestVerdict,
)
from backend.adaptive.workers.retest_executor import TargetedRetestExecutor


class TestContinuousRetestLoopIntegration(unittest.TestCase):
    def test_multi_run_closure_and_regression_lifecycle(self) -> None:
        executor = TargetedRetestExecutor()

        # Run 1: Flaw discovered and open
        record = FindingLifecycleRecord.create(
            finding_id="find-sqli-01",
            target="example.com",
            finding_type="SQLI",
            initial_state=FindingLifecycleState.OPEN,
        )
        self.assertEqual(record.current_state, FindingLifecycleState.OPEN)

        # Developer reports fix with remediation claim
        claim = RemediationClaim.create(
            finding_id="find-sqli-01",
            note="Parameterized SQL query using prepared statement",
            code_ref="abc456def",
            affected_version="1.8.0",
        )
        record = record.transition_to(
            FindingLifecycleState.REMEDIATION_REPORTED,
            actor="eng-lead@example.com",
            reason="Remediation claim filed by engineer",
            remediation_claim=claim,
        )
        self.assertEqual(record.current_state, FindingLifecycleState.REMEDIATION_REPORTED)

        # Retest probe runs and verifies flaw is fixed (probe returns VERIFIED_FIXED)
        fixed_evidence = RetestEvidence.create(
            finding_id="find-sqli-01",
            retest_run_id="run-002",
            collector_name="sqli_validator",
            verdict=RetestVerdict.VERIFIED_FIXED,
            probe_summary="Input cleanly sanitized; 0 SQL errors or unauthorized rows returned",
            status_code=200,
        )

        closed_record, reg_event = executor.evaluate_closure(record, fixed_evidence)
        self.assertEqual(closed_record.current_state, FindingLifecycleState.CLOSED_VERIFIED)
        self.assertIsNone(reg_event)
        self.assertEqual(len(closed_record.transitions), 3)  # OPEN -> REMEDIATION_REPORTED -> CLOSED_VERIFIED
        self.assertTrue(closed_record.is_closed)

        # Run 2: Unchanged state -> finding remains CLOSED_VERIFIED
        self.assertTrue(closed_record.is_closed)

        # Run 3: Regression occurs (new commit removes parameterized query)
        reg_evidence = RetestEvidence.create(
            finding_id="find-sqli-01",
            retest_run_id="run-003",
            collector_name="sqli_validator",
            verdict=RetestVerdict.STILL_VULNERABLE,
            probe_summary="Syntax error in SQL statement detected; flaw reproduced",
            status_code=500,
        )

        reopened_record, reg_event = executor.evaluate_closure(closed_record, reg_evidence)
        self.assertEqual(reopened_record.current_state, FindingLifecycleState.REOPENED)
        self.assertIsNotNone(reg_event)
        self.assertEqual(reg_event.finding_id, "find-sqli-01")

        # Forensic audit trail is preserved and complete
        history_states = [t.to_state for t in reopened_record.transitions]
        self.assertEqual(
            history_states,
            [
                FindingLifecycleState.OPEN,
                FindingLifecycleState.REMEDIATION_REPORTED,
                FindingLifecycleState.CLOSED_VERIFIED,
                FindingLifecycleState.REGRESSED,
                FindingLifecycleState.REOPENED,
            ],
        )

    def test_retest_unverified_does_not_close_finding(self) -> None:
        executor = TargetedRetestExecutor()
        record = FindingLifecycleRecord.create(
            finding_id="find-xss-02",
            target="example.com",
            finding_type="XSS",
            initial_state=FindingLifecycleState.REMEDIATION_REPORTED,
        )

        # Inconclusive retry probe evidence
        inconclusive_evidence = RetestEvidence.create(
            finding_id="find-xss-02",
            retest_run_id="run-011",
            collector_name="xss_validator",
            verdict=RetestVerdict.INCONCLUSIVE_RETRY,
            probe_summary="Gateway Timeout 504",
            status_code=504,
        )

        updated_record, reg_event = executor.evaluate_closure(record, inconclusive_evidence)
        # Finding is NOT closed
        self.assertFalse(updated_record.is_closed)
        self.assertEqual(updated_record.current_state, FindingLifecycleState.REMEDIATION_REPORTED)
        self.assertIsNone(reg_event)


if __name__ == "__main__":
    unittest.main()
