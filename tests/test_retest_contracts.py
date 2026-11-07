"""Unit tests for Continuous Retest & Finding Lifecycle Contracts (Phase C1, C2)."""

import unittest

from backend.adaptive.retest_contracts import (
    FindingLifecycleRecord,
    FindingLifecycleState,
    RegressionEvent,
    RemediationClaim,
    RetestEvidence,
    RetestVerdict,
)


class TestRetestContracts(unittest.TestCase):
    def test_lifecycle_states_completeness(self) -> None:
        self.assertEqual(len(FindingLifecycleState), 13)
        self.assertIn("REMEDIATION_REPORTED", [s.value for s in FindingLifecycleState])
        self.assertIn("CLOSED_VERIFIED", [s.value for s in FindingLifecycleState])
        self.assertIn("REGRESSED", [s.value for s in FindingLifecycleState])

    def test_finding_lifecycle_record_transitions(self) -> None:
        rec = FindingLifecycleRecord.create(
            finding_id="find-xss-42",
            target="example.com",
            finding_type="CROSS_SITE_SCRIPTING",
            initial_state=FindingLifecycleState.OPEN,
        )
        self.assertEqual(rec.current_state, FindingLifecycleState.OPEN)
        self.assertEqual(len(rec.transitions), 1)

        # Transition to CONFIRMED
        rec = rec.transition_to(
            FindingLifecycleState.CONFIRMED,
            actor="adaptive_planner",
            reason="Confirmed by XSS validator worker",
        )
        self.assertEqual(rec.current_state, FindingLifecycleState.CONFIRMED)
        self.assertEqual(len(rec.transitions), 2)

        # Developer reports remediation
        claim = RemediationClaim.create(
            finding_id="find-xss-42",
            note="Escaped output using HTML entity encoding",
            code_ref="commit-abcdef12",
        )
        rec = rec.transition_to(
            FindingLifecycleState.REMEDIATION_REPORTED,
            actor="analyst",
            reason="Remediation claim submitted",
            remediation_claim=claim,
        )
        self.assertEqual(rec.current_state, FindingLifecycleState.REMEDIATION_REPORTED)
        self.assertIsNotNone(rec.remediation_claim)

        # Retest scheduled and running
        rec = rec.transition_to(
            FindingLifecycleState.RETEST_PENDING,
            actor="retest_planner",
            reason="Targeted retest scheduled",
        )
        rec = rec.transition_to(
            FindingLifecycleState.RETEST_RUNNING,
            actor="retest_executor",
            reason="Retest worker launched",
        )

        # Retest passes -> CLOSED_VERIFIED
        evidence = RetestEvidence.create(
            finding_id="find-xss-42",
            retest_run_id="run-retest-01",
            collector_name="XssValidator",
            verdict=RetestVerdict.VERIFIED_FIXED,
            probe_summary="Canary script probe properly escaped (&lt;script&gt;)",
            status_code=200,
        )
        rec = rec.transition_to(
            FindingLifecycleState.CLOSED_VERIFIED,
            actor="verified_closure_engine",
            reason="Targeted retest confirmed fix",
            retest_evidence=evidence,
        )
        self.assertEqual(rec.current_state, FindingLifecycleState.CLOSED_VERIFIED)
        self.assertTrue(rec.is_closed)
        self.assertIsNotNone(rec.last_verified_fixed_at)

        # Regression observed in later run -> REGRESSED -> REOPENED
        reg = RegressionEvent.create(
            finding_id="find-xss-42",
            previous_closed_at=rec.last_verified_fixed_at or "",
            retest_evidence_id=evidence.evidence_id,
            delta_trigger="Unescaped output returned after template rollback",
        )
        self.assertTrue(reg.regression_id.startswith("regress-"))

        rec = rec.transition_to(
            FindingLifecycleState.REGRESSED,
            actor="regression_detector",
            reason="Unescaped reflection observed on surface delta",
        )
        rec = rec.transition_to(
            FindingLifecycleState.REOPENED,
            actor="regression_detector",
            reason="Finding reopened for remediation",
        )
        self.assertEqual(rec.current_state, FindingLifecycleState.REOPENED)
        self.assertTrue(rec.is_regressed)
        self.assertFalse(rec.is_closed)
        self.assertEqual(len(rec.transitions), 8)


if __name__ == "__main__":
    unittest.main()
