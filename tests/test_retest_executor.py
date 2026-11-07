"""Unit tests for Continuous Retest Executor & Verified Closure Engine (Phases C3-C6)."""

import unittest
from typing import Any

from backend.adaptive.retest_contracts import (
    FindingLifecycleRecord,
    FindingLifecycleState,
    RemediationClaim,
    RetestVerdict,
)
from backend.adaptive.workers.retest_executor import (
    TargetedRetestExecutor,
)


class TestTargetedRetestExecutor(unittest.TestCase):
    def test_validator_mapping(self) -> None:
        executor = TargetedRetestExecutor()
        self.assertEqual(executor.map_validator_collector("SQL_INJECTION"), "SqlInjectionValidator")
        self.assertEqual(executor.map_validator_collector("CROSS_SITE_SCRIPTING"), "XssValidator")
        self.assertEqual(executor.map_validator_collector("SSTI"), "SstiValidator")
        self.assertEqual(executor.map_validator_collector("SSRF"), "SsrfValidator")
        self.assertEqual(executor.map_validator_collector("LFI"), "LfiValidator")
        self.assertEqual(executor.map_validator_collector("COMMAND_INJECTION"), "CommandInjectionValidator")
        self.assertEqual(executor.map_validator_collector("BOLA"), "BolaValidator")
        self.assertEqual(executor.map_validator_collector("SEQUENCE_INVARIANT"), "sequence_prereq_validator")
        self.assertEqual(executor.map_validator_collector("LIMIT_BOUNDARY"), "limit_boundary_validator")

    def test_retest_execution_confirms_fix(self) -> None:
        def fake_executor(url: str, method: str = "GET", **kwargs: Any) -> dict[str, Any]:
            # Secure application: HTML escapes the canary probe
            return {"status": 200, "text": "<div>Hello &lt;canary_script_probe&gt;</div>"}

        retester = TargetedRetestExecutor(executor=fake_executor)
        evidence = retester.execute_targeted_retest(
            base_url="http://testserver",
            finding_id="find-xss-101",
            finding_type="CROSS_SITE_SCRIPTING",
            endpoint="/search",
            run_id="run-retest-a",
        )
        self.assertEqual(evidence.verdict, RetestVerdict.VERIFIED_FIXED)
        self.assertEqual(evidence.collector_name, "XssValidator")
        self.assertIn("Verified fixed", evidence.probe_summary)

    def test_verified_closure_transition(self) -> None:
        rec = FindingLifecycleRecord.create(
            finding_id="find-xss-101",
            target="example.com",
            finding_type="CROSS_SITE_SCRIPTING",
            initial_state=FindingLifecycleState.REMEDIATION_REPORTED,
        )
        claim = RemediationClaim.create(
            finding_id="find-xss-101",
            note="Escaped output with htmlspecialchars",
        )
        rec = rec.transition_to(
            FindingLifecycleState.REMEDIATION_REPORTED,
            actor="developer",
            reason="Remediation submitted",
            remediation_claim=claim,
        )

        def fake_executor(url: str, method: str = "GET", **kwargs: Any) -> dict[str, Any]:
            return {"status": 200, "text": "Escaped"}

        retester = TargetedRetestExecutor(executor=fake_executor)
        evidence = retester.execute_targeted_retest(
            base_url="http://example.com",
            finding_id=rec.finding_id,
            finding_type=rec.finding_type,
            endpoint="/search",
        )

        closed_rec, reg_event = retester.evaluate_closure(rec, evidence)
        self.assertIsNone(reg_event)
        self.assertEqual(closed_rec.current_state, FindingLifecycleState.CLOSED_VERIFIED)
        self.assertTrue(closed_rec.is_closed)
        self.assertIsNotNone(closed_rec.last_verified_fixed_at)

    def test_regression_detection_and_reopen(self) -> None:
        # Finding was previously closed
        rec = FindingLifecycleRecord.create(
            finding_id="find-xss-999",
            target="example.com",
            finding_type="CROSS_SITE_SCRIPTING",
            initial_state=FindingLifecycleState.CLOSED_VERIFIED,
        )

        # But now the retest fails: canary probe reflected raw!
        def fake_executor(url: str, method: str = "GET", **kwargs: Any) -> dict[str, Any]:
            return {"status": 200, "text": "<div>Vulnerable <canary_script_probe></div>"}

        retester = TargetedRetestExecutor(executor=fake_executor)
        evidence = retester.execute_targeted_retest(
            base_url="http://example.com",
            finding_id=rec.finding_id,
            finding_type=rec.finding_type,
            endpoint="/search",
        )
        self.assertEqual(evidence.verdict, RetestVerdict.STILL_VULNERABLE)

        reopened_rec, reg_event = retester.evaluate_closure(rec, evidence)
        self.assertIsNotNone(reg_event)
        self.assertEqual(reg_event.finding_id, "find-xss-999")
        self.assertEqual(reopened_rec.current_state, FindingLifecycleState.REOPENED)
        self.assertTrue(reopened_rec.is_regressed)
        self.assertFalse(reopened_rec.is_closed)

    def test_collector_orchestration_with_regression_finding(self) -> None:
        rec = FindingLifecycleRecord.create(
            finding_id="find-sqli-reg",
            target="example.com",
            finding_type="SQL_INJECTION",
            initial_state=FindingLifecycleState.CLOSED_VERIFIED,
        )

        def fake_executor(url: str, method: str = "GET", **kwargs: Any) -> dict[str, Any]:
            # Regressed! Accepts probe with status 200 and matches SQL marker
            return {"status": 200, "text": "SQL_MARKER_MATCH: Data dumped"}

        retester = TargetedRetestExecutor(executor=fake_executor)
        outcome = retester.run_collector(
            base_url="http://example.com",
            lifecycle_records=[rec],
            endpoints_map={"find-sqli-reg": "/api/users"},
            run_id="run-retest-batch",
        )

        self.assertEqual(outcome.name, "targeted_retest_executor")
        self.assertEqual(len(outcome.findings), 1)
        finding = outcome.findings[0]
        self.assertEqual(finding["source_channel"], "continuous_retest_regression")
        self.assertEqual(finding["severity"], "CRITICAL")
        self.assertIn("Regression Detected", finding["title"])


if __name__ == "__main__":
    unittest.main()
