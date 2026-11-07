"""Integration tests for BreachSignal DAST & Injection Validation Loop (Phase 8).

Verifies multi-run adaptive lifecycle across:
1. Run A: Initial targeted DAST validation (SQLi / XSS / SSRF)
2. Run B: Saturation on unchanged surface (zero redundant execution)
3. Run C: Targeted retest upon material delta / newly discovered input
"""

from __future__ import annotations

import tempfile
import unittest
from typing import Any

from backend.adaptive.contracts import (
    Hypothesis,
    HypothesisStatus,
    HypothesisType,
)
from backend.adaptive.planner import (
    DeterministicPlanner,
    PlannerDecisionType,
)
from backend.config import Settings
from backend.database import Database


class DastLoopIntegrationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp_db = tempfile.mktemp(suffix=".db")
        self.tmp_audit = tempfile.mktemp(suffix=".audit")
        self.db = Database(self.tmp_db, self.tmp_audit)
        self.db.init()
        self.settings = Settings()
        self.target = "api.corp.local"

    def tearDown(self) -> None:
        pass

    async def test_dast_lifecycle_run_a_b_c(self) -> None:
        """Verify Run A (initial) -> Run B (saturation) -> Run C (targeted retest)."""

        # ======================================================================
        # 1. RUN A: Initial Run with DAST Hypotheses
        # ======================================================================
        run_a_id = "run-dast-a"
        self.db.upsert_adaptive_run(
            {
                "id": run_a_id,
                "target": self.target,
                "scope_preset": "DAST_INJECTION_VALIDATION",
                "status": "RUNNING",
            }
        )

        # Seed initial open hypotheses for DAST Validation
        hypo_sqli = Hypothesis(
            id="hypo-sqli-1",
            run_id=run_a_id,
            target=self.target,
            hypothesis_type=HypothesisType.SQL_INJECTION_SUSPECTED.value,
            natural_key=f"sqli:{self.target}:user_id",
            statement="Parameter user_id exhibits SQL injection affinity.",
            status=HypothesisStatus.OPEN,
            confidence=0.88,
        )
        hypo_xss = Hypothesis(
            id="hypo-xss-1",
            run_id=run_a_id,
            target=self.target,
            hypothesis_type=HypothesisType.XSS_SUSPECTED.value,
            natural_key=f"xss:{self.target}:search_term",
            statement="Reflected search_term parameter requires context validation.",
            status=HypothesisStatus.OPEN,
            confidence=0.85,
        )
        for h in [hypo_sqli, hypo_xss]:
            self.db.create_hypothesis_record(h.model_dump())

        # Plan Run A with material delta
        delta_a = {"added_observations": [f"sqli:{self.target}:user_id", f"xss:{self.target}:search_term"]}
        planner_a = DeterministicPlanner(
            self.db,
            authorized_validation_allowed=True,
            policy_profile="DAST_INJECTION_VALIDATION",
        )
        plan_a = planner_a.plan_run(
            run_id=run_a_id,
            target=self.target,
            criticality="HIGH",
            material_delta=delta_a,
        )

        # Invariant check: In Run A, candidate actions must be SELECTED under policy
        selected_a = [d for d in plan_a if d["decision"] == PlannerDecisionType.SELECTED.value]
        self.assertGreaterEqual(len(selected_a), 2)
        action_types = {d["action"] for d in selected_a}
        self.assertIn("VALIDATE_SQL_INJECTION", action_types)
        self.assertIn("VALIDATE_XSS", action_types)

        # Mark Run A hypotheses as confirmed/rejected based on evidence
        self.db.update_hypothesis_state(hypo_sqli.id, status="CONFIRMED", confidence=0.95, rationale="SQL error detected")
        self.db.update_hypothesis_state(hypo_xss.id, status="REJECTED", confidence=0.1, rationale="Delimiters escaped safely")
        self.db.update_adaptive_run_state(run_a_id, status="COMPLETED")

        # ======================================================================
        # 2. RUN B: Unchanged Target -> Saturation (Zero Redundant Execution)
        # ======================================================================
        run_b_id = "run-dast-b"
        self.db.upsert_adaptive_run(
            {
                "id": run_b_id,
                "target": self.target,
                "scope_preset": "DAST_INJECTION_VALIDATION",
                "status": "RUNNING",
                "previous_run_id": run_a_id,
            }
        )

        # In Run B, no new material delta is present
        delta_b: dict[str, Any] = {}
        planner_b = DeterministicPlanner(
            self.db,
            authorized_validation_allowed=True,
            policy_profile="DAST_INJECTION_VALIDATION",
        )
        plan_b = planner_b.plan_run(
            run_id=run_b_id,
            target=self.target,
            criticality="HIGH",
            material_delta=delta_b,
        )

        # Since hypotheses from Run A are closed and no new delta exists,
        # planner selects no new active actions (empty or only saturation reviews)
        active_selected_b = [
            d for d in plan_b
            if d["decision"] == PlannerDecisionType.SELECTED.value and d["action"] != "SATURATION_REVIEW"
        ]
        self.assertEqual(len(active_selected_b), 0)

        # Mark Run B as SATURATED
        self.db.update_adaptive_run_state(run_b_id, status="SATURATED")
        run_b_row = self.db.get_adaptive_run(run_b_id)
        self.assertEqual(run_b_row["status"], "SATURATED")

        # ======================================================================
        # 3. RUN C: Material Delta -> Targeted Retest
        # ======================================================================
        run_c_id = "run-dast-c"
        self.db.upsert_adaptive_run(
            {
                "id": run_c_id,
                "target": self.target,
                "scope_preset": "DAST_INJECTION_VALIDATION",
                "status": "RUNNING",
                "previous_run_id": run_b_id,
            }
        )

        # In Run C, a new SSRF candidate is introduced via material delta
        hypo_ssrf = Hypothesis(
            id="hypo-ssrf-new",
            run_id=run_c_id,
            target=self.target,
            hypothesis_type=HypothesisType.SSRF_SUSPECTED.value,
            natural_key=f"ssrf:{self.target}:webhook_dest",
            statement="Newly discovered webhook parameter requires SSRF boundary validation.",
            status=HypothesisStatus.OPEN,
            confidence=0.92,
        )
        self.db.create_hypothesis_record(hypo_ssrf.model_dump())

        delta_c = {"added_observations": [f"ssrf:{self.target}:webhook_dest"]}
        planner_c = DeterministicPlanner(
            self.db,
            authorized_validation_allowed=True,
            policy_profile="DAST_INJECTION_VALIDATION",
        )
        plan_c = planner_c.plan_run(
            run_id=run_c_id,
            target=self.target,
            criticality="HIGH",
            material_delta=delta_c,
        )

        # Run C must target only the new SSRF hypothesis and not repeat old SQLi/XSS
        selected_c = [d for d in plan_c if d["decision"] == PlannerDecisionType.SELECTED.value]
        self.assertGreaterEqual(len(selected_c), 1)
        action_types_c = [d["action"] for d in selected_c]
        self.assertIn("VALIDATE_SSRF", action_types_c)
        self.assertNotIn("VALIDATE_SQL_INJECTION", action_types_c)
        self.assertNotIn("VALIDATE_XSS", action_types_c)


if __name__ == "__main__":
    unittest.main()
