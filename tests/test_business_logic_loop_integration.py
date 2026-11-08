"""Integration tests for BreachSignal Business Logic Validation Loop (Phase A8).

Verifies multi-run adaptive lifecycle across:
1. Run A: Initial targeted Business Logic validation (Sequence & Limit invariants)
2. Run B: Saturation on unchanged workflow state (zero redundant execution)
3. Run C: Targeted retest upon material delta / newly modified invariant
"""

from __future__ import annotations

import tempfile
import unittest

from backend.adaptive.contracts import (
    Hypothesis,
    HypothesisStatus,
    HypothesisType,
)
from backend.adaptive.planner import (
    LIMIT_BOUNDARY_VALIDATOR_COLLECTOR,
    SEQUENCE_PREREQ_VALIDATOR_COLLECTOR,
    DeterministicPlanner,
    PlannerDecisionType,
)
from backend.config import Settings
from backend.database import Database


class BusinessLogicLoopIntegrationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp_db = tempfile.mktemp(suffix=".db")
        self.tmp_audit = tempfile.mktemp(suffix=".audit")
        self.db = Database(self.tmp_db, self.tmp_audit)
        self.db.init()
        self.settings = Settings()
        self.target = "app.corp.local"

    def tearDown(self) -> None:
        pass

    async def test_business_logic_lifecycle_run_a_b_c(self) -> None:
        """Verify Run A (initial) -> Run B (saturation) -> Run C (targeted retest)."""

        # ======================================================================
        # 1. RUN A: Initial Run with Business Logic Hypotheses
        # ======================================================================
        run_a_id = "run-bl-a"
        self.db.upsert_adaptive_run(
            {
                "id": run_a_id,
                "target": self.target,
                "scope_preset": "BUSINESS_LOGIC_VALIDATION",
                "status": "RUNNING",
            }
        )

        hypo_seq = Hypothesis(
            id="hypo-bl-seq-1",
            run_id=run_a_id,
            target=self.target,
            hypothesis_type=HypothesisType.SEQUENCE_INVARIANT_SUSPECTED.value,
            statement="Checkout sequence requires cart review prerequisite validation",
            natural_key=f"{self.target}:/checkout/confirm",
            status=HypothesisStatus.OPEN.value,
            confidence=0.9,
            rationale="Checkout sequence requires cart review prerequisite validation",
        )
        hypo_limit = Hypothesis(
            id="hypo-bl-limit-1",
            run_id=run_a_id,
            target=self.target,
            hypothesis_type=HypothesisType.LIMIT_INVARIANT_SUSPECTED.value,
            statement="Quantity parameter requires negative and overflow bound verification",
            natural_key=f"{self.target}:/cart/update:quantity",
            status=HypothesisStatus.OPEN.value,
            confidence=0.85,
            rationale="Quantity parameter requires negative and overflow bound verification",
        )
        for h in [hypo_seq, hypo_limit]:
            self.db.create_hypothesis_record(h.model_dump())

        planner_a = DeterministicPlanner(
            db=self.db,
            policy_profile="BUSINESS_LOGIC_VALIDATION",
            authorized_validation_allowed=True,
            mutation_allowed=True,
            execution_grant_id="grant-loop-bl",
        )

        plan_a = planner_a.plan_run(
            run_id=run_a_id,
            target=self.target,
            criticality="HIGH",
            material_delta={"added_observations": ["obs_1", "obs_2"]},
            iteration=0,
        )

        selected_a = [d for d in plan_a if d.get("decision") == PlannerDecisionType.SELECTED.value]
        self.assertGreaterEqual(len(selected_a), 2)
        selected_collectors = {d.get("collector") for d in selected_a}
        self.assertIn(SEQUENCE_PREREQ_VALIDATOR_COLLECTOR, selected_collectors)
        self.assertIn(LIMIT_BOUNDARY_VALIDATOR_COLLECTOR, selected_collectors)

        # Mark Run A hypotheses as CONFIRMED upon successful worker execution
        self.db.update_hypothesis_state(
            "hypo-bl-seq-1",
            status=HypothesisStatus.CONFIRMED.value,
            confidence=0.95,
            rationale="Sequence violation confirmed via skip probe",
        )
        self.db.update_hypothesis_state(
            "hypo-bl-limit-1",
            status=HypothesisStatus.CONFIRMED.value,
            confidence=0.95,
            rationale="Negative quantity boundary violation confirmed",
        )

        # ======================================================================
        # 2. RUN B: Saturation on Unchanged Workflow State
        # ======================================================================
        run_b_id = "run-bl-b"
        self.db.upsert_adaptive_run(
            {
                "id": run_b_id,
                "target": self.target,
                "previous_run_id": run_a_id,
                "scope_preset": "BUSINESS_LOGIC_VALIDATION",
                "status": "RUNNING",
            }
        )

        # Seed same hypotheses but marked CONFIRMED/SATURATED
        hypo_seq_b = Hypothesis(
            id="hypo-bl-seq-1-b",
            run_id=run_b_id,
            target=self.target,
            hypothesis_type=HypothesisType.SEQUENCE_INVARIANT_SUSPECTED.value,
            statement="Prior proof authoritative",
            natural_key=f"{self.target}:/checkout/confirm",
            status=HypothesisStatus.SATURATED.value,
            confidence=0.95,
            rationale="Prior proof authoritative",
        )
        self.db.create_hypothesis_record(hypo_seq_b.model_dump())

        planner_b = DeterministicPlanner(
            db=self.db,
            policy_profile="BUSINESS_LOGIC_VALIDATION",
            authorized_validation_allowed=True,
            mutation_allowed=True,
            execution_grant_id="grant-loop-bl",
        )

        # No material delta between runs
        plan_b = planner_b.plan_run(
            run_id=run_b_id,
            target=self.target,
            criticality="HIGH",
            material_delta={"added_entities": [], "added_observations": []},
            iteration=0,
        )

        # In Run B with zero delta and saturated hypotheses, no redundant validation occurs
        selected_b = [d for d in plan_b if d.get("decision") == PlannerDecisionType.SELECTED.value]
        self.assertEqual(len(selected_b), 0)

        # ======================================================================
        # 3. RUN C: Targeted Retest upon Material Delta
        # ======================================================================
        run_c_id = "run-bl-c"
        self.db.upsert_adaptive_run(
            {
                "id": run_c_id,
                "target": self.target,
                "previous_run_id": run_b_id,
                "scope_preset": "BUSINESS_LOGIC_VALIDATION",
                "status": "RUNNING",
            }
        )

        # Material delta: A fix was reportedly deployed, requiring targeted retest
        hypo_retest = Hypothesis(
            id="hypo-bl-retest-1",
            run_id=run_c_id,
            target=self.target,
            hypothesis_type=HypothesisType.BUSINESS_LOGIC_RETEST_REQUIRED.value,
            statement="Workflow modification detected: targeted retest warranted",
            natural_key=f"{self.target}:/checkout/confirm:retest",
            status=HypothesisStatus.OPEN.value,
            confidence=0.9,
            rationale="Workflow modification detected: targeted retest warranted",
        )
        self.db.create_hypothesis_record(hypo_retest.model_dump())

        planner_c = DeterministicPlanner(
            db=self.db,
            policy_profile="BUSINESS_LOGIC_VALIDATION",
            authorized_validation_allowed=True,
            mutation_allowed=True,
            execution_grant_id="grant-loop-bl",
        )

        plan_c = planner_c.plan_run(
            run_id=run_c_id,
            target=self.target,
            criticality="HIGH",
            material_delta={"added_observations": ["retest_obs"]},  # Material delta active
            iteration=0,
        )

        selected_c = [d for d in plan_c if d.get("decision") == PlannerDecisionType.SELECTED.value]
        self.assertGreaterEqual(len(selected_c), 1)
        self.assertEqual(selected_c[0].get("action"), "RETEST_BUSINESS_LOGIC_DELTA")


if __name__ == "__main__":
    unittest.main()
