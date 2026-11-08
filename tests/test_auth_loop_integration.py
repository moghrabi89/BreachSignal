"""Integration tests for Adaptive Loop & Retest Semantics across Run A / Run B / Run C (Phase 8).

Verifies multi-iteration convergence, saturation detection, and targeted retesting
upon material authorization delta.
"""

from __future__ import annotations

import tempfile
import unittest
from typing import Any

from backend.adaptive.auth_context import (
    PersonaRole,
    build_auth_context_entity,
    build_auth_context_evidence_link,
    build_auth_context_observation,
    create_bearer_context,
)
from backend.adaptive.auth_matrix import create_object_identity
from backend.adaptive.contracts import (
    Hypothesis,
    HypothesisStatus,
    HypothesisType,
)
from backend.adaptive.graph import EvidenceBundle, EvidenceGraphService
from backend.adaptive.planner import (
    BOLA_VALIDATOR_COLLECTOR,
    DeterministicPlanner,
    PlannerDecisionType,
)
from backend.adaptive.run_service import AdaptiveRunLimits, AdaptiveRunService
from backend.collectors.base import CollectorOutcome
from backend.config import Settings
from backend.database import Database


class AuthLoopIntegrationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp_db = tempfile.mktemp(suffix=".db")
        self.tmp_audit = tempfile.mktemp(suffix=".audit")
        self.db = Database(self.tmp_db, self.tmp_audit)
        self.db.init()
        self.settings = Settings()
        self.target = "api.corp.local"

        self.owner = create_bearer_context(
            name="Alice Owner",
            token="token-alice-123",
            target_domain=self.target,
            persona_role=PersonaRole.STANDARD_USER,
        )
        self.challenger = create_bearer_context(
            name="Bob Challenger",
            token="token-bob-456",
            target_domain=self.target,
            persona_role=PersonaRole.CUSTOM,
        )

    def tearDown(self) -> None:
        pass

    def _seed_auth_surface(self, run_id: str) -> None:
        """Seed the target application with initial personas and topology."""
        self.db.upsert_adaptive_run(
            {
                "id": run_id,
                "target": self.target,
                "scope_preset": "AUTHORIZED_VALIDATION",
                "status": "RUNNING",
            }
        )

        owner_ent = build_auth_context_entity(run_id, self.owner)
        owner_obs = build_auth_context_observation(run_id, self.owner)
        owner_link = build_auth_context_evidence_link(run_id, owner_obs, self.owner, entity_id=owner_ent.id)

        challenger_ent = build_auth_context_entity(run_id, self.challenger)
        challenger_obs = build_auth_context_observation(run_id, self.challenger)
        challenger_link = build_auth_context_evidence_link(
            run_id, challenger_obs, self.challenger, entity_id=challenger_ent.id
        )

        bundle = EvidenceBundle(
            run={
                "id": run_id,
                "target": self.target,
                "status": "RUNNING",
                "scope_preset": "AUTHORIZED_VALIDATION",
            },
            entities=[owner_ent.model_dump(), challenger_ent.model_dump()],
            relationships=[],
            observations=[owner_obs.model_dump(), challenger_obs.model_dump()],
            evidence_links=[owner_link.model_dump(), challenger_link.model_dump()],
        )
        EvidenceGraphService(self.db).commit(bundle)

    async def test_multi_run_lifecycle_run_a_to_run_b_to_run_c(self) -> None:
        """Verify Run A (initial) -> Run B (saturation) -> Run C (targeted retest)."""

        # ======================================================================
        # 1. RUN A: Initial Run with Material Authorization Topology
        # ======================================================================
        run_a_id = "run-auth-a"
        self._seed_auth_surface(run_a_id)

        # Create initial open hypothesis for BOLA validation on ord-1
        hypo_a = Hypothesis(
            id="hypo-bola-1",
            run_id=run_a_id,
            target=self.target,
            hypothesis_type=HypothesisType.OBJECT_AUTHORIZATION_REQUIRES_VALIDATION.value,
            natural_key=f"obj-auth:{self.target}:order:ord-1",
            statement="Order ord-1 requires BOLA differential validation.",
            status=HypothesisStatus.OPEN,
            confidence=0.85,
        )
        self.db.create_hypothesis_record(hypo_a.model_dump())

        # Plan Run A with material delta
        delta_a = {"added_observations": [f"obj-auth:{self.target}:order:ord-1"]}
        planner_a = DeterministicPlanner(
            self.db,
            authorized_validation_allowed=True,
            policy_profile="AUTHORIZED_VALIDATION",
        )
        plan_a = planner_a.plan_run(
            run_id=run_a_id,
            target=self.target,
            criticality="HIGH",
            material_delta=delta_a,
        )

        # Invariant check: In Run A with material delta, BOLA action must be SELECTED
        bola_decisions = [d for d in plan_a if d["action"] == "VALIDATE_OBJECT_AUTHORIZATION"]
        self.assertTrue(len(bola_decisions) >= 1)
        self.assertEqual(bola_decisions[0]["decision"], PlannerDecisionType.SELECTED.value)

        # Mock collector runner that confirms BOLA defense (aligned / access denied)
        async def mock_runner(collector_name: str, target_domain: str, settings: Any, **kwargs: Any) -> CollectorOutcome:
            return CollectorOutcome(
                name=BOLA_VALIDATOR_COLLECTOR,
                layer=3,
                status="completed",
                data_origin="LIVE",
                details={
                    "target": target_domain,
                    "endpoint_url": f"https://{target_domain}/api/orders/ord-1",
                    "object_id": "ord-1",
                    "verdict": "CONFIRMED_ALIGNED",
                    "rationale": "Authorization enforced; access denied to challenger.",
                    "total_comparisons": 1,
                    "comparisons": [
                        {
                            "object_identity_id": "obj-ord-1",
                            "resource_type": "order",
                            "challenger_role": "CUSTOM",
                            "is_violation": False,
                            "verdict": "ACCESS_DENIED_ENFORCED",
                        }
                    ],
                },
            )

        # Execute Run A via AdaptiveRunService
        service_a = AdaptiveRunService(
            db=self.db,
            settings=self.settings,
            collector_runner=mock_runner,
            authorized_validation_allowed=True,
            policy_profile="AUTHORIZED_VALIDATION",
            runtime_context={
                "owner_context": self.owner,
                "challenger_contexts": [self.challenger],
                "unauthorized_contexts": [self.challenger],
                "object_identity": create_object_identity(
                    target_domain=self.target,
                    resource_type="order",
                    object_id="ord-1",
                    owner_persona_id=self.owner.id,
                ),
                "endpoint_template": "/api/orders/{id}",
            },
            limits=AdaptiveRunLimits(max_planner_iterations=2),
        )
        result_a = await service_a.continue_run(
            run_id=run_a_id,
            target=self.target,
            criticality="HIGH",
            request=None,  # type: ignore
            material_delta=delta_a,
        )

        # Run A must complete with positive execution yield
        self.assertIn(result_a["status"], {"COMPLETED", "SATURATED"})
        self.assertGreaterEqual(result_a["collector_executions"], 1)

        # ======================================================================
        # 2. RUN B: Saturation Run (No Material Delta)
        # ======================================================================
        run_b_id = "run-auth-b"
        self.db.upsert_adaptive_run(
            {
                "id": run_b_id,
                "target": self.target,
                "scope_preset": "AUTHORIZED_VALIDATION",
                "status": "RUNNING",
                "previous_run_id": run_a_id,
            }
        )

        # Run B has zero new observations / empty material delta
        no_delta = {
            "is_first_run": False,
            "added_entities": [],
            "removed_entities": [],
            "added_relationships": [],
            "removed_relationships": [],
            "added_observations": [],
            "removed_observations": [],
            "changed_observations": [],
        }

        # Plan Run B: Invariant: Repetition penalty suppresses re-execution
        planner_b = DeterministicPlanner(
            self.db,
            authorized_validation_allowed=True,
            policy_profile="AUTHORIZED_VALIDATION",
        )
        plan_b = planner_b.plan_run(
            run_id=run_b_id,
            target=self.target,
            criticality="HIGH",
            material_delta=no_delta,
        )

        # Invariant: Under no material delta, repetitive candidate is NOT selected (SKIPPED/DEFERRED)
        bola_b = [d for d in plan_b if d["action"] == "VALIDATE_OBJECT_AUTHORIZATION"]
        for decision in bola_b:
            self.assertNotEqual(decision["decision"], PlannerDecisionType.SELECTED.value)

        # Execute Run B via AdaptiveRunService
        service_b = AdaptiveRunService(
            db=self.db,
            settings=self.settings,
            authorized_validation_allowed=True,
            policy_profile="AUTHORIZED_VALIDATION",
            limits=AdaptiveRunLimits(max_planner_iterations=2),
        )
        result_b = await service_b.continue_run(
            run_id=run_b_id,
            target=self.target,
            criticality="HIGH",
            request=None,  # type: ignore
            material_delta=no_delta,
        )

        # Must saturate cleanly with stop_reason indicating no delta or saturation
        self.assertEqual(result_b["status"], "SATURATED")
        self.assertIn(result_b["stop_reason"], {"NO_MATERIAL_DELTA", "REPEATED_NO_YIELD", "HYPOTHESES_CLOSED"})

        # ======================================================================
        # 3. RUN C: Targeted Retest upon New Material Delta
        # ======================================================================
        run_c_id = "run-auth-c"
        self.db.upsert_adaptive_run(
            {
                "id": run_c_id,
                "target": self.target,
                "scope_preset": "AUTHORIZED_VALIDATION",
                "status": "RUNNING",
                "previous_run_id": run_b_id,
            }
        )

        # New material delta: A new invoice object reference is observed!
        delta_c = {"added_observations": [f"obj-auth:{self.target}:invoice:inv-999"]}

        # Add hypothesis for the new invoice object
        hypo_c = Hypothesis(
            id="hypo-bola-inv-999",
            run_id=run_c_id,
            target=self.target,
            hypothesis_type=HypothesisType.OBJECT_AUTHORIZATION_REQUIRES_VALIDATION.value,
            natural_key=f"obj-auth:{self.target}:invoice:inv-999",
            statement="Invoice inv-999 requires BOLA differential validation.",
            status=HypothesisStatus.OPEN,
            confidence=0.90,
        )
        self.db.create_hypothesis_record(hypo_c.model_dump())

        # Plan Run C: Targeted retest must select validation for the new invoice object!
        planner_c = DeterministicPlanner(
            self.db,
            authorized_validation_allowed=True,
            policy_profile="AUTHORIZED_VALIDATION",
        )
        plan_c = planner_c.plan_run(
            run_id=run_c_id,
            target=self.target,
            criticality="HIGH",
            material_delta=delta_c,
        )

        bola_c_selected = [
            d for d in plan_c
            if d["action"] == "VALIDATE_OBJECT_AUTHORIZATION"
            and d["decision"] == PlannerDecisionType.SELECTED.value
        ]
        self.assertTrue(len(bola_c_selected) >= 1)
        self.assertEqual(bola_c_selected[0]["decision"], PlannerDecisionType.SELECTED.value)


if __name__ == "__main__":
    unittest.main()
