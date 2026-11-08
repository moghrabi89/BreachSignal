"""Integration tests for Authenticated Application Validation Loop (Phase 8).

Verifies multi-run adaptive lifecycle across Run A (initial authenticated mapping),
Run B (saturation with zero redundant execution), and Run C (targeted retest on material delta).
"""

from __future__ import annotations

import tempfile
import unittest
from typing import Any

from backend.adaptive.auth_context import (
    PersonaRole,
    create_bearer_context,
)
from backend.adaptive.auth_nav import AuthenticatedNavigationContext
from backend.adaptive.contracts import (
    Hypothesis,
    HypothesisStatus,
    HypothesisType,
)
from backend.adaptive.planner import (
    AUTH_APP_MAPPER_COLLECTOR,
    AUTH_DIFF_VALIDATOR_COLLECTOR,
    BOUNDARY_VALIDATOR_COLLECTOR,
    DeterministicPlanner,
    PlannerDecisionType,
)
from backend.adaptive.run_service import AdaptiveRunLimits, AdaptiveRunService
from backend.collectors.base import CollectorOutcome
from backend.config import Settings
from backend.database import Database


class AuthenticatedAppLoopIntegrationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp_db = tempfile.mktemp(suffix=".db")
        self.tmp_audit = tempfile.mktemp(suffix=".audit")
        self.db = Database(self.tmp_db, self.tmp_audit)
        self.db.init()
        self.settings = Settings()
        self.target = "portal.corp.local"

        self.user_a = create_bearer_context(
            name="Alice Standard",
            token="alice-jwt-secret-token",
            target_domain=self.target,
            persona_role=PersonaRole.STANDARD_USER,
        )
        self.user_b = create_bearer_context(
            name="Bob Standard",
            token="bob-jwt-secret-token",
            target_domain=self.target,
            persona_role=PersonaRole.STANDARD_USER,
        )
        self.admin = create_bearer_context(
            name="Carol Admin",
            token="carol-jwt-secret-token",
            target_domain=self.target,
            persona_role=PersonaRole.ADMINISTRATOR,
        )

        self.nav_a = AuthenticatedNavigationContext.create(self.user_a)
        self.nav_b = AuthenticatedNavigationContext.create(self.user_b)
        self.nav_admin = AuthenticatedNavigationContext.create(self.admin)

    def tearDown(self) -> None:
        pass

    async def test_authenticated_app_lifecycle_run_a_b_c(self) -> None:
        """Verify Run A (initial) -> Run B (saturation) -> Run C (targeted retest)."""

        # ======================================================================
        # 1. RUN A: Initial Run with Authenticated Surface Discovery
        # ======================================================================
        run_a_id = "run-auth-app-a"
        self.db.upsert_adaptive_run(
            {
                "id": run_a_id,
                "target": self.target,
                "scope_preset": "AUTHENTICATED_APP_VALIDATION",
                "status": "RUNNING",
            }
        )

        # Seed initial open hypotheses for Authenticated Application Validation
        hypo_map = Hypothesis(
            id="hypo-map-1",
            run_id=run_a_id,
            target=self.target,
            hypothesis_type=HypothesisType.AUTHENTICATED_SURFACE_CHANGED.value,
            natural_key=f"auth-surface:{self.target}:initial",
            statement="Initial authenticated surface requires mapping.",
            status=HypothesisStatus.OPEN,
            confidence=0.90,
        )
        hypo_diff = Hypothesis(
            id="hypo-diff-1",
            run_id=run_a_id,
            target=self.target,
            hypothesis_type=HypothesisType.ROLE_VISIBILITY_REQUIRES_VALIDATION.value,
            natural_key=f"role-diff:{self.target}:/admin/settings",
            statement="Admin settings route requires role visibility validation.",
            status=HypothesisStatus.OPEN,
            confidence=0.85,
        )
        hypo_sess = Hypothesis(
            id="hypo-sess-1",
            run_id=run_a_id,
            target=self.target,
            hypothesis_type=HypothesisType.SESSION_BOUNDARY_REQUIRES_VALIDATION.value,
            natural_key=f"session-boundary:{self.target}:logout",
            statement="Session invalidation after logout requires validation.",
            status=HypothesisStatus.OPEN,
            confidence=0.80,
        )
        for h in [hypo_map, hypo_diff, hypo_sess]:
            self.db.create_hypothesis_record(h.model_dump())

        # Plan Run A with material delta
        delta_a = {"added_observations": [f"auth-surface:{self.target}:initial"]}
        planner_a = DeterministicPlanner(
            self.db,
            authorized_validation_allowed=True,
            policy_profile="AUTHENTICATED_APP_VALIDATION",
        )
        plan_a = planner_a.plan_run(
            run_id=run_a_id,
            target=self.target,
            criticality="HIGH",
            material_delta=delta_a,
        )

        # Invariant check: In Run A, candidate actions must be SELECTED under policy
        selected_a = [d for d in plan_a if d["decision"] == PlannerDecisionType.SELECTED.value]
        self.assertGreaterEqual(len(selected_a), 1)
        action_types = {d["action"] for d in selected_a}
        self.assertTrue(action_types.intersection({"MAP_AUTHENTICATED_SURFACE", "COMPARE_ROLE_VISIBILITY", "VALIDATE_SESSION_BOUNDARY"}))

        # Mock collector runner that returns authenticated observation outcomes
        async def mock_runner(collector_name: str, target_domain: str, settings: Any, **kwargs: Any) -> CollectorOutcome:
            if collector_name == AUTH_APP_MAPPER_COLLECTOR:
                return CollectorOutcome(
                    name=AUTH_APP_MAPPER_COLLECTOR,
                    layer=8,
                    status="ok",
                    data_origin="LIVE",
                    details={
                        "target": target_domain,
                        "persona_id": "persona-alice",
                        "persona_role": "STANDARD_USER",
                        "pages": [{"url": f"https://{target_domain}/dashboard", "title": "Dashboard"}],
                        "routes": [{"path": "/dashboard", "method": "GET", "status_code": 200}],
                        "forms": [{"action": "/profile/edit", "method": "POST", "mutation_class": "MUTATION_CAPABLE"}],
                        "session_bound_resources": [{"url": f"https://{target_domain}/api/user"}],
                        "role_elements": ["#user-profile-widget"],
                    },
                )
            elif collector_name == AUTH_DIFF_VALIDATOR_COLLECTOR:
                return CollectorOutcome(
                    name=AUTH_DIFF_VALIDATOR_COLLECTOR,
                    layer=8,
                    status="ok",
                    data_origin="LIVE",
                    details={
                        "target": target_domain,
                        "route": "/admin/settings",
                        "verdict": "EXPECTED_DIFFERENTIAL_OBSERVED",
                        "comparisons": [
                            {
                                "route": "/admin/settings",
                                "persona_a_id": "persona-carol",
                                "persona_b_id": "persona-alice",
                                "role_a": "ADMINISTRATOR",
                                "role_b": "STANDARD_USER",
                                "status_code_a": 200,
                                "status_code_b": 403,
                                "verdict": "EXPECTED_DIFFERENTIAL_OBSERVED",
                                "is_violation": False,
                                "rationale": "Admin route correctly restricted to Carol (403 for Alice).",
                            }
                        ],
                    },
                )
            else:
                return CollectorOutcome(
                    name=BOUNDARY_VALIDATOR_COLLECTOR,
                    layer=8,
                    status="ok",
                    data_origin="LIVE",
                    details={
                        "target": target_domain,
                        "session_checks_count": 1,
                        "findings_count": 0,
                    },
                )

        service_a = AdaptiveRunService(
            db=self.db,
            settings=self.settings,
            collector_runner=mock_runner,
            authorized_validation_allowed=True,
            policy_profile="AUTHENTICATED_APP_VALIDATION",
            runtime_context={
                "owner_context": self.user_a,
                "auth_context": self.user_a,
                "challenger_contexts": [self.user_b, self.admin],
                "unauthorized_contexts": [self.user_b],
                "nav_context": self.nav_a,
            },
            limits=AdaptiveRunLimits(
                max_planner_iterations=3,
                run_timeout_seconds=5.0,
                action_timeout_seconds=1.0,
            ),
        )
        result_a = await service_a.continue_run(
            run_id=run_a_id,
            target=self.target,
            criticality="HIGH",
            request=None,  # type: ignore
            material_delta=delta_a,
        )

        self.assertIn(result_a["status"], {"COMPLETED", "SATURATED"})
        self.assertGreaterEqual(result_a["collector_executions"], 1)

        # ======================================================================
        # 2. RUN B: Saturation Run (No Material Delta)
        # ======================================================================
        run_b_id = "run-auth-app-b"
        self.db.upsert_adaptive_run(
            {
                "id": run_b_id,
                "target": self.target,
                "scope_preset": "AUTHENTICATED_APP_VALIDATION",
                "status": "RUNNING",
                "previous_run_id": run_a_id,
            }
        )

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

        planner_b = DeterministicPlanner(
            self.db,
            authorized_validation_allowed=True,
            policy_profile="AUTHENTICATED_APP_VALIDATION",
        )
        plan_b = planner_b.plan_run(
            run_id=run_b_id,
            target=self.target,
            criticality="HIGH",
            material_delta=no_delta,
        )

        # Repetition penalty suppresses re-execution on unchanged state
        for d in plan_b:
            if d["action"] in {"MAP_AUTHENTICATED_SURFACE", "COMPARE_ROLE_VISIBILITY", "VALIDATE_SESSION_BOUNDARY"}:
                self.assertNotEqual(d["decision"], PlannerDecisionType.SELECTED.value)

        service_b = AdaptiveRunService(
            db=self.db,
            settings=self.settings,
            collector_runner=mock_runner,
            authorized_validation_allowed=True,
            policy_profile="AUTHENTICATED_APP_VALIDATION",
            limits=AdaptiveRunLimits(
                max_planner_iterations=2,
                run_timeout_seconds=5.0,
                action_timeout_seconds=1.0,
            ),
        )
        result_b = await service_b.continue_run(
            run_id=run_b_id,
            target=self.target,
            criticality="HIGH",
            request=None,  # type: ignore
            material_delta=no_delta,
        )

        self.assertEqual(result_b["status"], "SATURATED")
        self.assertIn(result_b["stop_reason"], {"NO_MATERIAL_DELTA", "REPEATED_NO_YIELD", "HYPOTHESES_CLOSED"})

        # ======================================================================
        # 3. RUN C: Targeted Retest on Material Authenticated Delta
        # ======================================================================
        run_c_id = "run-auth-app-c"
        self.db.upsert_adaptive_run(
            {
                "id": run_c_id,
                "target": self.target,
                "scope_preset": "AUTHENTICATED_APP_VALIDATION",
                "status": "RUNNING",
                "previous_run_id": run_b_id,
            }
        )

        # New material delta: A new route `/admin/reports` was added!
        delta_c = {"added_observations": [f"role-diff:{self.target}:/admin/reports"]}

        hypo_c = Hypothesis(
            id="hypo-diff-new-reports",
            run_id=run_c_id,
            target=self.target,
            hypothesis_type=HypothesisType.ROLE_VISIBILITY_REQUIRES_VALIDATION.value,
            natural_key=f"role-diff:{self.target}:/admin/reports",
            statement="New admin reports route requires role visibility revalidation.",
            status=HypothesisStatus.OPEN,
            confidence=0.92,
        )
        self.db.create_hypothesis_record(hypo_c.model_dump())

        planner_c = DeterministicPlanner(
            self.db,
            authorized_validation_allowed=True,
            policy_profile="AUTHENTICATED_APP_VALIDATION",
        )
        plan_c = planner_c.plan_run(
            run_id=run_c_id,
            target=self.target,
            criticality="HIGH",
            material_delta=delta_c,
        )

        diff_selected = [
            d for d in plan_c
            if d["action"] == "COMPARE_ROLE_VISIBILITY"
            and d["decision"] == PlannerDecisionType.SELECTED.value
        ]
        self.assertGreaterEqual(len(diff_selected), 1)


if __name__ == "__main__":
    unittest.main()
