from __future__ import annotations

import unittest
from pathlib import Path

from backend.adaptive.auth_app_evidence import (
    AuthenticatedAppObservationType,
    build_authenticated_differential_observation,
    build_authenticated_route_observation,
    build_csrf_control_observation,
    build_mutation_action_observation,
    build_session_boundary_observation,
    build_workflow_state_observation,
    build_workflow_transition_observation,
)
from backend.adaptive.contracts import (
    EvidenceLink,
    HypothesisType,
    stable_adaptive_id,
)
from backend.adaptive.hypotheses import HypothesisEngine
from backend.database import Database


class TestAuthAppEvidenceAndHypotheses(unittest.TestCase):
    def setUp(self) -> None:
        self.db_path = Path("test_auth_app_ev.db")
        self.audit_path = Path("test_auth_app_ev_audit.jsonl")
        self.db = Database(self.db_path, self.audit_path)
        self.db.init()
        self.engine = HypothesisEngine(self.db)
        self.run_id = "run-auth-app-ev-1"
        self.target = "portal.example.com"

        self.db.persist_adaptive_evidence({
            "run": {
                "id": self.run_id,
                "target": self.target,
                "status": "RUNNING",
                "trigger": "MANUAL",
                "provenance": {},
            },
            "entities": [],
            "relationships": [],
            "observations": [],
            "evidence_links": [],
        })

    def tearDown(self) -> None:
        for p in (self.db_path, self.audit_path):
            if p.exists():
                p.unlink()

    def test_builders_produce_valid_observations(self) -> None:
        route_obs = build_authenticated_route_observation(
            run_id=self.run_id,
            target_domain=self.target,
            route_path="/admin/settings",
            persona_role="ADMINISTRATOR",
        )
        self.assertEqual(route_obs.observation_type, AuthenticatedAppObservationType.AUTHENTICATED_ROUTE_OBSERVED.value)
        self.assertEqual(route_obs.value["route_path"], "/admin/settings")

        wf_state_obs = build_workflow_state_observation(
            run_id=self.run_id,
            target_domain=self.target,
            workflow_id="wf-1",
            state_id="st-1",
            name="Checkout",
            route="/checkout",
            persona_role="STANDARD_USER",
        )
        self.assertEqual(wf_state_obs.observation_type, AuthenticatedAppObservationType.WORKFLOW_STATE_OBSERVED.value)

        wf_trans_obs = build_workflow_transition_observation(
            run_id=self.run_id,
            workflow_id="wf-1",
            transition_id="tr-1",
            source_state_id="st-1",
            destination_state_id="st-2",
            trigger="FORM_SUBMISSION",
            observed_route="/checkout/pay",
            persona_role="STANDARD_USER",
        )
        self.assertEqual(wf_trans_obs.observation_type, AuthenticatedAppObservationType.WORKFLOW_TRANSITION_OBSERVED.value)

        mut_obs = build_mutation_action_observation(
            run_id=self.run_id,
            target_domain=self.target,
            action_url="https://portal.example.com/delete-account",
            http_method="POST",
        )
        self.assertEqual(mut_obs.observation_type, AuthenticatedAppObservationType.MUTATION_CAPABLE_ACTION_OBSERVED.value)
        self.assertFalse(mut_obs.value["is_submitted"])

        sess_obs = build_session_boundary_observation(
            run_id=self.run_id,
            target_domain=self.target,
            persona_id="persona-1",
            session_status="ACTIVE",
            cookie_flags={"HttpOnly": True, "Secure": True},
        )
        self.assertEqual(sess_obs.observation_type, AuthenticatedAppObservationType.SESSION_BOUNDARY_OBSERVED.value)

        csrf_obs = build_csrf_control_observation(
            run_id=self.run_id,
            target_domain=self.target,
            page_url="https://portal.example.com/profile",
            form_action="/profile/save",
            has_csrf_token=True,
            token_name="csrf_token",
        )
        self.assertEqual(csrf_obs.observation_type, AuthenticatedAppObservationType.CSRF_CONTROL_OBSERVED.value)
        self.assertEqual(csrf_obs.value["protection_tier"], "PROTECTED")

        diff_obs = build_authenticated_differential_observation(
            run_id=self.run_id,
            target_domain=self.target,
            route_or_resource="/admin/audit-logs",
            persona_a="p-admin",
            persona_b="p-user",
            role_a="ADMINISTRATOR",
            role_b="STANDARD_USER",
            status_code_a=200,
            status_code_b=403,
            content_fingerprint_a="fp-admin",
            content_fingerprint_b="fp-forbidden",
            is_violation=False,
            rationale="Role boundary verified: non-admin received 403 Forbidden",
        )
        self.assertEqual(diff_obs.observation_type, AuthenticatedAppObservationType.AUTHENTICATED_DIFFERENTIAL.value)
        self.assertFalse(diff_obs.value["is_violation"])

    def test_hypothesis_generation_for_authenticated_app(self) -> None:
        # Create observations in DB
        route_obs = build_authenticated_route_observation(
            run_id=self.run_id,
            target_domain=self.target,
            route_path="/dashboard",
            persona_role="STANDARD_USER",
        )
        trans_obs = build_workflow_transition_observation(
            run_id=self.run_id,
            workflow_id="wf-1",
            transition_id="tr-1",
            source_state_id="s1",
            destination_state_id="s2",
            trigger="LINK_CLICK",
            observed_route="/dashboard/details",
            persona_role="STANDARD_USER",
        )
        sess_obs = build_session_boundary_observation(
            run_id=self.run_id,
            target_domain=self.target,
            persona_id="p-1",
            session_status="ACTIVE",
        )
        csrf_obs = build_csrf_control_observation(
            run_id=self.run_id,
            target_domain=self.target,
            page_url="https://portal.example.com/form",
            form_action="/submit",
            has_csrf_token=False,
        )

        for obs in (route_obs, trans_obs, sess_obs, csrf_obs):
            self.db.upsert_adaptive_observation(obs.model_dump())

        # Link evidence so hypotheses can be supported
        ev_link = EvidenceLink(
            id=stable_adaptive_id("ev-link", self.run_id, "root"),
            run_id=self.run_id,
            observation_id=route_obs.id,
            evidence_type="LIVE_NETWORK_OBSERVATION",
            artifact_ref="live-probe",
            provenance={"data_origin": "LIVE"},
        )
        self.db.persist_adaptive_evidence({
            "run": {"id": self.run_id, "target": self.target, "status": "RUNNING"},
            "entities": [],
            "relationships": [],
            "observations": [],
            "evidence_links": [ev_link.model_dump()],
        })

        material_delta = {"added_observations": ["auth_route:portal.example.com:/dashboard:STANDARD_USER"]}
        hypotheses = self.engine.generate_for_run(
            run_id=self.run_id,
            target=self.target,
            material_delta=material_delta,
        )

        types = {h["type"] for h in hypotheses}
        self.assertIn(HypothesisType.ROLE_VISIBILITY_REQUIRES_VALIDATION.value, types)
        self.assertIn(HypothesisType.WORKFLOW_TRANSITION_REQUIRES_VALIDATION.value, types)
        self.assertIn(HypothesisType.SESSION_BOUNDARY_REQUIRES_VALIDATION.value, types)
        self.assertIn(HypothesisType.CSRF_BOUNDARY_REQUIRES_VALIDATION.value, types)
        self.assertIn(HypothesisType.AUTHENTICATED_SURFACE_CHANGED.value, types)


if __name__ == "__main__":
    unittest.main()
