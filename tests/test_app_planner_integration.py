"""Integration tests for Adaptive Planner Application Mapping (Phase 4).

Verifies that the Deterministic Planner and Policy Gate properly govern
the ApplicationMapper worker:
- Detects unmapped web surface and generates APPLICATION_SURFACE_UNKNOWN.
- Generates and selects MAP_APPLICATION candidate under LOCAL_SAFE policy.
- Deprioritizes / SKIPS redundant mapping when authoritative and fresh.
- Re-triggers mapping on material delta or previous failure / partial state.
- Enforces Policy Gate allowlist and scope boundary.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from backend.adaptive import (
    DeterministicPlanner,
    EvidenceGraphService,
    HypothesisEngine,
    ObservationNormalizer,
    PolicyGate,
)
from backend.adaptive.contracts import HypothesisType
from backend.adaptive.planner import RuleCandidate
from backend.adaptive.workers.app_mapper import NAME as APP_MAPPER_COLLECTOR
from backend.collectors.base import CollectorOutcome
from backend.collectors.registry import ADAPTIVE_SAFE_COLLECTORS
from backend.collectors.surface_osint import NAME as SURFACE_COLLECTOR
from backend.database import Database


class ApplicationPlannerIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-planner-app-")
        root = Path(self.tmp.name)
        self.db_path = root / "test.db"
        self.audit_path = root / "audit.jsonl"
        self.db = Database(self.db_path, self.audit_path)
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.normalizer = ObservationNormalizer()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _surface_outcome(self, domain: str = "example.com") -> CollectorOutcome:
        return CollectorOutcome(
            name=SURFACE_COLLECTOR,
            layer=1,
            status="ok",
            data_origin="LIVE",
            details={
                "domain": domain,
                "dns": {
                    "status": "RESOLVED",
                    "ip_addresses": ["93.184.216.34"],
                },
                "http_security": {
                    "final_url": f"https://{domain}/",
                    "status_code": 200,
                    "server_banner": "nginx/1.24.0",
                },
                "open_ports": [80, 443],
            },
        )

    def _app_mapping_outcome(
        self,
        domain: str = "example.com",
        *,
        completeness: str = "COMPLETE",
    ) -> CollectorOutcome:
        return CollectorOutcome(
            name=APP_MAPPER_COLLECTOR,
            layer=3,
            status="ok" if completeness == "COMPLETE" else "error",
            data_origin="PASSIVE_MAPPING",
            details={
                "target": domain,
                "completeness": completeness,
                "mapping_completeness": {
                    "status": completeness,
                    "complete": completeness == "COMPLETE",
                    "partial": completeness == "PARTIAL",
                    "limit_reached": completeness == "LIMIT_REACHED",
                    "failed": completeness == "FAILED",
                },
                "pages": [
                    {
                        "url": f"https://{domain}/",
                        "discovered_url": f"https://{domain}/",
                        "status_code": 200,
                        "title": "Portal",
                    }
                ],
                "endpoints": [
                    {
                        "method": "GET",
                        "path": "/",
                        "is_api": False,
                        "content_type": "text/html",
                    }
                ],
                "forms": [],
                "scripts": [],
                "openapi_docs": [],
                "auth_surfaces": [],
                "failures": [] if completeness == "COMPLETE" else [{"error": "timeout"}],
            },
        )

    def test_unmapped_web_surface_generates_hypothesis_and_selects_mapper(self) -> None:
        """When live surface indicates HTTP presence without topology, MAP_APPLICATION is SELECTED."""
        surface = self._surface_outcome("example.com")
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-plan-1",
            outcomes=[surface],
        )
        self.graph.commit(bundle)
        delta = self.graph.material_delta_since_prior_run("example.com", "run-plan-1")
        delta["app_surface"] = True

        hypotheses = HypothesisEngine(self.db).generate_for_run(
            run_id="run-plan-1",
            target="example.com",
            material_delta=delta,
        )
        app_hypo = next(
            (h for h in hypotheses if h["type"] == HypothesisType.APPLICATION_SURFACE_UNKNOWN.value),
            None,
        )
        self.assertIsNotNone(app_hypo)
        self.assertEqual(app_hypo["state"], "SUPPORTED")

        decisions = DeterministicPlanner(self.db).plan_run(
            run_id="run-plan-1",
            target="example.com",
            criticality="HIGH",
            material_delta=delta,
        )
        mapper_decision = next(
            (d for d in decisions if d["collector"] == APP_MAPPER_COLLECTOR),
            None,
        )
        self.assertIsNotNone(mapper_decision)
        self.assertEqual(mapper_decision["decision"], "SELECTED")
        self.assertEqual(mapper_decision["action"], "MAP_APPLICATION")
        self.assertEqual(mapper_decision["rule_id"], "APPLICATION_MAPPING")
        self.assertGreaterEqual(float(mapper_decision["priority"]), 50.0)

    def test_authoritative_mapping_without_delta_skips_mapper(self) -> None:
        """When authoritative complete mapping exists and no delta, mapping candidate is SKIPPED."""
        surface = self._surface_outcome("example.com")
        mapping = self._app_mapping_outcome("example.com", completeness="COMPLETE")
        bundle1 = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-auth-1",
            outcomes=[surface, mapping],
        )
        self.graph.commit(bundle1)

        bundle2 = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-auth-2",
            outcomes=[surface, mapping],
            previous_run_id="run-auth-1",
        )
        self.graph.commit(bundle2)
        no_delta = self.graph.material_delta_since_prior_run("example.com", "run-auth-2")

        decisions = DeterministicPlanner(self.db).plan_run(
            run_id="run-auth-2",
            target="example.com",
            criticality="HIGH",
            material_delta=no_delta,
        )
        mapper_decision = next(
            (d for d in decisions if d["collector"] == APP_MAPPER_COLLECTOR),
            None,
        )
        if mapper_decision is not None:
            self.assertEqual(mapper_decision["decision"], "SKIPPED")

    def test_stale_or_incomplete_mapping_triggers_mapper_retest(self) -> None:
        """When prior mapping was incomplete/failed, planner selects retest candidate."""
        surface = self._surface_outcome("example.com")
        failed_mapping = self._app_mapping_outcome("example.com", completeness="FAILED")
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-stale-1",
            outcomes=[surface, failed_mapping],
        )
        self.graph.commit(bundle)
        delta = self.graph.material_delta_since_prior_run("example.com", "run-stale-1")

        hypotheses = HypothesisEngine(self.db).generate_for_run(
            run_id="run-stale-1",
            target="example.com",
            material_delta=delta,
        )
        stale_hypo = next(
            (h for h in hypotheses if h["type"] == HypothesisType.APPLICATION_MAPPING_STALE.value),
            None,
        )
        self.assertIsNotNone(stale_hypo)

        decisions = DeterministicPlanner(self.db).plan_run(
            run_id="run-stale-1",
            target="example.com",
            criticality="HIGH",
            material_delta=delta,
        )
        mapper_decision = next(
            (d for d in decisions if d["collector"] == APP_MAPPER_COLLECTOR),
            None,
        )
        self.assertIsNotNone(mapper_decision)
        self.assertEqual(mapper_decision["decision"], "SELECTED")

    def test_material_delta_triggers_mapper(self) -> None:
        """When material delta contains application or endpoint signals, mapping is SELECTED."""
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-delta-plan",
            outcomes=[],
        )
        self.graph.commit(bundle)

        material_delta = {
            "is_first_run": False,
            "added_entities": ["PAGE:https://example.com/api/v2/new"],
            "removed_entities": [],
            "added_relationships": [],
            "removed_relationships": [],
            "added_observations": ["ApplicationMapper|APPLICATION_ENDPOINT_DISCOVERED|GET /api/v2/new"],
            "removed_observations": [],
            "changed_observations": [],
        }
        decisions = DeterministicPlanner(self.db).plan_run(
            run_id="run-delta-plan",
            target="example.com",
            criticality="HIGH",
            material_delta=material_delta,
        )
        mapper_decision = next(
            (d for d in decisions if d["collector"] == APP_MAPPER_COLLECTOR),
            None,
        )
        self.assertIsNotNone(mapper_decision)
        self.assertEqual(mapper_decision["decision"], "SELECTED")

    def test_policy_gate_authorizes_application_mapper_under_local_safe(self) -> None:
        """PolicyGate authorizes ApplicationMapper in default LOCAL_SAFE profile."""
        gate = PolicyGate()
        policy = gate.policy_for_run("run-policy-app")
        self.assertIn(APP_MAPPER_COLLECTOR, policy["allowed_collectors"])

        candidate = RuleCandidate(
            rule_id="APPLICATION_MAPPING",
            trigger="web surface observed without application topology mapping",
            action_type="MAP_APPLICATION",
            collector_name=APP_MAPPER_COLLECTOR,
            target="example.com",
            hypothesis_id=None,
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=8.0,
            policy_risk=0.0,
            policy_class="LOCAL_SAFE",
        )
        allowed, reason = gate.evaluate(candidate, policy)
        self.assertTrue(allowed)
        self.assertIn("LOCAL_SAFE policy", reason)

    def test_policy_gate_blocks_application_mapper_when_excluded_from_policy(self) -> None:
        """When ApplicationMapper is stripped from allowed collectors, PolicyGate BLOCKS it."""
        gate = PolicyGate()
        policy = gate.policy_for_run("run-policy-block")
        policy["allowed_collectors"] = [SURFACE_COLLECTOR]

        candidate = RuleCandidate(
            rule_id="APPLICATION_MAPPING",
            trigger="web surface observed without application topology mapping",
            action_type="MAP_APPLICATION",
            collector_name=APP_MAPPER_COLLECTOR,
            target="example.com",
            hypothesis_id=None,
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=8.0,
            policy_risk=0.0,
            policy_class="LOCAL_SAFE",
        )
        allowed, reason = gate.evaluate(candidate, policy)
        self.assertFalse(allowed)
        self.assertIn("not present in the LOCAL_SAFE allowlist", reason)

    def test_policy_gate_blocks_empty_target(self) -> None:
        """PolicyGate rejects candidates with empty targets."""
        gate = PolicyGate()
        policy = gate.policy_for_run("run-policy-empty")

        candidate = RuleCandidate(
            rule_id="APPLICATION_MAPPING",
            trigger="web surface observed without application topology mapping",
            action_type="MAP_APPLICATION",
            collector_name=APP_MAPPER_COLLECTOR,
            target="",
            hypothesis_id=None,
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=8.0,
            policy_risk=0.0,
            policy_class="LOCAL_SAFE",
        )
        allowed, reason = gate.evaluate(candidate, policy)
        self.assertFalse(allowed)
        self.assertIn("Target must be non-empty", reason)

    def test_persisted_decisions_record_non_executing_planner_trace(self) -> None:
        """Planner decisions are persisted to SQLite with non-executing trace records."""
        surface = self._surface_outcome("example.com")
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-trace-1",
            outcomes=[surface],
        )
        self.graph.commit(bundle)
        delta = self.graph.material_delta_since_prior_run("example.com", "run-trace-1")
        delta["app_surface"] = True
        HypothesisEngine(self.db).generate_for_run(
            run_id="run-trace-1",
            target="example.com",
            material_delta=delta,
        )

        decisions = DeterministicPlanner(self.db).plan_run(
            run_id="run-trace-1",
            target="example.com",
            criticality="HIGH",
            material_delta=delta,
        )
        self.assertTrue(any(d["collector"] == APP_MAPPER_COLLECTOR for d in decisions))

        persisted = self.db.planner_decisions_for_run("run-trace-1")
        app_dec = next((r for r in persisted if r["collector_name"] == APP_MAPPER_COLLECTOR), None)
        self.assertIsNotNone(app_dec)
        output_state = json.loads(str(app_dec["output_state_json"]))
        self.assertFalse(output_state["collector_executed"])

    def test_adaptive_collector_registry_includes_application_mapper(self) -> None:
        """ADAPTIVE_SAFE_COLLECTORS contains ApplicationMapper."""
        self.assertIn(APP_MAPPER_COLLECTOR, ADAPTIVE_SAFE_COLLECTORS)
        collector_fn, layer = ADAPTIVE_SAFE_COLLECTORS[APP_MAPPER_COLLECTOR]
        self.assertEqual(layer, 3)
        self.assertTrue(callable(collector_fn))


if __name__ == "__main__":
    unittest.main()
