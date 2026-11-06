"""Phase 7 Mandatory Verification Tests: Adaptive Execution Loop Integration.

Proves the complete multi-iteration adaptive execution loop with Application Mapping
and Safe Validation Workers (ApplicationMapper, SecurityPostureValidator, ApiContractValidator):
- Mandatory Run A: Unmapped target -> Planner selects ApplicationMapper -> Topology committed
  -> Planner recalculates -> ApiContractValidator & SecurityPostureValidator selected -> New evidence
  -> Recalculation -> Saturation.
- Mandatory Run B: Idempotent run with no material delta -> Saturated / Skipped without redundant work.
- Mandatory Run C: Material delta (new API route / surface change) -> Targeted worker reactivation.
- Bounded execution limits: max_iterations, max_collector_executions, cancellation, timeout guards.
- Database readback and foreign-key integrity in SQLite Schema v8.
"""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from backend.adaptive import (
    AdaptiveRunLimits,
    AdaptiveRunService,
    EvidenceGraphService,
    ObservationNormalizer,
)
from backend.adaptive.workers.api_validator import NAME as API_VALIDATOR_NAME
from backend.adaptive.workers.app_mapper import NAME as APP_MAPPER_NAME
from backend.adaptive.workers.posture_validator import NAME as POSTURE_VALIDATOR_NAME
from backend.collectors.base import CollectorOutcome
from backend.collectors.surface_osint import NAME as SURFACE_COLLECTOR
from backend.database import Database
from backend.models import ScanRequest


class AdaptiveLoopWorkersIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-loop-integration-")
        root = Path(self.tmp.name)
        self.db = Database(root / "test.db", root / "audit.jsonl")
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.normalizer = ObservationNormalizer()
        self.settings = SimpleNamespace(
            scan_timeout_seconds=5.0,
            adaptive_max_planner_iterations=3,
            adaptive_max_collector_executions=6,
            adaptive_max_retries_per_collector=1,
            adaptive_run_timeout_seconds=15.0,
            adaptive_action_timeout_seconds=3.0,
        )
        self.executed_collectors: list[tuple[str, str, int]] = []
        self.current_iteration = 0

    def tearDown(self) -> None:
        self.tmp.cleanup()

    @staticmethod
    def _surface_outcome(target: str) -> CollectorOutcome:
        return CollectorOutcome(
            name=SURFACE_COLLECTOR,
            layer=1,
            status="ok",
            data_origin="LIVE",
            details={
                "domain": target,
                "dns": {
                    "status": "RESOLVED",
                    "ip_addresses": ["93.184.216.34"],
                },
                "http_security": {
                    "final_url": f"https://{target}/",
                    "server_banner": "nginx/1.24.0",
                },
                "ssl_tls": {"status": "VALID"},
            },
        )

    @staticmethod
    def _mapper_outcome(target: str) -> CollectorOutcome:
        return CollectorOutcome(
            name=APP_MAPPER_NAME,
            layer=3,
            status="ok",
            data_origin="PASSIVE_MAPPING",
            details={
                "target": target,
                "completeness": "COMPLETE",
                "pages": [
                    {"url": f"https://{target}/login", "discovered_url": f"https://{target}/login"},
                    {"url": f"https://{target}/dashboard", "discovered_url": f"https://{target}/dashboard"},
                ],
                "endpoints": [
                    {"method": "GET", "path": "/api/v1/users", "is_api": True},
                    {"method": "GET", "path": "/api/v1/health", "is_api": True},
                ],
                "forms": [
                    {
                        "action_url": f"https://{target}/login",
                        "method": "POST",
                        "has_password_field": True,
                        "is_auth_surface": True,
                    }
                ],
                "scripts": [
                    {"script_url": f"https://{target}/static/app.js", "is_external": False}
                ],
                "openapi_docs": [
                    {
                        "schema_url": f"https://{target}/openapi.json",
                        "spec_version": "3.0.1",
                        "endpoints_count": 5,
                    }
                ],
                "auth_surfaces": [],
                "failures": [],
            },
        )

    @staticmethod
    def _api_validator_outcome(target: str) -> CollectorOutcome:
        return CollectorOutcome(
            name=API_VALIDATOR_NAME,
            layer=3,
            status="ok",
            data_origin="VALIDATION_WORKER",
            details={
                "target": target,
                "schema_url": f"https://{target}/openapi.json",
                "spec_version": "3.0.1",
                "title": "Production API",
                "total_operations": 4,
                "documented_paths": ["/api/v1/users", "/api/v1/health"],
                "observed_paths": ["/api/v1/users", "/api/v1/health", "/api/v1/shadow/debug"],
                "undocumented_endpoints": ["/api/v1/shadow/debug"],
                "unobserved_endpoints": [],
                "deprecated_endpoints": [],
                "findings": [
                    {
                        "rule_id": "UNDOCUMENTED_API_ENDPOINT",
                        "severity": "INFO",
                        "title": "Undocumented API Endpoint",
                        "description": "Shadow endpoint /api/v1/shadow/debug observed",
                        "recommendation": "Review endpoint exposure",
                        "path": "/api/v1/shadow/debug",
                    }
                ],
                "operations": [
                    {
                        "path": "/api/v1/users",
                        "method": "GET",
                        "requires_auth": True,
                        "deprecated": False,
                        "summary": "List users",
                    },
                    {
                        "path": "/api/v1/health",
                        "method": "GET",
                        "requires_auth": False,
                        "deprecated": False,
                        "summary": "Health check",
                    },
                ],
                "completeness": "COMPLETE",
                "stats": {"duration_seconds": 0.12},
            },
            notes="ApiContractValidator analyzed 4 operations.",
        )

    @staticmethod
    def _posture_outcome(target: str) -> CollectorOutcome:
        return CollectorOutcome(
            name=POSTURE_VALIDATOR_NAME,
            layer=3,
            status="ok",
            data_origin="VALIDATION_WORKER",
            details={
                "target": target,
                "total_inspected": 2,
                "completeness": "COMPLETE",
                "endpoint_results": [
                    {
                        "url": f"https://{target}/",
                        "method": "GET",
                        "status_code": 200,
                        "content_type": "text/html",
                        "is_api": False,
                    }
                ],
                "findings": [
                    {
                        "rule_id": "HSTS_MISSING",
                        "category": "TRANSPORT_SECURITY",
                        "severity": "HIGH",
                        "target_url": f"https://{target}/",
                        "title": "HSTS Header Missing",
                        "description": "Strict-Transport-Security header is not set.",
                        "recommendation": "Configure HSTS with max-age >= 31536000.",
                    }
                ],
            },
            notes="SecurityPostureValidator inspected 2 endpoints.",
        )

    async def _mock_collector_runner(
        self,
        collector_name: str,
        target: str,
        settings: Any,
        *,
        timeout_seconds: float | None = None,
    ) -> CollectorOutcome:
        del settings, timeout_seconds
        self.executed_collectors.append((collector_name, target, self.current_iteration))
        if collector_name == APP_MAPPER_NAME:
            return self._mapper_outcome(target)
        if collector_name == API_VALIDATOR_NAME:
            return self._api_validator_outcome(target)
        if collector_name == POSTURE_VALIDATOR_NAME:
            return self._posture_outcome(target)
        if collector_name == SURFACE_COLLECTOR:
            return self._surface_outcome(target)
        raise AssertionError(f"Unexpected collector called in integration test: {collector_name}")

    def test_mandatory_run_a_full_worker_chaining(self) -> None:
        """Mandatory Run A: Target discovered -> Planner selects ApplicationMapper -> Graph updated
        -> Planner recalculates -> ApiContractValidator & PostureValidator executed -> Saturated."""
        target = "app.example.com"
        run_id = "run-a-chaining-test"

        # Initial recon discovery: Live Surface OSINT establishes web presence
        init_bundle = self.normalizer.normalize_outcomes(
            target=target,
            run_id=run_id,
            outcomes=[self._surface_outcome(target)],
        )
        self.graph.commit(init_bundle)
        initial_delta = self.graph.material_delta_since_prior_run(target, run_id)
        # Ensure app mapping in scope via initial delta
        initial_delta["app_delta"] = True

        service = AdaptiveRunService(
            db=self.db,
            settings=self.settings,  # type: ignore[arg-type]
            limits=AdaptiveRunLimits(
                max_planner_iterations=3,
                max_collector_executions=5,
                run_timeout_seconds=15.0,
                action_timeout_seconds=3.0,
            ),
            collector_runner=self._mock_collector_runner,
        )

        result = asyncio.run(
            service.continue_run(
                run_id=run_id,
                target=target,
                criticality="HIGH",
                request=ScanRequest(domain=target),
                material_delta=initial_delta,
            )
        )

        # Verify loop completion & status
        self.assertIn(result["status"], {"SATURATED", "COMPLETED"})
        self.assertGreaterEqual(result["iterations"], 2)
        self.assertGreaterEqual(result["collector_executions"], 2)

        # Verify collector execution sequence
        called_names = [call[0] for call in self.executed_collectors]
        self.assertIn(APP_MAPPER_NAME, called_names)
        self.assertIn(API_VALIDATOR_NAME, called_names)

        # Verify ApplicationMapper executed BEFORE ApiContractValidator
        mapper_idx = called_names.index(APP_MAPPER_NAME)
        api_idx = called_names.index(API_VALIDATOR_NAME)
        self.assertLess(mapper_idx, api_idx, "ApplicationMapper must execute before ApiContractValidator")

        # Verify Evidence Graph state
        snapshot = self.db.adaptive_graph_snapshot(run_id)
        entity_types = {e["entity_type"] for e in snapshot["entities"]}
        self.assertIn("APPLICATION", entity_types)
        self.assertIn("OPENAPI_DOCUMENT", entity_types)
        self.assertIn("API_ENDPOINT", entity_types)
        self.assertIn("PAGE", entity_types)

        observation_types = {o["observation_type"] for o in snapshot["observations"]}
        self.assertIn("APPLICATION_TOPOLOGY", observation_types)
        self.assertIn("API_CONTRACT_ASSESSMENT", observation_types)
        self.assertIn("SECURITY_POSTURE_ASSESSMENT", observation_types)

        # Verify database foreign key readback has 0 issues
        readback = result["readback"]
        self.assertEqual(readback["foreign_key_issues"], [])

    def test_mandatory_run_b_authoritative_no_delta_saturation(self) -> None:
        """Mandatory Run B: Same target with authoritative map and contract -> No re-execution -> Saturated."""
        target = "app.example.com"
        prior_run_id = "run-prior-auth"
        run_b_id = "run-b-idempotent"

        # Seed Run A outcomes
        bundle_prior = self.normalizer.normalize_outcomes(
            target=target,
            run_id=prior_run_id,
            outcomes=[
                self._surface_outcome(target),
                self._mapper_outcome(target),
                self._api_validator_outcome(target),
                self._posture_outcome(target),
            ],
        )
        self.graph.commit(bundle_prior)

        # Seed Run B with identical state and link to prior run
        bundle_b = self.normalizer.normalize_outcomes(
            target=target,
            run_id=run_b_id,
            outcomes=[
                self._surface_outcome(target),
                self._mapper_outcome(target),
                self._api_validator_outcome(target),
                self._posture_outcome(target),
            ],
            previous_run_id=prior_run_id,
        )
        self.graph.commit(bundle_b)
        delta_b = self.graph.material_delta_since_prior_run(target, run_b_id)

        # Verify no material delta
        self.assertFalse(delta_b["is_first_run"])
        self.assertEqual(delta_b["added_entities"], [])
        self.assertEqual(delta_b["added_observations"], [])

        self.executed_collectors.clear()

        service = AdaptiveRunService(
            db=self.db,
            settings=self.settings,  # type: ignore[arg-type]
            collector_runner=self._mock_collector_runner,
        )

        result = asyncio.run(
            service.continue_run(
                run_id=run_b_id,
                target=target,
                criticality="HIGH",
                request=ScanRequest(domain=target),
                material_delta=delta_b,
            )
        )

        # Run B must saturate without re-executing full mapping or validation
        self.assertEqual(result["status"], "SATURATED")
        self.assertEqual(len(self.executed_collectors), 0, "No collectors should execute on authoritative state without delta")
        self.assertIn(result["stop_reason"], {"NO_MATERIAL_DELTA", "REPEATED_NO_YIELD", "SATURATED", "NO_SELECTED_ACTION"})

    def test_mandatory_run_c_material_delta_reactivates_worker(self) -> None:
        """Mandatory Run C: New API route / surface delta appears -> Targeted validation worker reactivated."""
        target = "app.example.com"
        prior_run_id = "run-c-prior"
        run_c_id = "run-c-reactivation"

        # Prior run has established authoritative baseline
        bundle_prior = self.normalizer.normalize_outcomes(
            target=target,
            run_id=prior_run_id,
            outcomes=[
                self._surface_outcome(target),
                self._mapper_outcome(target),
                self._api_validator_outcome(target),
            ],
        )
        self.graph.commit(bundle_prior)

        # Run C receives a new material delta (e.g. an updated OpenAPI schema or trigger)
        bundle_c = self.normalizer.normalize_outcomes(
            target=target,
            run_id=run_c_id,
            outcomes=[
                self._surface_outcome(target),
                self._mapper_outcome(target),
                self._api_validator_outcome(target),
            ],
            previous_run_id=prior_run_id,
        )
        self.graph.commit(bundle_c)
        delta_c = self.graph.material_delta_since_prior_run(target, run_c_id)
        # Inject material delta representing an API change
        delta_c["api_check"] = True
        delta_c["added_observations"] = ["APPLICATION_OPENAPI_DISCOVERED|openapi:v2"]

        self.executed_collectors.clear()

        service = AdaptiveRunService(
            db=self.db,
            settings=self.settings,  # type: ignore[arg-type]
            collector_runner=self._mock_collector_runner,
        )

        result = asyncio.run(
            service.continue_run(
                run_id=run_c_id,
                target=target,
                criticality="HIGH",
                request=ScanRequest(domain=target),
                material_delta=delta_c,
            )
        )

        self.assertIn(result["status"], {"COMPLETED", "SATURATED"})
        executed_names = [call[0] for call in self.executed_collectors]
        self.assertIn(API_VALIDATOR_NAME, executed_names, "ApiContractValidator must be reactivated upon material delta")

    def test_cancellation_guard_stops_loop_immediately(self) -> None:
        """Cancellation flag halts execution before any collector executes."""
        target = "app.example.com"
        run_id = "run-cancellation-test"

        init_bundle = self.normalizer.normalize_outcomes(
            target=target,
            run_id=run_id,
            outcomes=[self._surface_outcome(target)],
        )
        self.graph.commit(init_bundle)
        delta = self.graph.material_delta_since_prior_run(target, run_id)
        delta["app_delta"] = True

        service = AdaptiveRunService(
            db=self.db,
            settings=self.settings,  # type: ignore[arg-type]
            collector_runner=self._mock_collector_runner,
        )

        # Set cancellation callback to always return True
        result = asyncio.run(
            service.continue_run(
                run_id=run_id,
                target=target,
                criticality="HIGH",
                request=ScanRequest(domain=target),
                material_delta=delta,
                is_cancelled=lambda: True,
            )
        )

        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["stop_reason"], "CANCELLED")
        self.assertEqual(len(self.executed_collectors), 0)

    def test_limits_enforced_max_planner_iterations(self) -> None:
        """Loop strictly respects max_planner_iterations bound."""
        target = "app.example.com"
        run_id = "run-bounds-test"

        init_bundle = self.normalizer.normalize_outcomes(
            target=target,
            run_id=run_id,
            outcomes=[self._surface_outcome(target)],
        )
        self.graph.commit(init_bundle)
        delta = self.graph.material_delta_since_prior_run(target, run_id)
        delta["app_delta"] = True

        service = AdaptiveRunService(
            db=self.db,
            settings=self.settings,  # type: ignore[arg-type]
            limits=AdaptiveRunLimits(
                max_planner_iterations=1,  # Strictly 1 iteration allowed
                max_collector_executions=10,
                run_timeout_seconds=15.0,
                action_timeout_seconds=3.0,
            ),
            collector_runner=self._mock_collector_runner,
        )

        result = asyncio.run(
            service.continue_run(
                run_id=run_id,
                target=target,
                criticality="HIGH",
                request=ScanRequest(domain=target),
                material_delta=delta,
            )
        )

        self.assertLessEqual(result["iterations"], 1)


if __name__ == "__main__":
    unittest.main()

