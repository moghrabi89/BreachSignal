from __future__ import annotations

import asyncio
import json
import unittest

from backend.adaptive import (
    AdaptiveRunLimits,
    AdaptiveRunService,
    DeterministicPlanner,
    EvidenceGraphService,
    HypothesisEngine,
    ObservationNormalizer,
)
from backend.collectors.base import CollectorOutcome
from backend.collectors.dns_hygiene import NAME as DNS_COLLECTOR
from backend.collectors.surface_osint import NAME as SURFACE_COLLECTOR
from backend.collectors.urlscan import NAME as URLSCAN_COLLECTOR
from backend.database import Database
from backend.models import ScanRequest
from tests.support import TestServer


class AdaptiveApiTests(unittest.TestCase):
    @staticmethod
    def _ct_outcome(
        subdomain: str = "api.example.com",
        *,
        secret_marker: str = "",
    ) -> CollectorOutcome:
        details: dict[str, object] = {
            "subdomains": [subdomain],
            "certificate_rows": 1,
        }
        if secret_marker:
            details["api_token"] = secret_marker
        return CollectorOutcome(
            name="Certificate Transparency (crt.sh)",
            layer=2,
            status="ok",
            data_origin="LIVE",
            details=details,
        )

    @staticmethod
    def _seed_ct(
        db: Database,
        run_id: str,
        *,
        subdomain: str = "api.example.com",
        previous_run_id: str | None = None,
        secret_marker: str = "",
        actor: str = "phase6-test",
    ) -> dict[str, object]:
        normalizer = ObservationNormalizer()
        graph = EvidenceGraphService(db)
        bundle = normalizer.normalize_outcomes(
            target="example.com",
            run_id=run_id,
            outcomes=[
                AdaptiveApiTests._ct_outcome(
                    subdomain,
                    secret_marker=secret_marker,
                )
            ],
            previous_run_id=previous_run_id,
        )
        graph.commit(bundle)
        delta = graph.material_delta_since_prior_run("example.com", run_id)
        HypothesisEngine(db, actor=actor).generate_for_run(
            run_id=run_id,
            target="example.com",
            material_delta=delta,
        )
        DeterministicPlanner(db, actor=actor).plan_run(
            run_id=run_id,
            target="example.com",
            criticality="HIGH",
            material_delta=delta,
        )
        return delta

    def test_adaptive_read_api_requires_auth_and_allows_viewer(self) -> None:
        with TestServer(seed_demo_data=False) as server:
            db = server.app.state.db
            self._seed_ct(db, "run-api-auth")

            unauthenticated = server.request("/api/adaptive/runs", key=None)
            self.assertEqual(unauthenticated.status, 401)

            created = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "adaptive-viewer", "role": "viewer"},
            )
            self.assertEqual(created.status, 201, created.text)
            viewer_key = created.json()["api_key"]

            runs = server.request("/api/adaptive/runs", key=viewer_key)
            self.assertEqual(runs.status, 200, runs.text)
            self.assertEqual(runs.json()["total"], 1)

            detail = server.request(
                "/api/adaptive/runs/run-api-auth",
                key=viewer_key,
            )
            self.assertEqual(detail.status, 200, detail.text)
            self.assertTrue(detail.json()["integrity_ok"])

    def test_adaptive_api_paginates_validates_and_returns_all_read_models(self) -> None:
        with TestServer(seed_demo_data=False) as server:
            db = server.app.state.db
            self._seed_ct(db, "run-api-1", subdomain="api.example.com")
            self._seed_ct(
                db,
                "run-api-2",
                subdomain="edge.example.com",
                previous_run_id="run-api-1",
            )

            first_page = server.request("/api/adaptive/runs?limit=1&offset=0")
            self.assertEqual(first_page.status, 200, first_page.text)
            self.assertEqual(first_page.json()["total"], 2)
            self.assertEqual(len(first_page.json()["items"]), 1)

            second_page = server.request("/api/adaptive/runs?limit=1&offset=1")
            self.assertEqual(second_page.status, 200, second_page.text)
            self.assertEqual(len(second_page.json()["items"]), 1)
            self.assertNotEqual(
                first_page.json()["items"][0]["id"],
                second_page.json()["items"][0]["id"],
            )

            filtered = server.request(
                "/api/adaptive/runs?target=example.com&status=COMPLETED"
            )
            self.assertEqual(filtered.status, 200, filtered.text)
            self.assertEqual(filtered.json()["total"], 2)

            self.assertEqual(
                server.request("/api/adaptive/runs?limit=201").status,
                422,
            )
            self.assertEqual(
                server.request("/api/adaptive/runs?status=UNKNOWN").status,
                422,
            )
            self.assertEqual(
                server.request("/api/adaptive/runs?target=not-a-domain").status,
                422,
            )
            self.assertEqual(
                server.request("/api/adaptive/runs/missing-run").status,
                404,
            )

            observations = server.request(
                "/api/adaptive/runs/run-api-1/observations?limit=1"
            )
            self.assertEqual(observations.status, 200, observations.text)
            self.assertGreater(observations.json()["total"], 0)

            hypotheses = server.request(
                "/api/adaptive/runs/run-api-1/hypotheses"
            )
            self.assertEqual(hypotheses.status, 200, hypotheses.text)
            self.assertGreater(hypotheses.json()["total"], 0)

            decisions = server.request(
                "/api/adaptive/runs/run-api-1/decisions"
            )
            self.assertEqual(decisions.status, 200, decisions.text)
            self.assertGreater(decisions.json()["total"], 0)

            entities = db.adaptive_entities_for_target(
                "example.com",
                "run-api-1",
            )
            entity_id = next(
                str(item["id"])
                for item in entities
                if item["natural_key"] == "api.example.com"
            )
            entity = server.request(f"/api/adaptive/entities/{entity_id}")
            self.assertEqual(entity.status, 200, entity.text)
            self.assertEqual(
                entity.json()["entity"]["natural_key"],
                "api.example.com",
            )
            self.assertGreaterEqual(entity.json()["relationships_total"], 1)

    def test_observation_api_redacts_raw_collector_payloads_and_secrets(self) -> None:
        marker = "super-secret-phase6-token"
        with TestServer(seed_demo_data=False) as server:
            db = server.app.state.db
            self._seed_ct(
                db,
                "run-redaction",
                secret_marker=marker,
            )
            response = server.request(
                "/api/adaptive/runs/run-redaction/observations?limit=200"
            )
            self.assertEqual(response.status, 200, response.text)
            serialized = json.dumps(response.json(), sort_keys=True)
            self.assertNotIn(marker, serialized)
            raw = next(
                item
                for item in response.json()["items"]
                if item["observation_type"] == "COLLECTOR_RAW"
            )
            self.assertTrue(raw["value"]["redacted"])

    def test_adaptive_state_is_readable_after_database_restart(self) -> None:
        with TestServer(seed_demo_data=False) as server:
            db = server.app.state.db
            self._seed_ct(db, "run-restart")

            restarted = Database(
                server.settings.db_path,
                server.settings.audit_log_path,
            )
            restarted.init()
            persisted = restarted.get_adaptive_run("run-restart")
            self.assertIsNotNone(persisted)
            observations, observation_total = restarted.adaptive_observations_page(
                "run-restart",
                limit=200,
            )
            decisions, decision_total = restarted.adaptive_decisions_page(
                "run-restart",
                limit=200,
            )
            self.assertEqual(len(observations), observation_total)
            self.assertGreater(observation_total, 0)
            self.assertEqual(len(decisions), decision_total)
            self.assertGreater(decision_total, 0)
            self.assertEqual(restarted.verify_audit_chain()["valid"], True)


class AdaptiveAuditProvenanceTests(unittest.TestCase):
    @staticmethod
    def _surface(domain: str) -> CollectorOutcome:
        return CollectorOutcome(
            name=SURFACE_COLLECTOR,
            layer=1,
            status="ok",
            data_origin="LIVE",
            details={
                "domain": domain,
                "dns": {
                    "status": "RESOLVED",
                    "ip_addresses": ["203.0.113.44"],
                },
                "http_security": {
                    "final_url": f"https://{domain}/",
                    "server_banner": "",
                },
                "ssl_tls": {"status": "NO_TLS"},
            },
        )

    @staticmethod
    def _dns(domain: str) -> CollectorOutcome:
        return CollectorOutcome(
            name=DNS_COLLECTOR,
            layer=1,
            status="ok",
            data_origin="LIVE",
            details={
                "domain": domain,
                "mx_status": "PRESENT",
                "mx_records": [{"priority": 10, "exchange": f"mail.{domain}"}],
                "spf_status": "PRESENT",
                "spf_values": ["v=spf1 -all"],
                "dmarc_status": "PRESENT",
                "dmarc_values": ["v=DMARC1; p=reject"],
                "caa_status": "PRESENT",
                "caa_records": [],
                "query_errors": {
                    "mx": None,
                    "spf": None,
                    "dmarc": None,
                    "caa": None,
                },
            },
        )

    @staticmethod
    async def _runner(
        collector_name: str,
        domain: str,
        settings: object,
        *,
        timeout_seconds: float | None = None,
    ) -> CollectorOutcome:
        del settings, timeout_seconds
        if collector_name == SURFACE_COLLECTOR:
            return AdaptiveAuditProvenanceTests._surface(domain)
        if collector_name == DNS_COLLECTOR:
            return AdaptiveAuditProvenanceTests._dns(domain)
        raise AssertionError(f"unexpected adaptive collector: {collector_name}")

    @staticmethod
    def _seed(
        db: Database,
        run_id: str,
        outcomes: list[CollectorOutcome],
    ) -> dict[str, object]:
        graph = EvidenceGraphService(db)
        bundle = ObservationNormalizer().normalize_outcomes(
            target="example.com",
            run_id=run_id,
            outcomes=outcomes,
        )
        graph.commit(bundle)
        return graph.material_delta_since_prior_run("example.com", run_id)

    def test_required_adaptive_audit_events_are_persisted_with_actor(self) -> None:
        with TestServer(seed_demo_data=False) as server:
            db = server.app.state.db
            actor = "phase6-audit-test"
            limits = AdaptiveRunLimits(
                max_planner_iterations=3,
                max_collector_executions=4,
                max_retries_per_collector=1,
                run_timeout_seconds=10.0,
                action_timeout_seconds=2.0,
            )

            saturated_delta = self._seed(
                db,
                "run-audit-saturated",
                [AdaptiveApiTests._ct_outcome()],
            )
            saturated = AdaptiveRunService(
                db,
                server.settings,
                limits=limits,
                collector_runner=self._runner,
                actor=actor,
            )
            saturated_result = asyncio.run(
                saturated.continue_run(
                    run_id="run-audit-saturated",
                    target="example.com",
                    criticality="HIGH",
                    request=ScanRequest(domain="example.com"),
                    material_delta=saturated_delta,
                )
            )
            self.assertEqual(saturated_result["status"], "SATURATED")

            completed_delta = self._seed(
                db,
                "run-audit-completed",
                [
                    CollectorOutcome(
                        name="Passive Baseline",
                        layer=1,
                        status="ok",
                        data_origin="LIVE",
                        details={},
                    )
                ],
            )
            completed = AdaptiveRunService(
                db,
                server.settings,
                limits=limits,
                collector_runner=self._runner,
                actor=actor,
            )
            completed_result = asyncio.run(
                completed.continue_run(
                    run_id="run-audit-completed",
                    target="example.com",
                    criticality="HIGH",
                    request=ScanRequest(domain="example.com"),
                    material_delta=completed_delta,
                )
            )
            self.assertEqual(completed_result["status"], "COMPLETED")

            failed_delta = self._seed(
                db,
                "run-audit-failed",
                [AdaptiveApiTests._ct_outcome("cancel.example.com")],
            )
            failed = AdaptiveRunService(
                db,
                server.settings,
                limits=limits,
                collector_runner=self._runner,
                actor=actor,
            )
            failed_result = asyncio.run(
                failed.continue_run(
                    run_id="run-audit-failed",
                    target="example.com",
                    criticality="HIGH",
                    request=ScanRequest(domain="example.com"),
                    material_delta=failed_delta,
                    is_cancelled=lambda: True,
                )
            )
            self.assertEqual(failed_result["status"], "FAILED")

            external = CollectorOutcome(
                name=URLSCAN_COLLECTOR,
                layer=3,
                status="ok",
                data_origin="LIVE",
                findings=[
                    {
                        "id": "urlscan-phase6",
                        "title": "External scan completed",
                        "timestamp": "2026-11-05T00:00:00Z",
                        "confidence": 0.8,
                        "data_origin": "LIVE",
                    }
                ],
                details={
                    "page_url": "https://example.com/",
                    "server": "nginx",
                    "ips": ["203.0.113.10"],
                },
            )
            blocked_delta = self._seed(
                db,
                "run-audit-policy",
                [external],
            )
            HypothesisEngine(db, actor=actor).generate_for_run(
                run_id="run-audit-policy",
                target="example.com",
                material_delta=blocked_delta,
            )
            DeterministicPlanner(db, actor=actor).plan_run(
                run_id="run-audit-policy",
                target="example.com",
                criticality="HIGH",
                material_delta=blocked_delta,
            )

            audit_rows, _ = db.list_audit(limit=500)
            adaptive_rows = [
                row
                for row in audit_rows
                if row["analyst_id"] == actor
            ]
            event_types = {str(row["event_type"]) for row in adaptive_rows}
            self.assertTrue(
                {
                    "ADAPTIVE_RUN_STARTED",
                    "PLANNER_DECISION",
                    "POLICY_BLOCK",
                    "HYPOTHESIS_STATE_CHANGED",
                    "ADAPTIVE_RUN_SATURATED",
                    "ADAPTIVE_RUN_COMPLETED",
                    "ADAPTIVE_RUN_FAILED",
                }.issubset(event_types)
            )
            self.assertTrue(
                all(row["analyst_id"] == actor for row in adaptive_rows)
            )
            self.assertTrue(db.verify_audit_chain()["valid"])


if __name__ == "__main__":
    unittest.main()
