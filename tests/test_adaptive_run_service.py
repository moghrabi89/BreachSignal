from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from backend.adaptive import (
    AdaptiveRunLimits,
    AdaptiveRunService,
    EvidenceGraphService,
    ObservationNormalizer,
)
from backend.collectors.base import CollectorOutcome
from backend.collectors.dns_hygiene import NAME as DNS_COLLECTOR
from backend.collectors.surface_osint import NAME as SURFACE_COLLECTOR
from backend.database import Database
from backend.models import ScanRequest


class AdaptiveRunLoopTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-phase5-")
        root = Path(self.tmp.name)
        self.db = Database(root / "test.db", root / "audit.jsonl")
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.normalizer = ObservationNormalizer()
        self.settings = SimpleNamespace(
            scan_timeout_seconds=5.0,
            adaptive_max_planner_iterations=3,
            adaptive_max_collector_executions=4,
            adaptive_max_retries_per_collector=1,
            adaptive_run_timeout_seconds=10.0,
            adaptive_action_timeout_seconds=2.0,
        )
        self.calls: list[tuple[str, str]] = []

    def tearDown(self) -> None:
        self.tmp.cleanup()

    @staticmethod
    def _ct(subdomain: str = "api.example.com") -> CollectorOutcome:
        return CollectorOutcome(
            name="Certificate Transparency (crt.sh)",
            layer=2,
            status="ok",
            data_origin="LIVE",
            details={"subdomains": [subdomain], "certificate_rows": 1},
        )

    @staticmethod
    def _surface(domain: str, technology: str = "nginx") -> CollectorOutcome:
        return CollectorOutcome(
            name=SURFACE_COLLECTOR,
            layer=1,
            status="ok",
            data_origin="LIVE",
            details={
                "domain": domain,
                "dns": {
                    "status": "RESOLVED",
                    "ip_addresses": ["203.0.113.20"],
                },
                "http_security": {
                    "final_url": f"https://{domain}/",
                    "server_banner": technology,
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

    def _seed(
        self,
        run_id: str,
        outcomes: list[CollectorOutcome],
        *,
        previous_run_id: str | None = None,
    ) -> dict[str, object]:
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id=run_id,
            outcomes=outcomes,
            previous_run_id=previous_run_id,
        )
        self.graph.commit(bundle)
        return self.graph.material_delta_since_prior_run("example.com", run_id)

    async def _runner(
        self,
        collector_name: str,
        domain: str,
        settings: object,
        *,
        timeout_seconds: float | None = None,
    ) -> CollectorOutcome:
        del settings, timeout_seconds
        self.calls.append((collector_name, domain))
        if collector_name == SURFACE_COLLECTOR:
            return self._surface(domain, technology="")
        if collector_name == DNS_COLLECTOR:
            return self._dns(domain)
        raise AssertionError(f"unexpected adaptive collector: {collector_name}")

    def _service(self) -> AdaptiveRunService:
        return AdaptiveRunService(
            self.db,
            self.settings,  # type: ignore[arg-type]
            limits=AdaptiveRunLimits(
                max_planner_iterations=3,
                max_collector_executions=4,
                max_retries_per_collector=1,
                run_timeout_seconds=10.0,
                action_timeout_seconds=2.0,
            ),
            collector_runner=self._runner,
        )

    def test_run_one_executes_relevant_actions_then_suppresses_duplicates(self) -> None:
        delta = self._seed("run-1", [self._ct()])
        result = asyncio.run(
            self._service().continue_run(
                run_id="run-1",
                target="example.com",
                criticality="HIGH",
                request=ScanRequest(domain="example.com"),
                material_delta=delta,
            )
        )

        self.assertEqual(
            set(self.calls),
            {
                (SURFACE_COLLECTOR, "api.example.com"),
                (DNS_COLLECTOR, "api.example.com"),
            },
        )
        self.assertEqual(result["collector_executions"], 2)
        self.assertEqual(result["status"], "SATURATED")
        self.assertEqual(result["stop_reason"], "DUPLICATE_OR_RETRY_SATURATION")
        self.assertEqual(result["readback"]["foreign_key_issues"], [])
        persisted = self.db.planner_decisions_for_run("run-1")
        self.assertTrue(
            any(row["candidate_status"] == "EXECUTED_YIELD" for row in persisted)
        )
        self.assertTrue(
            any(row["candidate_status"] == "SKIPPED_DUPLICATE" for row in persisted)
        )

    def test_unchanged_second_run_performs_less_work_and_saturates(self) -> None:
        first_delta = self._seed("run-a", [self._ct()])
        asyncio.run(
            self._service().continue_run(
                run_id="run-a",
                target="example.com",
                criticality="HIGH",
                request=ScanRequest(domain="example.com"),
                material_delta=first_delta,
            )
        )
        first_calls = len(self.calls)

        self.calls.clear()
        second_delta = self._seed(
            "run-b",
            [self._ct()],
            previous_run_id="run-a",
        )
        self.assertFalse(second_delta["is_first_run"])
        self.assertFalse(
            any(
                second_delta[key]
                for key in (
                    "added_entities",
                    "removed_entities",
                    "added_relationships",
                    "removed_relationships",
                    "added_observations",
                    "removed_observations",
                    "changed_observations",
                )
            )
        )
        result = asyncio.run(
            self._service().continue_run(
                run_id="run-b",
                target="example.com",
                criticality="HIGH",
                request=ScanRequest(domain="example.com"),
                material_delta=second_delta,
            )
        )

        self.assertGreater(first_calls, 0)
        self.assertEqual(self.calls, [])
        self.assertEqual(result["collector_executions"], 0)
        self.assertEqual(result["status"], "SATURATED")
        self.assertEqual(result["stop_reason"], "NO_MATERIAL_DELTA")

    def test_new_technology_reactivates_only_relevant_branch(self) -> None:
        prior = self._seed("run-prior", [self._ct()])
        asyncio.run(
            self._service().continue_run(
                run_id="run-prior",
                target="example.com",
                criticality="HIGH",
                request=ScanRequest(domain="example.com"),
                material_delta=prior,
            )
        )
        self.calls.clear()

        delta = self._seed(
            "run-new",
            [self._ct(), self._surface("example.com", "caddy")],
            previous_run_id="run-prior",
        )
        result = asyncio.run(
            self._service().continue_run(
                run_id="run-new",
                target="example.com",
                criticality="HIGH",
                request=ScanRequest(domain="example.com"),
                material_delta=delta,
            )
        )

        self.assertEqual(self.calls, [(SURFACE_COLLECTOR, "example.com")])
        self.assertTrue(
            any(
                row["type"] == "TECHNOLOGY_EXPOSURE_REQUIRES_CONTEXT"
                and row["entity"] == "caddy"
                for row in result["hypotheses"]
            )
        )
        executed = result["selected_actions"]
        self.assertEqual({row["collector"] for row in executed}, {SURFACE_COLLECTOR})

    def test_cancellation_stops_before_collector_execution(self) -> None:
        delta = self._seed("run-cancel", [self._ct()])
        result = asyncio.run(
            self._service().continue_run(
                run_id="run-cancel",
                target="example.com",
                criticality="HIGH",
                request=ScanRequest(domain="example.com"),
                material_delta=delta,
                is_cancelled=lambda: True,
            )
        )
        self.assertEqual(self.calls, [])
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["stop_reason"], "CANCELLED")


if __name__ == "__main__":
    unittest.main()
