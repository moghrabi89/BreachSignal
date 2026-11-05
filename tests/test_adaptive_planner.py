from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from backend.adaptive import (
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
from backend.services.scan_service import run_scan


class PlannerScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-planner-")
        root = Path(self.tmp.name)
        self.db_path = root / "test.db"
        self.audit_path = root / "audit.jsonl"
        self.db = Database(self.db_path, self.audit_path)
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.normalizer = ObservationNormalizer()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _commit_and_hypothesize(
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
        delta = self.graph.material_delta_since_prior_run("example.com", run_id)
        HypothesisEngine(self.db).generate_for_run(
            run_id=run_id,
            target="example.com",
            material_delta=delta,
        )
        return delta

    @staticmethod
    def _ct_outcome(subdomain: str = "api.example.com") -> CollectorOutcome:
        return CollectorOutcome(
            name="Certificate Transparency (crt.sh)",
            layer=2,
            status="ok",
            data_origin="LIVE",
            details={"subdomains": [subdomain], "certificate_rows": 1},
        )

    @staticmethod
    def _dns_gap_outcome() -> CollectorOutcome:
        return CollectorOutcome(
            name=DNS_COLLECTOR,
            layer=1,
            status="ok",
            data_origin="LIVE",
            details={
                "domain": "example.com",
                "mx_status": "PRESENT",
                "mx_records": [{"priority": 10, "exchange": "mail.example.com"}],
                "spf_status": "PRESENT",
                "spf_values": ["v=spf1 -all"],
                "dmarc_status": "NOANSWER",
                "dmarc_values": [],
                "caa_status": "PRESENT",
                "caa_records": [],
                "query_errors": {"mx": None, "spf": None, "dmarc": None, "caa": None},
            },
        )

    def test_scenario_a_new_ct_subdomain_selects_only_surface_and_dns(self) -> None:
        delta = self._commit_and_hypothesize("run-a", [self._ct_outcome()])
        decisions = DeterministicPlanner(self.db).plan_run(
            run_id="run-a",
            target="example.com",
            criticality="HIGH",
            material_delta=delta,
        )

        selected = [row for row in decisions if row["decision"] == "SELECTED"]
        self.assertEqual(
            {row["collector"] for row in selected},
            {SURFACE_COLLECTOR, DNS_COLLECTOR},
        )
        self.assertEqual(
            {row["action"] for row in selected},
            {"SURFACE_RECHECK", "DNS_RECHECK"},
        )
        self.assertTrue(all(row["rule_id"] == "CT_NEW_SUBDOMAIN" for row in selected))
        self.assertFalse(
            any(row["collector"] == URLSCAN_COLLECTOR for row in decisions)
        )

    def test_scenario_b_same_state_lowers_priority_and_emits_saturation_candidate(self) -> None:
        first_delta = self._commit_and_hypothesize(
            "run-b1", [self._dns_gap_outcome()]
        )
        first = DeterministicPlanner(self.db).plan_run(
            run_id="run-b1",
            target="example.com",
            criticality="HIGH",
            material_delta=first_delta,
        )
        first_dns = next(row for row in first if row["action"] == "DNS_RECHECK")
        self.assertEqual(first_dns["decision"], "SELECTED")

        second_delta = self._commit_and_hypothesize(
            "run-b2",
            [self._dns_gap_outcome()],
            previous_run_id="run-b1",
        )
        self.assertFalse(bool(second_delta["is_first_run"]))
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
        second = DeterministicPlanner(self.db).plan_run(
            run_id="run-b2",
            target="example.com",
            criticality="HIGH",
            material_delta=second_delta,
        )
        second_dns = next(row for row in second if row["action"] == "DNS_RECHECK")
        saturation = next(
            row for row in second if row["action"] == "SATURATION_REVIEW"
        )

        self.assertLess(float(second_dns["priority"]), float(first_dns["priority"]))
        self.assertEqual(second_dns["decision"], "SKIPPED")
        self.assertEqual(saturation["decision"], "DEFERRED")
        self.assertEqual(saturation["rule_id"], "REPEATED_NO_YIELD")

    def test_scenario_c_dns_failure_selects_bounded_retry_without_false_absence(self) -> None:
        failure = CollectorOutcome(
            name=DNS_COLLECTOR,
            layer=1,
            status="error",
            data_origin="LIVE",
            details={
                "domain": "example.com",
                "mx_status": "TIMEOUT",
                "mx_records": [],
                "spf_status": "PRESENT",
                "spf_values": ["v=spf1 -all"],
                "dmarc_status": "PRESENT",
                "dmarc_values": ["v=DMARC1; p=reject"],
                "caa_status": "PRESENT",
                "caa_records": [],
                "query_errors": {
                    "mx": "timeout",
                    "spf": None,
                    "dmarc": None,
                    "caa": None,
                },
            },
        )
        delta = self._commit_and_hypothesize("run-c", [failure])
        hypotheses = self.db.list_hypotheses_for_run("run-c")
        self.assertFalse(
            any(row["hypothesis_type"] == "DNS_HYGIENE_GAP" for row in hypotheses)
        )

        decisions = DeterministicPlanner(self.db).plan_run(
            run_id="run-c",
            target="example.com",
            criticality="HIGH",
            material_delta=delta,
        )
        retry = next(row for row in decisions if row["action"] == "BOUNDED_DNS_RETRY")
        self.assertEqual(retry["collector"], DNS_COLLECTOR)
        self.assertEqual(retry["decision"], "SELECTED")
        self.assertIn("TIMEOUT", retry["trigger"])
        self.assertNotIn("absent", retry["reason"].lower())

    def test_scenario_d_policy_block_persists_and_never_executes_collector(self) -> None:
        external = CollectorOutcome(
            name=URLSCAN_COLLECTOR,
            layer=3,
            status="ok",
            data_origin="LIVE",
            findings=[
                {
                    "id": "urlscan-live",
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
        delta = self._commit_and_hypothesize("run-d", [external])

        with mock.patch("backend.collectors.urlscan.collect") as collect_mock:
            decisions = DeterministicPlanner(self.db).plan_run(
                run_id="run-d",
                target="example.com",
                criticality="HIGH",
                material_delta=delta,
            )
            collect_mock.assert_not_called()

        blocked = next(
            row for row in decisions if row["action"] == "EXTERNAL_SCAN_RECHECK"
        )
        self.assertEqual(blocked["decision"], "BLOCKED")
        self.assertEqual(blocked["policy_result"], "BLOCKED")

        persisted = self.db.planner_decisions_for_run("run-d")
        persisted_blocked = next(
            row for row in persisted if row["action_type"] == "EXTERNAL_SCAN_RECHECK"
        )
        self.assertEqual(persisted_blocked["decision"], "BLOCKED")
        trace = json.loads(str(persisted_blocked["output_state_json"]))
        self.assertFalse(trace["collector_executed"])

        restarted = Database(self.db_path, self.audit_path)
        restarted.init()
        readback = DeterministicPlanner(restarted).summaries_for_run("run-d")
        self.assertTrue(any(row["decision"] == "BLOCKED" for row in readback))

    def test_different_evidence_produces_materially_different_plans(self) -> None:
        ct_delta = self._commit_and_hypothesize("run-e-ct", [self._ct_outcome()])
        ct_plan = DeterministicPlanner(self.db).plan_run(
            run_id="run-e-ct",
            target="example.com",
            criticality="HIGH",
            material_delta=ct_delta,
        )

        dns_failure = CollectorOutcome(
            name=DNS_COLLECTOR,
            layer=1,
            status="error",
            data_origin="LIVE",
            details={
                "domain": "example.com",
                "mx_status": "QUERY_FAILED",
                "mx_records": [],
                "spf_status": "PRESENT",
                "spf_values": [],
                "dmarc_status": "PRESENT",
                "dmarc_values": [],
                "caa_status": "PRESENT",
                "caa_records": [],
                "query_errors": {
                    "mx": "network",
                    "spf": None,
                    "dmarc": None,
                    "caa": None,
                },
            },
        )
        dns_delta = self._commit_and_hypothesize("run-e-dns", [dns_failure])
        dns_plan = DeterministicPlanner(self.db).plan_run(
            run_id="run-e-dns",
            target="example.com",
            criticality="HIGH",
            material_delta=dns_delta,
        )

        self.assertNotEqual(
            {(row["action"], row["collector"]) for row in ct_plan},
            {(row["action"], row["collector"]) for row in dns_plan},
        )


class PlannerScanIntegrationTests(unittest.TestCase):
    def test_scan_returns_read_only_planner_decisions_without_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="breachsignal-scan-planner-") as tmp:
            root = Path(tmp)
            db = Database(root / "test.db", root / "audit.jsonl")
            db.init()
            settings = SimpleNamespace(demo_mode=False)
            outcome = PlannerScenarioTests._ct_outcome()

            with mock.patch(
                "backend.services.scan_service.run_collectors",
                new=mock.AsyncMock(return_value=[outcome]),
            ):
                result = asyncio.run(
                    run_scan(
                        db,
                        settings,  # type: ignore[arg-type]
                        ScanRequest(domain="example.com"),
                    )
                )

            decisions = result["planner_decisions"]
            self.assertEqual(
                {row["action"] for row in decisions},
                {"SURFACE_RECHECK", "DNS_RECHECK"},
            )
            self.assertTrue(all(row["decision"] == "SELECTED" for row in decisions))
            persisted = db.planner_decisions_for_run(
                str(db.latest_adaptive_run("example.com")["id"])
            )
            self.assertEqual(len(persisted), 2)
            self.assertTrue(
                all(
                    json.loads(str(row["output_state_json"]))["collector_executed"]
                    is False
                    for row in persisted
                )
            )


if __name__ == "__main__":
    unittest.main()
