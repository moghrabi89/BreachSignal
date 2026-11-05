from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from backend.adaptive import (
    EvidenceGraphService,
    HypothesisEngine,
    HypothesisTransitionError,
    HypothesisType,
    ObservationNormalizer,
)
from backend.collectors.base import CollectorOutcome
from backend.database import Database
from backend.models import ScanRequest
from backend.services.scan_service import run_scan


class HypothesisEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-hypothesis-")
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "test.db"
        self.audit_path = self.root / "audit.jsonl"
        self.db = Database(self.db_path, self.audit_path)
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.normalizer = ObservationNormalizer()
        self.engine = HypothesisEngine(self.db)
        self.run_id = "run-hypothesis"
        self._seed_live_evidence(self.run_id)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _seed_live_evidence(self, run_id: str, previous_run_id: str | None = None) -> None:
        outcomes = [
            CollectorOutcome(
                name="Certificate Transparency (crt.sh)",
                layer=2,
                status="ok",
                data_origin="LIVE",
                findings=[
                    {
                        "id": f"ct-finding-{run_id}",
                        "title": "CT inventory",
                        "timestamp": "2026-11-05T00:00:00Z",
                        "confidence": 0.95,
                        "data_origin": "LIVE",
                    }
                ],
                details={
                    "subdomains": ["api.example.com"],
                    "certificate_rows": 1,
                },
            ),
            CollectorOutcome(
                name="DNS Hygiene (MX / SPF / DMARC / CAA)",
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
                    "caa_records": [
                        {"flag": 0, "tag": "issue", "value": "letsencrypt.org"}
                    ],
                    "query_errors": {
                        "mx": None,
                        "spf": None,
                        "dmarc": None,
                        "caa": None,
                    },
                },
            ),
        ]
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id=run_id,
            outcomes=outcomes,
            previous_run_id=previous_run_id,
        )
        self.graph.commit(bundle)

    def _evidence(self) -> list[dict[str, Any]]:
        return self.db.adaptive_evidence_for_run(self.run_id)

    def _ct_domain_evidence(self) -> str:
        row = next(
            item
            for item in self._evidence()
            if item["observation_type"] == "CT_DOMAIN"
        )
        return str(row["id"])

    def _ct_raw_evidence(self) -> str:
        row = next(
            item
            for item in self._evidence()
            if item["observation_type"] == "COLLECTOR_RAW"
            and str(item["collector"]).startswith("Certificate Transparency")
        )
        return str(row["id"])

    def _dns_evidence(self) -> str:
        row = next(
            item
            for item in self._evidence()
            if item["observation_type"] == "DNS_DMARC"
        )
        return str(row["id"])

    def _new_hypothesis(self) -> dict[str, Any]:
        return self.engine.create_hypothesis(
            run_id=self.run_id,
            target="example.com",
            hypothesis_type=HypothesisType.NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW,
            natural_key="api.example.com",
            statement="api.example.com requires review.",
        )

    def test_support_contradiction_and_duplicate_evidence_are_deterministic(self) -> None:
        hypothesis = self._new_hypothesis()
        hypothesis_id = str(hypothesis["id"])
        evidence_id = self._ct_domain_evidence()

        supported = self.engine.support_hypothesis(hypothesis_id, evidence_id)
        duplicate = self.engine.support_hypothesis(hypothesis_id, evidence_id)
        contradicted = self.engine.contradict_hypothesis(
            hypothesis_id,
            self._ct_raw_evidence(),
        )

        self.assertEqual(supported["state"], "SUPPORTED")
        self.assertAlmostEqual(float(supported["confidence"]), 0.62)
        self.assertEqual(duplicate["supporting_evidence_count"], 1)
        self.assertAlmostEqual(float(duplicate["confidence"]), 0.62)
        self.assertEqual(contradicted["state"], "CONTRADICTED")
        self.assertEqual(contradicted["supporting_evidence_count"], 1)
        self.assertEqual(contradicted["contradicting_evidence_count"], 1)
        self.assertAlmostEqual(float(contradicted["confidence"]), 0.42)

    def test_confirmation_requires_prior_distinct_live_or_manual_evidence(self) -> None:
        hypothesis = self._new_hypothesis()
        hypothesis_id = str(hypothesis["id"])
        support_id = self._ct_domain_evidence()

        with self.assertRaises(HypothesisTransitionError):
            self.engine.confirm_hypothesis(hypothesis_id, self._ct_raw_evidence())

        self.engine.support_hypothesis(hypothesis_id, support_id)

        with self.assertRaises(HypothesisTransitionError):
            self.engine.confirm_hypothesis(hypothesis_id, support_id)

        confirmed = self.engine.confirm_hypothesis(
            hypothesis_id,
            self._ct_raw_evidence(),
        )
        self.assertEqual(confirmed["state"], "CONFIRMED")
        self.assertEqual(confirmed["supporting_evidence_count"], 2)
        self.assertAlmostEqual(float(confirmed["confidence"]), 0.87)

    def test_rejected_hypothesis_requires_new_material_evidence_to_reopen(self) -> None:
        hypothesis = self._new_hypothesis()
        hypothesis_id = str(hypothesis["id"])
        self.engine.support_hypothesis(hypothesis_id, self._ct_domain_evidence())
        rejected = self.engine.reject_hypothesis(
            hypothesis_id,
            self._ct_raw_evidence(),
        )
        self.assertEqual(rejected["state"], "REJECTED")

        with self.assertRaises(HypothesisTransitionError):
            self.engine.support_hypothesis(hypothesis_id, self._dns_evidence())

        reopened = self.engine.support_hypothesis(
            hypothesis_id,
            self._dns_evidence(),
            material_new_evidence=True,
        )
        self.assertEqual(reopened["state"], "SUPPORTED")
        self.assertEqual(reopened["supporting_evidence_count"], 2)
        self.assertEqual(reopened["contradicting_evidence_count"], 1)

    def test_saturated_hypothesis_requires_new_material_evidence_to_reopen(self) -> None:
        hypothesis = self._new_hypothesis()
        hypothesis_id = str(hypothesis["id"])
        self.engine.support_hypothesis(hypothesis_id, self._ct_domain_evidence())
        saturated = self.engine.saturate_hypothesis(
            hypothesis_id,
            self._ct_raw_evidence(),
        )
        self.assertEqual(saturated["state"], "SATURATED")

        with self.assertRaises(HypothesisTransitionError):
            self.engine.weaken_hypothesis(hypothesis_id, self._dns_evidence())

        reopened = self.engine.weaken_hypothesis(
            hypothesis_id,
            self._dns_evidence(),
            material_new_evidence=True,
        )
        self.assertEqual(reopened["state"], "WEAKENED")

    def test_hypothesis_state_reconstructs_after_database_restart(self) -> None:
        hypothesis = self._new_hypothesis()
        self.engine.support_hypothesis(
            str(hypothesis["id"]),
            self._ct_domain_evidence(),
        )

        restarted = Database(self.db_path, self.audit_path)
        restarted.init()
        summaries = HypothesisEngine(restarted).summaries_for_run(self.run_id)

        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["state"], "SUPPORTED")
        self.assertEqual(summaries[0]["supporting_evidence_count"], 1)
        self.assertIn("Confidence:", summaries[0]["rationale"])

    def test_rule_generation_is_limited_to_supported_live_evidence(self) -> None:
        delta = self.graph.material_delta_since_prior_run("example.com", self.run_id)
        summaries = self.engine.generate_for_run(
            run_id=self.run_id,
            target="example.com",
            material_delta=delta,
        )
        types = {item["type"] for item in summaries}

        self.assertIn("NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW", types)
        self.assertIn("DNS_HYGIENE_GAP", types)
        self.assertTrue(all(item["state"] == "SUPPORTED" for item in summaries))
        self.assertTrue(all(float(item["confidence"]) < 0.99 for item in summaries))


class HypothesisRuleIntegrationTests(unittest.TestCase):
    def test_surface_and_external_scan_rules_generate_supported_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory(prefix="breachsignal-hypothesis-rules-") as tmp:
            root = Path(tmp)
            db = Database(root / "test.db", root / "audit.jsonl")
            db.init()
            graph = EvidenceGraphService(db)
            normalizer = ObservationNormalizer()

            outcomes = [
                CollectorOutcome(
                    name="Live Surface OSINT (DNS / TLS / HTTP)",
                    layer=1,
                    status="ok",
                    data_origin="LIVE",
                    details={
                        "domain": "example.com",
                        "dns": {
                            "status": "RESOLVED",
                            "ip_addresses": ["203.0.113.10"],
                            "primary_ip": "203.0.113.10",
                        },
                        "ssl_tls": {"status": "TLS_HANDSHAKE_FAILED"},
                        "http_security": {
                            "http_status": 200,
                            "final_url": "https://example.com/",
                            "server_banner": "nginx",
                        },
                    },
                ),
                CollectorOutcome(
                    name="urlscan.io (opt-in external active scan)",
                    layer=3,
                    status="ok",
                    data_origin="LIVE",
                    findings=[
                        {
                            "id": "urlscan-finding",
                            "title": "urlscan completed",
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
                ),
            ]
            bundle = normalizer.normalize_outcomes(
                target="example.com",
                run_id="run-rules",
                outcomes=outcomes,
            )
            graph.commit(bundle)
            delta = graph.material_delta_since_prior_run("example.com", "run-rules")
            summaries = HypothesisEngine(db).generate_for_run(
                run_id="run-rules",
                target="example.com",
                material_delta=delta,
            )
            types = {item["type"] for item in summaries}
            self.assertIn("TECHNOLOGY_EXPOSURE_REQUIRES_CONTEXT", types)
            self.assertIn("EXTERNAL_SCAN_SIGNAL_REQUIRES_CORRELATION", types)

    def test_simulated_findings_do_not_generate_automatic_hypotheses(self) -> None:
        with tempfile.TemporaryDirectory(prefix="breachsignal-hypothesis-sim-") as tmp:
            root = Path(tmp)
            db = Database(root / "test.db", root / "audit.jsonl")
            db.init()
            graph = EvidenceGraphService(db)
            bundle = ObservationNormalizer().normalize_outcomes(
                target="example.com",
                run_id="run-simulated",
                outcomes=[
                    CollectorOutcome(
                        name="Code & Paste Recon (simulated)",
                        layer=3,
                        status="simulated",
                        data_origin="SIMULATED",
                        findings=[
                            {
                                "id": "simulated-finding",
                                "title": "[DEMO] simulated result",
                                "timestamp": "2026-11-05T00:00:00Z",
                                "confidence": 0.5,
                                "data_origin": "SIMULATED",
                            }
                        ],
                    )
                ],
            )
            graph.commit(bundle)
            summaries = HypothesisEngine(db).generate_for_run(
                run_id="run-simulated",
                target="example.com",
                material_delta=graph.material_delta_since_prior_run(
                    "example.com", "run-simulated"
                ),
            )
            self.assertEqual(summaries, [])

    def test_surface_delta_generates_retest_hypothesis_on_later_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="breachsignal-hypothesis-delta-") as tmp:
            root = Path(tmp)
            db = Database(root / "test.db", root / "audit.jsonl")
            db.init()
            graph = EvidenceGraphService(db)
            normalizer = ObservationNormalizer()

            def surface(ip: str) -> CollectorOutcome:
                return CollectorOutcome(
                    name="Live Surface OSINT (DNS / TLS / HTTP)",
                    layer=1,
                    status="ok",
                    data_origin="LIVE",
                    details={
                        "domain": "example.com",
                        "dns": {
                            "status": "RESOLVED",
                            "ip_addresses": [ip],
                            "primary_ip": ip,
                        },
                        "ssl_tls": {"status": "TLS_HANDSHAKE_FAILED"},
                        "http_security": {
                            "http_status": 200,
                            "final_url": "https://example.com/",
                        },
                    },
                )

            first = normalizer.normalize_outcomes(
                target="example.com",
                run_id="run-surface-1",
                outcomes=[surface("203.0.113.10")],
            )
            graph.commit(first)
            second = normalizer.normalize_outcomes(
                target="example.com",
                run_id="run-surface-2",
                outcomes=[surface("203.0.113.11")],
                previous_run_id="run-surface-1",
            )
            graph.commit(second)
            delta = graph.material_delta_since_prior_run(
                "example.com", "run-surface-2"
            )
            summaries = HypothesisEngine(db).generate_for_run(
                run_id="run-surface-2",
                target="example.com",
                material_delta=delta,
            )
            self.assertTrue(
                any(
                    item["type"] == "SURFACE_CHANGE_REQUIRES_RETEST"
                    for item in summaries
                )
            )


class ScanHypothesisIntegrationTests(unittest.TestCase):
    def test_scan_returns_compact_read_only_hypothesis_summaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="breachsignal-scan-hypothesis-") as tmp:
            root = Path(tmp)
            db = Database(root / "test.db", root / "audit.jsonl")
            db.init()
            settings = SimpleNamespace(demo_mode=False)
            outcome = CollectorOutcome(
                name="Certificate Transparency (crt.sh)",
                layer=2,
                status="ok",
                data_origin="LIVE",
                details={
                    "subdomains": ["api.example.com"],
                    "certificate_rows": 1,
                },
            )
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

            hypotheses = result["adaptive_hypotheses"]
            self.assertEqual(len(hypotheses), 1)
            self.assertEqual(
                hypotheses[0]["type"],
                "NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW",
            )
            self.assertEqual(hypotheses[0]["state"], "SUPPORTED")
            self.assertEqual(hypotheses[0]["supporting_evidence_count"], 1)

            # Phase 4 adds read-only planner decisions to the existing scan
            # response, but selected actions are not executed until Phase 5.
            decisions = result["planner_decisions"]
            self.assertEqual(
                {row["action"] for row in decisions},
                {"SURFACE_RECHECK", "DNS_RECHECK"},
            )
            self.assertTrue(all(row["decision"] == "SELECTED" for row in decisions))


if __name__ == "__main__":
    unittest.main()
