from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from unittest import mock

from backend.adaptive import EvidenceGraphService, ObservationNormalizer, stable_adaptive_id
from backend.collectors.base import CollectorOutcome
from backend.database import Database
from backend.models import ScanRequest
from backend.services.scan_service import run_scan


class ObservationNormalizerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.normalizer = ObservationNormalizer()

    def test_ct_subdomains_are_stable_and_deduplicated(self) -> None:
        outcome = CollectorOutcome(
            name="Certificate Transparency (crt.sh)",
            layer=2,
            status="ok",
            data_origin="LIVE",
            details={
                "subdomains": ["api.example.com", "api.example.com", "www.example.com"],
                "certificate_rows": 3,
            },
        )
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-ct",
            outcomes=[outcome],
        )
        domains = [
            entity for entity in bundle.entities if entity["entity_type"] == "DOMAIN"
        ]
        self.assertEqual(
            {entity["natural_key"] for entity in domains},
            {"example.com", "api.example.com", "www.example.com"},
        )
        ct_relationships = [
            rel for rel in bundle.relationships if rel["relationship_type"] == "CT_DISCLOSES"
        ]
        self.assertEqual(len(ct_relationships), 2)

        repeated = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-ct",
            outcomes=[outcome],
        )
        self.assertEqual(
            [entity["id"] for entity in bundle.entities],
            [entity["id"] for entity in repeated.entities],
        )
        self.assertEqual(
            [rel["id"] for rel in bundle.relationships],
            [rel["id"] for rel in repeated.relationships],
        )

    def test_dns_failures_never_create_false_absence_or_mx_graph_edges(self) -> None:
        outcome = CollectorOutcome(
            name="DNS Hygiene (MX / SPF / DMARC / CAA)",
            layer=1,
            status="error",
            data_origin="LIVE",
            details={
                "domain": "example.com",
                "mx_status": "TIMEOUT",
                "mx_records": [],
                "spf_status": "QUERY_FAILED",
                "spf_values": [],
                "dmarc_status": "MALFORMED_RESPONSE",
                "dmarc_values": [],
                "caa_status": "TIMEOUT",
                "caa_records": [],
                "query_errors": {
                    "mx": "timeout",
                    "spf": "network",
                    "dmarc": "bad json",
                    "caa": "timeout",
                },
            },
        )
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-dns-failure",
            outcomes=[outcome],
        )
        self.assertFalse(
            any(rel["relationship_type"] == "MAIL_EXCHANGER" for rel in bundle.relationships)
        )
        dns_observations = [
            obs for obs in bundle.observations if obs["observation_type"].startswith("DNS_")
        ]
        self.assertEqual(
            {obs["value"]["state"] for obs in dns_observations},
            {"TIMEOUT", "QUERY_FAILED", "MALFORMED_RESPONSE"},
        )
        failure_evidence = [
            item for item in bundle.evidence_links if item["evidence_type"] == "QUERY_FAILURE"
        ]
        self.assertEqual(len(failure_evidence), 4)

    def test_live_and_simulated_provenance_survive_normalization(self) -> None:
        live = CollectorOutcome(
            name="GitHub Code Search (live)",
            layer=3,
            status="ok",
            data_origin="LIVE",
            findings=[
                {
                    "id": "finding-live",
                    "title": "Live result",
                    "timestamp": "2026-11-05T00:00:00Z",
                    "confidence": 0.5,
                    "data_origin": "LIVE",
                }
            ],
            details={"items_count": 1},
        )
        simulated = CollectorOutcome(
            name="Code & Paste Recon (simulated)",
            layer=3,
            status="simulated",
            data_origin="SIMULATED",
            findings=[
                {
                    "id": "finding-sim",
                    "title": "[DEMO] result",
                    "timestamp": "2026-11-05T00:00:00Z",
                    "confidence": 0.4,
                    "data_origin": "SIMULATED",
                }
            ],
        )
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-provenance",
            outcomes=[live, simulated],
        )
        finding_observations = [
            obs for obs in bundle.observations if obs["observation_type"] == "FINDING"
        ]
        origins = {obs["provenance"]["data_origin"] for obs in finding_observations}
        self.assertEqual(origins, {"LIVE", "SIMULATED"})

    def test_manual_stealer_uses_only_sanitized_record(self) -> None:
        record = {
            "id": "stealer-1",
            "timestamp": "2026-11-05T00:00:00Z",
            "target_domain": "example.com",
            "username": "person@example.com",
            "password_masked": "********",
            "observed_url": "https://example.com/login",
            "compromised_service_url": "https://example.com/login",
            "data_origin": "MANUAL",
            "confidence": 0.75,
        }
        bundle = self.normalizer.normalize_manual_stealers(
            target="example.com",
            run_id="run-manual",
            records=[record],
            source="unit-test",
        )
        encoded = json.dumps(
            [obs["value"] for obs in bundle.observations],
            ensure_ascii=False,
        )
        self.assertIn("********", encoded)
        self.assertNotIn("plaintext-secret", encoded)
        self.assertTrue(
            any(
                rel["relationship_type"] == "REFERENCES_ENDPOINT"
                for rel in bundle.relationships
            )
        )


class EvidenceGraphTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-graph-")
        root = Path(self.tmp.name)
        self.db = Database(root / "test.db", root / "audit.jsonl")
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.normalizer = ObservationNormalizer()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _ct_outcome(self, subdomains: list[str]) -> CollectorOutcome:
        return CollectorOutcome(
            name="Certificate Transparency (crt.sh)",
            layer=2,
            status="ok",
            data_origin="LIVE",
            details={"subdomains": subdomains, "certificate_rows": len(subdomains)},
        )

    def test_graph_readback_matches_committed_state(self) -> None:
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-graph",
            outcomes=[self._ct_outcome(["api.example.com"])],
        )
        readback = self.graph.commit(bundle)
        self.assertEqual(readback["counts"]["entities"], len(bundle.entities))
        self.assertEqual(
            readback["counts"]["relationships"], len(bundle.relationships)
        )
        self.assertEqual(
            readback["counts"]["observations"], len(bundle.observations)
        )
        self.assertEqual(readback["foreign_key_issues"], [])

        root = next(
            item
            for item in bundle.entities
            if item["entity_type"] == "DOMAIN"
            and item["natural_key"] == "example.com"
        )
        self.assertEqual(
            len(self.graph.relationships_for_entity(root["id"])),
            1,
        )
        self.assertEqual(
            len(self.graph.observations_for_run("run-graph")),
            len(bundle.observations),
        )

    def test_material_delta_ignores_equivalent_evidence_and_detects_new_subdomain(self) -> None:
        first = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-1",
            outcomes=[self._ct_outcome(["api.example.com"])],
        )
        self.graph.commit(first)

        second = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-2",
            outcomes=[self._ct_outcome(["api.example.com"])],
            previous_run_id="run-1",
        )
        self.graph.commit(second)
        unchanged = self.graph.material_delta_since_prior_run("example.com", "run-2")
        self.assertEqual(unchanged["added_entities"], [])
        self.assertEqual(unchanged["added_relationships"], [])
        self.assertEqual(unchanged["added_observations"], [])
        self.assertEqual(unchanged["changed_observations"], [])

        third = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-3",
            outcomes=[self._ct_outcome(["api.example.com", "new.example.com"])],
            previous_run_id="run-2",
        )
        self.graph.commit(third)
        delta = self.graph.material_delta_since_prior_run("example.com", "run-3")
        self.assertIn("DOMAIN:new.example.com", delta["added_entities"])
        self.assertTrue(
            any("CT_DISCLOSES" in item for item in delta["added_relationships"])
        )
        self.assertTrue(
            any("ct-domain:new.example.com" in item for item in delta["added_observations"])
        )


class ScanIntegrationTests(unittest.TestCase):
    def test_scan_commits_normalized_collector_evidence_without_changing_result_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="breachsignal-scan-adaptive-") as tmp:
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

            self.assertTrue(result["scan_id"].startswith("scan-"))
            self.assertNotIn("adaptive_run_id", result)
            latest = db.latest_adaptive_run("example.com")
            self.assertIsNotNone(latest)
            snapshot = db.adaptive_graph_snapshot(str(latest["id"]))
            self.assertTrue(
                any(
                    entity["natural_key"] == "api.example.com"
                    for entity in snapshot["entities"]
                )
            )


if __name__ == "__main__":
    unittest.main()
