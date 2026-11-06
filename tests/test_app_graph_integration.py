"""Integration tests for Application Evidence Graph (Phase 3).

Verifies that application mapping topology (APPLICATION, PAGE, ENDPOINT,
API_ENDPOINT, FORM, SCRIPT, OPENAPI_DOCUMENT, AUTH_SURFACE) commits cleanly
into SQLite Schema v8, supports queries, detects material deltas, maintains
provenance completeness, and survives database restarts with zero foreign key
issues.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from backend.adaptive.graph import EvidenceGraphService
from backend.adaptive.normalizer import ObservationNormalizer
from backend.collectors.base import CollectorOutcome
from backend.database import Database


class ApplicationEvidenceGraphIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="breachsignal-app-graph-")
        self.db_path = Path(self.tmp_dir.name) / "test.db"
        self.audit_path = Path(self.tmp_dir.name) / "audit.jsonl"
        self.db = Database(self.db_path, self.audit_path)
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.normalizer = ObservationNormalizer()

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _sample_mapping_outcome(
        self,
        *,
        completeness: str = "COMPLETE",
        extra_endpoints: list[dict[str, Any]] | None = None,
        extra_forms: list[dict[str, Any]] | None = None,
        ep_content_type: str = "text/html",
    ) -> CollectorOutcome:
        endpoints = [
            {
                "method": "GET",
                "path": "/",
                "is_api": False,
                "content_type": ep_content_type,
                "discovered_from": "https://example.com/",
            },
            {
                "method": "POST",
                "path": "/login",
                "is_api": False,
                "content_type": "application/x-www-form-urlencoded",
                "discovered_from": "https://example.com/login",
            },
            {
                "method": "GET",
                "path": "/api/v1/user",
                "is_api": True,
                "content_type": "application/json",
                "discovered_from": "https://example.com/static/bundle.js",
            },
        ]
        if extra_endpoints:
            endpoints.extend(extra_endpoints)

        forms = [
            {
                "source_url": "https://example.com/login",
                "action_url": "/login",
                "method": "POST",
                "has_password_field": True,
                "is_auth_surface": True,
                "inputs": [
                    {"name": "username", "type": "text"},
                    {"name": "password", "type": "password"},
                ],
            }
        ]
        if extra_forms:
            forms.extend(extra_forms)

        details = {
            "target": "example.com",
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
                    "url": "https://example.com/",
                    "discovered_url": "https://example.com/",
                    "status_code": 200,
                    "title": "Example Portal",
                    "depth": 0,
                },
                {
                    "url": "https://example.com/login",
                    "discovered_url": "https://example.com/login",
                    "status_code": 200,
                    "title": "Login Page",
                    "depth": 1,
                },
            ],
            "endpoints": endpoints,
            "forms": forms,
            "scripts": [
                {
                    "script_url": "https://example.com/static/bundle.js",
                    "source_url": "https://example.com/",
                    "is_external": False,
                    "endpoints_referenced": ["GET /api/v1/user"],
                }
            ],
            "openapi_docs": [
                {
                    "schema_url": "https://example.com/openapi.json",
                    "spec_version": "3.0.3",
                    "title": "Example API",
                    "endpoints_count": 5,
                }
            ],
            "auth_surfaces": [
                {
                    "auth_type": "LOGIN_FORM",
                    "login_url": "https://example.com/login",
                    "form_action": "/login",
                    "indicators": ["password_field", "login_action"],
                }
            ],
            "failures": [
                {
                    "error_type": "HTTP_404",
                    "source_url": "https://example.com/missing",
                    "message": "Resource not found",
                }
            ],
        }
        return CollectorOutcome(
            name="ApplicationMapper",
            layer=3,
            status="ok",
            data_origin="PASSIVE_MAPPING",
            details=details,
        )

    def test_full_application_topology_commit_and_readback(self) -> None:
        outcome = self._sample_mapping_outcome()
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-app-1",
            outcomes=[outcome],
        )

        readback = self.graph.commit(bundle)
        self.assertEqual(readback["foreign_key_issues"], [])
        self.assertEqual(readback["counts"]["entities"], len(bundle.entities))
        self.assertEqual(readback["counts"]["relationships"], len(bundle.relationships))
        self.assertEqual(readback["counts"]["observations"], len(bundle.observations))

        entities = self.graph.entities_for_target("example.com", "run-app-1")
        entity_types = {e["entity_type"] for e in entities}
        expected_types = {
            "DOMAIN",
            "APPLICATION",
            "PAGE",
            "ENDPOINT",
            "API_ENDPOINT",
            "FORM",
            "SCRIPT",
            "OPENAPI_DOCUMENT",
            "AUTH_SURFACE",
        }
        self.assertTrue(expected_types.issubset(entity_types))

        snapshot = self.db.adaptive_graph_snapshot("run-app-1")
        rel_types = {r["relationship_type"] for r in snapshot["relationships"]}
        expected_rels = {
            "EXPOSES_APPLICATION",
            "HAS_PAGE",
            "EXPOSES_ENDPOINT",
            "HAS_FORM",
            "SUBMITS_TO",
            "LOADS_SCRIPT",
            "REFERENCES_ENDPOINT",
            "DEFINES_ENDPOINT",
            "REQUIRES_AUTH_HINT",
        }
        self.assertTrue(expected_rels.issubset(rel_types))

        obs_types = {o["observation_type"] for o in snapshot["observations"]}
        expected_obs = {
            "COLLECTOR_RAW",
            "APPLICATION_TOPOLOGY",
            "APPLICATION_PAGE_DISCOVERED",
            "APPLICATION_ENDPOINT_DISCOVERED",
            "APPLICATION_FORM_DISCOVERED",
            "APPLICATION_SCRIPT_DISCOVERED",
            "APPLICATION_OPENAPI_DISCOVERED",
            "APPLICATION_AUTH_SURFACE",
            "APPLICATION_MAPPING_FAILURE",
        }
        self.assertTrue(expected_obs.issubset(obs_types))

        self.assertIn("mapping_completeness", bundle.run["provenance"])
        self.assertTrue(bundle.run["provenance"]["mapping_completeness"]["complete"])
        self.assertEqual(bundle.run["provenance"]["mapping_completeness"]["status"], "COMPLETE")

    def test_duplicate_run_and_idempotence(self) -> None:
        outcome = self._sample_mapping_outcome()
        bundle1 = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-idemp-1",
            outcomes=[outcome],
        )
        self.graph.commit(bundle1)

        bundle2 = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-idemp-2",
            outcomes=[outcome],
            previous_run_id="run-idemp-1",
        )
        self.graph.commit(bundle2)

        delta = self.graph.material_delta_since_prior_run("example.com", "run-idemp-2")
        self.assertFalse(delta["is_first_run"])
        self.assertEqual(delta["added_entities"], [])
        self.assertEqual(delta["removed_entities"], [])
        self.assertEqual(delta["added_relationships"], [])
        self.assertEqual(delta["removed_relationships"], [])
        self.assertEqual(delta["added_observations"], [])
        self.assertEqual(delta["removed_observations"], [])
        self.assertEqual(delta["changed_observations"], [])

    def test_material_delta_detects_new_and_removed_endpoints(self) -> None:
        outcome1 = self._sample_mapping_outcome()
        bundle1 = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-delta-1",
            outcomes=[outcome1],
        )
        self.graph.commit(bundle1)

        extra_ep = [
            {
                "method": "DELETE",
                "path": "/api/v1/user",
                "is_api": True,
                "content_type": "application/json",
            }
        ]
        outcome2 = self._sample_mapping_outcome(extra_endpoints=extra_ep)
        bundle2 = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-delta-2",
            outcomes=[outcome2],
            previous_run_id="run-delta-1",
        )
        self.graph.commit(bundle2)

        delta = self.graph.material_delta_since_prior_run("example.com", "run-delta-2")
        self.assertIn("API_ENDPOINT:DELETE /api/v1/user", delta["added_entities"])
        self.assertTrue(
            any("DELETE /api/v1/user" in r for r in delta["added_relationships"])
        )
        self.assertTrue(
            any("DELETE /api/v1/user" in o for o in delta["added_observations"])
        )

    def test_material_delta_detects_observation_value_changes(self) -> None:
        outcome1 = self._sample_mapping_outcome(ep_content_type="text/html")
        bundle1 = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-val-1",
            outcomes=[outcome1],
        )
        self.graph.commit(bundle1)

        outcome2 = self._sample_mapping_outcome(ep_content_type="application/json")
        bundle2 = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-val-2",
            outcomes=[outcome2],
            previous_run_id="run-val-1",
        )
        self.graph.commit(bundle2)

        delta = self.graph.material_delta_since_prior_run("example.com", "run-val-2")
        self.assertTrue(
            any("APPLICATION_ENDPOINT_DISCOVERED|GET /" in o for o in delta["changed_observations"])
        )

    def test_mapping_completeness_provenance_variants(self) -> None:
        for status in ("PARTIAL", "LIMIT_REACHED", "FAILED"):
            outcome = self._sample_mapping_outcome(completeness=status)
            bundle = self.normalizer.normalize_outcomes(
                target="example.com",
                run_id=f"run-comp-{status.lower()}",
                outcomes=[outcome],
            )
            provenance = bundle.run.get("provenance", {})
            self.assertIn("mapping_completeness", provenance)
            meta = provenance["mapping_completeness"]
            self.assertEqual(meta["status"], status)
            if status == "LIMIT_REACHED":
                self.assertTrue(meta["limit_reached"])
                self.assertFalse(meta["complete"])
            elif status == "PARTIAL":
                self.assertTrue(meta["partial"])
                self.assertFalse(meta["complete"])
            elif status == "FAILED":
                self.assertTrue(meta["failed"])
                self.assertFalse(meta["complete"])

    def test_database_restart_and_persistence_integrity(self) -> None:
        outcome = self._sample_mapping_outcome()
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-restart-1",
            outcomes=[outcome],
        )
        self.graph.commit(bundle)

        new_db = Database(self.db_path, self.audit_path)
        new_db.init()
        new_graph = EvidenceGraphService(new_db)

        snapshot = new_db.adaptive_graph_snapshot("run-restart-1")
        self.assertIsNotNone(snapshot["run"])
        self.assertEqual(len(snapshot["entities"]), len(bundle.entities))
        self.assertEqual(len(snapshot["relationships"]), len(bundle.relationships))
        self.assertEqual(len(snapshot["observations"]), len(bundle.observations))

        entities = new_graph.entities_for_target("example.com", "run-restart-1")
        app_ent = next(e for e in entities if e["entity_type"] == "APPLICATION")
        self.assertEqual(app_ent["natural_key"], "example.com")

        app_rels = new_graph.relationships_for_entity(app_ent["id"])
        self.assertGreater(len(app_rels), 0)

        obs = new_graph.observations_for_run("run-restart-1")
        self.assertEqual(len(obs), len(bundle.observations))

    def test_failure_semantics_records_failure_observation_without_false_absence(self) -> None:
        outcome = CollectorOutcome(
            name="ApplicationMapper",
            layer=3,
            status="error",
            data_origin="PASSIVE_MAPPING",
            details={
                "target": "example.com",
                "completeness": "FAILED",
                "pages": [],
                "endpoints": [],
                "forms": [],
                "scripts": [],
                "openapi_docs": [],
                "auth_surfaces": [],
                "failures": [
                    {
                        "error_type": "DNS_RESOLUTION_FAILED",
                        "source_url": "https://example.com/",
                        "message": "Domain does not resolve",
                    }
                ],
            },
        )
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-fail-1",
            outcomes=[outcome],
        )
        readback = self.graph.commit(bundle)
        self.assertEqual(readback["foreign_key_issues"], [])

        snapshot = self.db.adaptive_graph_snapshot("run-fail-1")
        fail_obs = [
            o for o in snapshot["observations"]
            if o["observation_type"] == "APPLICATION_MAPPING_FAILURE"
        ]
        self.assertEqual(len(fail_obs), 1)
        self.assertEqual(fail_obs[0]["natural_key"], "DNS_RESOLUTION_FAILED:https://example.com/")

        self.assertTrue(bundle.run["provenance"]["mapping_completeness"]["failed"])
        self.assertFalse(bundle.run["provenance"]["mapping_completeness"]["complete"])


if __name__ == "__main__":
    unittest.main()
