from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from backend import metrics
from backend.adaptive import (
    DeterministicPlanner,
    EvidenceGraphService,
    HypothesisEngine,
    ObservationNormalizer,
)
from backend.collectors.base import CollectorOutcome
from backend.collectors.surface_osint import NAME as SURFACE_COLLECTOR
from backend.database import SCHEMA_VERSION, Database


class AdaptiveReleaseHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-phase8-")
        self.root = Path(self.tmp.name)
        self.db = Database(self.root / "breachsignal.db", self.root / "audit.jsonl")
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.normalizer = ObservationNormalizer()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    @staticmethod
    def _ct() -> CollectorOutcome:
        return CollectorOutcome(
            name="Certificate Transparency (crt.sh)",
            layer=2,
            status="ok",
            data_origin="LIVE",
            details={"subdomains": ["api.example.com"], "certificate_rows": 1},
        )

    @staticmethod
    def _surface(server_banner: str) -> CollectorOutcome:
        return CollectorOutcome(
            name=SURFACE_COLLECTOR,
            layer=1,
            status="ok",
            data_origin="LIVE",
            details={
                "domain": "example.com",
                "dns": {"status": "RESOLVED", "ip_addresses": ["203.0.113.10"]},
                "http_security": {
                    "final_url": "https://example.com/",
                    "server_banner": server_banner,
                },
                "ssl_tls": {"status": "NO_TLS"},
            },
        )

    def _commit_and_plan(self, run_id: str, outcome: CollectorOutcome) -> None:
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id=run_id,
            outcomes=[outcome],
        )
        self.graph.commit(bundle)
        delta = self.graph.material_delta_since_prior_run("example.com", run_id)
        HypothesisEngine(self.db).generate_for_run(
            run_id=run_id,
            target="example.com",
            material_delta=delta,
        )
        DeterministicPlanner(self.db).plan_run(
            run_id=run_id,
            target="example.com",
            criticality="HIGH",
            material_delta=delta,
        )

    def test_adaptive_graph_commit_rolls_back_atomically_on_fk_failure(self) -> None:
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-atomic",
            outcomes=[self._ct()],
        )
        self.assertTrue(bundle.relationships)
        bundle.relationships[0]["target_entity_id"] = "missing-entity"

        with self.assertRaises(sqlite3.IntegrityError):
            self.graph.commit(bundle)

        self.assertIsNone(self.db.get_adaptive_run("run-atomic"))
        readback = self.db.adaptive_readback("run-atomic")
        self.assertTrue(all(value == 0 for value in readback["counts"].values()))
        self.assertEqual(readback["foreign_key_issues"], [])

    def test_backup_restore_preserves_adaptive_state_and_planner_trace(self) -> None:
        self._commit_and_plan("run-backup", self._ct())
        before = self.db.adaptive_readback("run-backup")
        self.assertGreater(before["counts"]["planner_traces"], 0)

        backup_dir = self.root / "backup"
        backup = self.db.backup(backup_dir)
        self.assertTrue(backup["integrity"]["valid"])
        self.assertTrue(self.db.verify_backup(backup_dir)["valid"])

        restored_path = self.root / "restored" / "breachsignal.db"
        restored = self.db.restore(backup_dir, restored_path)
        self.assertTrue(restored["restored"])

        reopened = Database(restored_path, restored_path.parent / "audit.jsonl")
        reopened.init()
        after = reopened.adaptive_readback("run-backup")
        self.assertEqual(after["counts"], before["counts"])
        self.assertEqual(after["foreign_key_issues"], [])
        self.assertEqual(after["schema_version"], SCHEMA_VERSION)

    def test_planner_persistence_never_copies_untrusted_evidence_text(self) -> None:
        secret = "phase8-super-secret-token"
        banner = f"nginx Authorization: Bearer {secret}"
        self._commit_and_plan("run-secret", self._surface(banner))

        with self.db._read() as conn:
            candidates = [
                dict(row)
                for row in conn.execute(
                    "SELECT candidate_key, rationale FROM planner_candidates "
                    "WHERE run_id = ?",
                    ("run-secret",),
                ).fetchall()
            ]
            traces = [
                dict(row)
                for row in conn.execute(
                    "SELECT input_state_json, output_state_json, rationale "
                    "FROM planner_traces WHERE run_id = ?",
                    ("run-secret",),
                ).fetchall()
            ]

        encoded = json.dumps(
            {"candidates": candidates, "traces": traces},
            ensure_ascii=False,
            sort_keys=True,
        )
        self.assertNotIn(secret, encoded)
        self.assertNotIn("Authorization: Bearer", encoded)

    def test_adaptive_metric_paths_are_cardinality_bounded(self) -> None:
        run_paths = {
            metrics.normalize_path(
                f"/api/adaptive/runs/run-{index:04d}/hypotheses"
            )
            for index in range(50)
        }
        entity_paths = {
            metrics.normalize_path(
                f"/api/adaptive/entities/entity-{index:04d}"
            )
            for index in range(50)
        }
        self.assertEqual(run_paths, {"/api/adaptive/runs/{id}/hypotheses"})
        self.assertEqual(entity_paths, {"/api/adaptive/entities/{id}"})


if __name__ == "__main__":
    unittest.main()
