from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from pydantic import ValidationError

from backend.adaptive import (
    AdaptiveRun,
    Entity,
    EvidenceLink,
    ExecutionPolicy,
    Hypothesis,
    Observation,
    PlannerCandidate,
    PlannerDecision,
    PlannerDecisionType,
    PlannerTrace,
    Relationship,
    stable_adaptive_id,
)
from backend.database import SCHEMA_VERSION, Database


class AdaptiveContractTests(unittest.TestCase):
    def test_stable_id_generation_is_deterministic_and_namespaced(self) -> None:
        first = stable_adaptive_id("entity", "example.com", "DOMAIN", "example.com")
        second = stable_adaptive_id("entity", "example.com", "DOMAIN", "example.com")
        different = stable_adaptive_id("observation", "example.com", "DOMAIN", "example.com")
        self.assertEqual(first, second)
        self.assertNotEqual(first, different)
        self.assertTrue(first.startswith("entity-"))
        with self.assertRaises(ValueError):
            stable_adaptive_id("entity")

    def test_contracts_are_typed_and_reject_unknown_fields(self) -> None:
        run_id = stable_adaptive_id("run", "example.com", "phase-1")
        entity_id = stable_adaptive_id("entity", run_id, "DOMAIN", "example.com")
        observation_id = stable_adaptive_id("observation", run_id, "surface", "dns")
        evidence_id = stable_adaptive_id("evidence", run_id, observation_id, "raw")
        hypothesis_id = stable_adaptive_id("hypothesis", run_id, "dns-posture")
        candidate_id = stable_adaptive_id("candidate", run_id, "surface-refresh")
        policy_id = stable_adaptive_id("policy", run_id, "default")
        decision_id = stable_adaptive_id("decision", run_id, candidate_id)
        trace_id = stable_adaptive_id("trace", run_id, "0")

        run = AdaptiveRun(id=run_id, target="example.com")
        entity = Entity(
            id=entity_id,
            run_id=run_id,
            target="example.com",
            entity_type="DOMAIN",
            natural_key="example.com",
        )
        relationship = Relationship(
            id=stable_adaptive_id("relationship", run_id, entity_id, "SELF", entity_id),
            run_id=run_id,
            source_entity_id=entity_id,
            target_entity_id=entity_id,
            relationship_type="SELF",
        )
        observation = Observation(
            id=observation_id,
            run_id=run_id,
            entity_id=entity_id,
            collector="Surface OSINT",
            observation_type="DNS",
            natural_key="dns:example.com",
        )
        evidence = EvidenceLink(
            id=evidence_id,
            run_id=run_id,
            observation_id=observation_id,
            entity_id=entity_id,
            evidence_type="RAW_OBSERVATION",
        )
        hypothesis = Hypothesis(
            id=hypothesis_id,
            run_id=run_id,
            target="example.com",
            hypothesis_type="DNS_POSTURE",
            natural_key="dns-posture",
            statement="DNS posture requires evidence review.",
        )
        candidate = PlannerCandidate(
            id=candidate_id,
            run_id=run_id,
            candidate_key="surface-refresh",
            action_type="COLLECT",
            collector_name="Surface OSINT",
        )
        policy = ExecutionPolicy(id=policy_id, run_id=run_id)
        decision = PlannerDecision(
            id=decision_id,
            run_id=run_id,
            candidate_id=candidate_id,
            policy_id=policy_id,
            decision=PlannerDecisionType.DEFER,
        )
        trace = PlannerTrace(
            id=trace_id,
            run_id=run_id,
            event_type="PHASE_1_CONTRACT",
            sequence_no=0,
        )

        self.assertEqual(run.target, entity.target)
        self.assertEqual(relationship.source_entity_id, entity.id)
        self.assertEqual(evidence.observation_id, observation.id)
        self.assertEqual(hypothesis.status.value, "OPEN")
        self.assertEqual(candidate.policy_class, "LOCAL_SAFE")
        self.assertFalse(policy.external_submission_allowed)
        self.assertEqual(decision.decision, PlannerDecisionType.DEFER)
        self.assertEqual(trace.sequence_no, 0)

        with self.assertRaises(ValidationError):
            AdaptiveRun(id=run_id, target="example.com", unknown=True)


class AdaptiveSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-adaptive-")
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _db(self) -> Database:
        db = Database(self.root / "breachsignal.db", self.root / "audit.jsonl")
        db.init()
        return db

    def test_migration_from_v7_preserves_existing_data(self) -> None:
        path = self.root / "breachsignal.db"
        conn = sqlite3.connect(path)
        conn.executescript(
            """
            CREATE TABLE assets (
                id TEXT PRIMARY KEY,
                domain TEXT UNIQUE NOT NULL,
                organization_name TEXT NOT NULL,
                industry TEXT NOT NULL,
                criticality TEXT DEFAULT 'HIGH',
                created_at TEXT NOT NULL,
                monitored_keywords TEXT NOT NULL DEFAULT '[]',
                total_threats_detected INTEGER DEFAULT 0,
                average_risk_score REAL DEFAULT 0.0,
                data_origin TEXT DEFAULT 'LIVE',
                verification_token TEXT,
                verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
                verification_method TEXT NOT NULL DEFAULT '',
                verified_at TEXT
            );
            INSERT INTO assets (
                id, domain, organization_name, industry, criticality, created_at
            ) VALUES (
                'asset-old', 'example.com', 'Example', 'Technology', 'HIGH',
                '2026-11-05T00:00:00+00:00'
            );
            PRAGMA user_version=7;
            """
        )
        conn.close()

        db = Database(path, self.root / "audit.jsonl")
        db.init()

        with db._read() as migrated:
            version = int(migrated.execute("PRAGMA user_version").fetchone()[0])
            row = migrated.execute(
                "SELECT id, domain FROM assets WHERE id = 'asset-old'"
            ).fetchone()
            tables = {
                item[0]
                for item in migrated.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertEqual(version, 18)
        self.assertEqual(dict(row), {"id": "asset-old", "domain": "example.com"})
        self.assertIn("adaptive_runs", tables)
        self.assertIn("planner_traces", tables)
        self.assertIn("adaptive_execution_grants", tables)
        self.assertIn("provider_deliveries", tables)
        self.assertIn("cci_sources", tables)
        self.assertIn("cci_source_revisions", tables)
        self.assertIn("cci_capabilities", tables)
        self.assertIn("cci_capability_aliases", tables)
        self.assertIn("cci_claims", tables)
        self.assertIn("cci_evidence", tables)
        self.assertIn("cci_contradictions", tables)
        self.assertIn("cci_mappings", tables)

    def test_execution_grant_is_target_profile_bound_single_use(self) -> None:
        db = self._db()
        grant = db.create_adaptive_execution_grant(
            target="example.com",
            policy_profile="CONTINUOUS_RETEST",
            mutation_allowed=True,
            created_by="admin [key-test]",
            reason="Authorized forensic closure regression test",
            ttl_minutes=30,
        )
        self.assertEqual(grant["status"], "ACTIVE")
        validated = db.validate_adaptive_execution_grant(
            grant["id"], target="example.com", policy_profile="CONTINUOUS_RETEST"
        )
        self.assertEqual(validated["id"], grant["id"])
        with self.assertRaises(ValueError):
            db.validate_adaptive_execution_grant(
                grant["id"], target="example.net", policy_profile="CONTINUOUS_RETEST"
            )
        consumed = db.consume_adaptive_execution_grant(
            grant["id"], target="example.com",
            policy_profile="CONTINUOUS_RETEST", consumed_by="scan-job-test",
        )
        self.assertEqual(consumed["status"], "CONSUMED")
        with self.assertRaises(ValueError):
            db.consume_adaptive_execution_grant(
                grant["id"], target="example.com",
                policy_profile="CONTINUOUS_RETEST", consumed_by="scan-job-replay",
            )

    def test_migration_is_idempotent(self) -> None:
        db = self._db()
        db.init()
        db.init()
        with db._read() as conn:
            self.assertEqual(int(conn.execute("PRAGMA user_version").fetchone()[0]), SCHEMA_VERSION)
            adaptive_runs = int(
                conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type='table' AND name='adaptive_runs'"
                ).fetchone()[0]
            )
        self.assertEqual(adaptive_runs, 1)

    def test_entity_and_observation_upserts_are_idempotent(self) -> None:
        db = self._db()
        run_id = stable_adaptive_id("run", "example.com", "run-1")
        entity_id = stable_adaptive_id("entity", run_id, "DOMAIN", "example.com")
        observation_id = stable_adaptive_id("observation", run_id, "Surface OSINT", "dns")

        db.upsert_adaptive_run({"id": run_id, "target": "example.com"})
        entity = db.upsert_adaptive_entity(
            {
                "id": entity_id,
                "run_id": run_id,
                "target": "example.com",
                "entity_type": "DOMAIN",
                "natural_key": "example.com",
                "attributes": {"criticality": "HIGH"},
            }
        )
        first = db.upsert_adaptive_observation(
            {
                "id": observation_id,
                "run_id": run_id,
                "entity_id": entity["id"],
                "collector": "Surface OSINT",
                "observation_type": "DNS",
                "natural_key": "dns:example.com",
                "value": {"state": "PRESENT"},
                "confidence": 0.8,
            }
        )
        second = db.upsert_adaptive_observation(
            {
                "id": observation_id,
                "run_id": run_id,
                "entity_id": entity["id"],
                "collector": "Surface OSINT",
                "observation_type": "DNS",
                "natural_key": "dns:example.com",
                "value": {"state": "PRESENT", "records": 2},
                "confidence": 0.9,
            }
        )
        readback = db.adaptive_readback(run_id)

        self.assertEqual(first["id"], second["id"])
        self.assertEqual(json.loads(second["value_json"])["records"], 2)
        self.assertEqual(readback["counts"]["entities"], 1)
        self.assertEqual(readback["counts"]["observations"], 1)
        self.assertEqual(readback["foreign_key_issues"], [])

    def test_foreign_keys_reject_orphan_relationships_and_evidence(self) -> None:
        db = self._db()
        run_id = stable_adaptive_id("run", "example.com", "run-orphan")
        db.upsert_adaptive_run({"id": run_id, "target": "example.com"})

        with self.assertRaises(sqlite3.IntegrityError):
            with db._write() as conn:
                conn.execute(
                    """
                    INSERT INTO relationships (
                        id, run_id, source_entity_id, target_entity_id,
                        relationship_type, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 'RESOLVES_TO', ?, ?)
                    """,
                    ("rel-orphan", run_id, "missing-a", "missing-b", "now", "now"),
                )

        with self.assertRaises(sqlite3.IntegrityError):
            with db._write() as conn:
                conn.execute(
                    """
                    INSERT INTO evidence_links (
                        id, run_id, observation_id, evidence_type, created_at
                    ) VALUES (?, ?, ?, 'RAW_OBSERVATION', ?)
                    """,
                    ("evidence-orphan", run_id, "missing-observation", "now"),
                )

    def test_valid_graph_readback_has_no_orphans(self) -> None:
        db = self._db()
        run_id = stable_adaptive_id("run", "example.com", "run-graph")
        entity_a = stable_adaptive_id("entity", run_id, "DOMAIN", "example.com")
        entity_b = stable_adaptive_id("entity", run_id, "SERVICE", "https")
        observation_id = stable_adaptive_id("observation", run_id, "surface", "https")
        evidence_id = stable_adaptive_id("evidence", run_id, observation_id, "raw")
        hypothesis_id = stable_adaptive_id("hypothesis", run_id, "https-posture")
        db.upsert_adaptive_run({"id": run_id, "target": "example.com"})
        for entity_id, entity_type, natural_key in (
            (entity_a, "DOMAIN", "example.com"),
            (entity_b, "SERVICE", "https"),
        ):
            db.upsert_adaptive_entity(
                {
                    "id": entity_id,
                    "run_id": run_id,
                    "target": "example.com",
                    "entity_type": entity_type,
                    "natural_key": natural_key,
                }
            )
        db.upsert_adaptive_observation(
            {
                "id": observation_id,
                "run_id": run_id,
                "entity_id": entity_b,
                "collector": "Surface OSINT",
                "observation_type": "HTTPS",
                "natural_key": "https:example.com",
                "value": {"reachable": True},
            }
        )

        with db._write() as conn:
            conn.execute(
                """
                INSERT INTO relationships (
                    id, run_id, source_entity_id, target_entity_id,
                    relationship_type, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'EXPOSES', ?, ?)
                """,
                (
                    stable_adaptive_id("relationship", run_id, entity_a, "EXPOSES", entity_b),
                    run_id,
                    entity_a,
                    entity_b,
                    "now",
                    "now",
                ),
            )
            conn.execute(
                """
                INSERT INTO evidence_links (
                    id, run_id, observation_id, entity_id,
                    evidence_type, created_at
                ) VALUES (?, ?, ?, ?, 'RAW_OBSERVATION', ?)
                """,
                (evidence_id, run_id, observation_id, entity_b, "now"),
            )
            conn.execute(
                """
                INSERT INTO hypotheses (
                    id, run_id, target, hypothesis_type, natural_key,
                    statement, created_at, updated_at
                ) VALUES (?, ?, 'example.com', 'HTTPS_POSTURE', 'https-posture',
                          'HTTPS posture requires validation', ?, ?)
                """,
                (hypothesis_id, run_id, "now", "now"),
            )
            conn.execute(
                """
                INSERT INTO hypothesis_evidence (
                    hypothesis_id, evidence_link_id, relationship_type, created_at
                ) VALUES (?, ?, 'SUPPORTS', ?)
                """,
                (hypothesis_id, evidence_id, "now"),
            )

        readback = db.adaptive_readback(run_id)
        self.assertEqual(readback["counts"]["relationships"], 1)
        self.assertEqual(readback["counts"]["evidence_links"], 1)
        self.assertEqual(readback["counts"]["hypotheses"], 1)
        self.assertEqual(readback["counts"]["hypothesis_evidence"], 1)
        self.assertEqual(readback["foreign_key_issues"], [])

    def test_adaptive_readback_is_empty_for_unknown_run(self) -> None:
        db = self._db()
        readback = db.adaptive_readback("missing-run")
        self.assertEqual(readback["schema_version"], SCHEMA_VERSION)
        self.assertIsNone(readback["run"])
        self.assertTrue(all(value == 0 for value in readback["counts"].values()))
        self.assertEqual(readback["foreign_key_issues"], [])


if __name__ == "__main__":
    unittest.main()
