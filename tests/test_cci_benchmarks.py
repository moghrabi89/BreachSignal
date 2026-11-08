from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from backend.cci.benchmarks import BenchmarkConflictError, BenchmarkRegistryService
from backend.cci.contracts import (
    BenchmarkDefinitionCreate,
    BenchmarkDirection,
    BenchmarkFixture,
    BenchmarkOutcome,
    BenchmarkRunRequest,
    BenchmarkRunStatus,
    CapabilityCreate,
    CapabilityMappingCreate,
    ClaimClassification,
    ComparisonDimension,
    ComparisonVerdict,
    DimensionComparisonState,
    EvidenceExtractionMethod,
    EvidenceImportRequest,
    MappingDimensionInput,
    ReferenceSourceCreate,
    SourceAccessClass,
    SourceType,
)
from backend.cci.evidence import EvidenceIntakeService
from backend.cci.mapper import CapabilityMappingService
from backend.cci.ontology import CapabilityOntologyService
from backend.cci.registry import SourceRegistryService
from backend.database import SCHEMA_VERSION, Database
from tests.support import TestServer

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "cci"


class CciBenchmarkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp=tempfile.TemporaryDirectory(prefix="breachsignal-cci-bench-")
        self.root=Path(self.tmp.name)
        self.db_path=self.root/"cci.db"
        self.audit_path=self.root/"audit.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _db(self) -> Database:
        db = Database(self.db_path, self.audit_path)
        db.init()
        return db

    def _reference(self,db: Database):
        return CapabilityOntologyService(db).create(
            CapabilityCreate(
                canonical_name="Reference Performance Fixture Capability",
                version="1.0",
                behavior_scope="Synthetic reference performance behavior.",
                parent_id="OVP-05",ovp_class_id="OVP-05",
                aliases=["Reference Performance Fixture"],
            ),actor="admin [key-test]",
        )

    @staticmethod
    def _payload(reference_id: str) -> BenchmarkDefinitionCreate:
        return BenchmarkDefinitionCreate(
            name="Synthetic local performance benchmark",
            reference_capability_id=reference_id,
            breachsignal_capability_id="OVP-05",
            dimension=ComparisonDimension.PERFORMANCE_RESOURCES,
            direction=BenchmarkDirection.HIGHER_IS_BETTER,
            tolerance=2.0,
            expected_outcome=BenchmarkOutcome.BREACHSIGNAL_SUPERIOR,
            fixture=BenchmarkFixture(
                fixture_id="CCI-FIX-008",fixture_version=1,
                reference_samples=[100.0,100.0,100.0],
                breachsignal_samples=[120.0,120.0,120.0],unit="score",
            ),
            scope_note="Synthetic deterministic local fixture only.",
        )

    def _source(self,db: Database,suffix: str):
        return SourceRegistryService(db).register_source(
            ReferenceSourceCreate(
                name=f"Phase 5 {suffix}",
                source_type=SourceType.AUTHORIZED_ENVIRONMENT,
                access_class=SourceAccessClass.AUTHORIZED_OBSERVED_ENV,
                canonical_reference=f"urn:breachsignal:phase5:{suffix}",
                provenance=f"Deterministic Phase 5 {suffix} fixture",
            ),actor="admin [key-test]",
        )

    def _evidence(
        self,db: Database,*,source_id: str,capability_id: str,statement: str
    ):
        return EvidenceIntakeService(db).import_evidence(
            EvidenceImportRequest(
                source_id=source_id,capability_id=capability_id,
                statement=statement,
                classification=ClaimClassification.REPRODUCED_BEHAVIOR,
                content="deterministic reproduced Phase 5 fixture evidence",
                extraction_method=EvidenceExtractionMethod.REPRODUCED_FIXTURE,
                effective_at=datetime.now(UTC),
            ),actor="admin [key-test]",
        )

    def test_fixture_file_matches_contract(self) -> None:
        raw=json.loads((FIXTURES/"benchmark_reproducible_v1.json").read_text())
        fixture=BenchmarkFixture.model_validate({
            "fixture_id":raw["fixture_id"],
            "fixture_version":raw["fixture_version"],
            "reference_samples":raw["reference_samples"],
            "breachsignal_samples":raw["breachsignal_samples"],
            "unit":raw["unit"],
        })
        self.assertEqual(fixture.fixture_id,"CCI-FIX-008")

    def test_fixture_shape_is_strict(self) -> None:
        with self.assertRaises(ValidationError):
            BenchmarkFixture(
                fixture_id="CCI-FIX-BAD",fixture_version=1,
                reference_samples=[1.0,2.0],breachsignal_samples=[1.0],unit="score",
            )
        with self.assertRaises(ValidationError):
            BenchmarkDefinitionCreate.model_validate({
                **self._payload("ref").model_dump(mode="json"),
                "verdict":"SUPERIOR",
            })

    def test_schema_v14_to_v15_preserves_mapping_marker(self) -> None:
        conn=sqlite3.connect(self.db_path)
        conn.executescript("""
        CREATE TABLE cci_capabilities (
            id TEXT PRIMARY KEY,natural_key TEXT NOT NULL UNIQUE,
            canonical_name TEXT NOT NULL,normalized_name TEXT NOT NULL,
            version TEXT NOT NULL,behavior_scope TEXT NOT NULL,parent_id TEXT,
            ovp_class_id TEXT NOT NULL,immutable_ovp_root INTEGER NOT NULL DEFAULT 0,
            description TEXT NOT NULL DEFAULT '',created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,updated_at TEXT NOT NULL
        );
        INSERT INTO cci_capabilities VALUES (
            'OVP-05','root-05','Application Surface Mapping',
            'application surface mapping','1.0','Application Surface Mapping',
            NULL,'OVP-05',1,'root','system',
            '2026-11-08T00:00:00+00:00','2026-11-08T00:00:00+00:00'
        );
        CREATE TABLE cci_mappings (id TEXT PRIMARY KEY,marker TEXT NOT NULL);
        INSERT INTO cci_mappings VALUES ('map-v14','preserve-me');
        PRAGMA user_version=14;
        """)
        conn.close()
        db = Database(self.db_path, self.audit_path)
        db.init()
        with db._read() as conn:
            version=int(conn.execute("PRAGMA user_version").fetchone()[0])
            row=conn.execute(
                "SELECT marker FROM cci_mappings WHERE id='map-v14'"
            ).fetchone()
            tables={str(x[0]) for x in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()}
        self.assertEqual(SCHEMA_VERSION,18)
        self.assertEqual(version,18)
        self.assertEqual(str(row[0]),"preserve-me")
        for name in (
            "cci_benchmark_definitions","cci_benchmark_runs","cci_benchmark_results"
        ):
            self.assertIn(name,tables)
        self.assertIn("cci_scores", tables)
        self.assertIn("cci_snapshots", tables)
        self.assertIn("cci_material_deltas", tables)
        for name in (
            "cci_roadmap_candidates",
            "cci_candidate_decisions",
        ):
            self.assertNotIn(name, tables)

    def test_fixture_version_is_immutable(self) -> None:
        db = self._db()
        reference = self._reference(db)
        service = BenchmarkRegistryService(db)
        service.register(self._payload(reference.id),actor="admin [key-test]")
        changed=self._payload(reference.id).model_copy(deep=True)
        changed.fixture.breachsignal_samples=[121.0,121.0,121.0]
        with self.assertRaises(BenchmarkConflictError):
            service.register(changed,actor="admin [key-test]")

    def test_repeat_is_idempotent_and_reproducible(self) -> None:
        db = self._db()
        reference = self._reference(db)
        service = BenchmarkRegistryService(db)
        definition = service.register(self._payload(reference.id),actor="admin [key-test]")
        first = service.run(
            definition.id,BenchmarkRunRequest(idempotency_key="phase5-repeat-001"),
            actor="admin [key-test]",
        )
        duplicate = service.run(
            definition.id,BenchmarkRunRequest(idempotency_key="phase5-repeat-001"),
            actor="admin [key-test]",
        )
        second = service.run(
            definition.id,BenchmarkRunRequest(idempotency_key="phase5-repeat-002"),
            actor="admin [key-test]",
        )
        self.assertEqual(first.id,duplicate.id)
        self.assertFalse(first.reproducible)
        self.assertTrue(second.reproducible)
        self.assertEqual(second.reproduced_against_run_id,first.id)
        self.assertEqual(first.result_sha256,second.result_sha256)
        self.assertEqual(first.result.outcome,BenchmarkOutcome.BREACHSIGNAL_SUPERIOR)
        self.assertEqual(first.status,BenchmarkRunStatus.COMPLETED)

    def test_expectation_mismatch_is_explicit(self) -> None:
        db = self._db()
        reference = self._reference(db)
        payload = self._payload(reference.id).model_copy(deep=True)
        payload.expected_outcome=BenchmarkOutcome.EQUIVALENT
        service = BenchmarkRegistryService(db)
        definition = service.register(payload,actor="admin [key-test]")
        run = service.run(
            definition.id,BenchmarkRunRequest(idempotency_key="phase5-mismatch-001"),
            actor="admin [key-test]",
        )
        self.assertEqual(run.status,BenchmarkRunStatus.EXPECTATION_MISMATCH)
        self.assertFalse(run.result.expected_outcome_match)

    def test_reproduced_benchmark_promotes_fixture_scoped_superior(self) -> None:
        db = self._db()
        reference = self._reference(db)
        bench = BenchmarkRegistryService(db)
        definition = bench.register(self._payload(reference.id),actor="admin [key-test]")
        bench.run(
            definition.id,BenchmarkRunRequest(idempotency_key="phase5-superior-001"),
            actor="admin [key-test]",
        )
        reproduced = bench.run(
            definition.id,BenchmarkRunRequest(idempotency_key="phase5-superior-002"),
            actor="admin [key-test]",
        )
        ref_ev = self._evidence(
            db,source_id=self._source(db,"reference").id,
            capability_id=reference.id,statement="Reference behavior reproduced",
        )
        bs_ev = self._evidence(
            db,source_id=self._source(db,"breachsignal").id,
            capability_id="OVP-05",statement="BreachSignal behavior reproduced",
        )
        mapping = CapabilityMappingService(db).create(
            CapabilityMappingCreate(
                reference_capability_id=reference.id,
                breachsignal_capability_ids=["OVP-05"],
                benchmark_run_ids=[reproduced.id],
                dimensions=[MappingDimensionInput(
                    dimension=ComparisonDimension.PERFORMANCE_RESOURCES,
                    state=DimensionComparisonState.BREACHSIGNAL_SUPERIOR,
                    material=True,reference_evidence_ids=[ref_ev.evidence.id],
                    breachsignal_evidence_ids=[bs_ev.evidence.id],
                    explanation="Reproduced fixture shows higher bounded score.",
                )],
            ),actor="admin [key-test]",
        )
        self.assertEqual(mapping.verdict,ComparisonVerdict.SUPERIOR)
        self.assertEqual(mapping.benchmark_ids,[reproduced.id])
        self.assertGreaterEqual(mapping.confidence,0.85)

    def test_backup_restore_preserves_benchmark(self) -> None:
        db = self._db()
        reference = self._reference(db)
        service = BenchmarkRegistryService(db)
        definition = service.register(self._payload(reference.id),actor="admin [key-test]")
        run = service.run(
            definition.id,BenchmarkRunRequest(idempotency_key="phase5-backup-001"),
            actor="admin [key-test]",
        )
        backup = self.root / "backup"
        self.assertTrue(db.backup(backup)["integrity"]["valid"])
        self.assertTrue(db.verify_backup(backup)["valid"])
        restored = self.root / "restored.db"
        self.assertTrue(db.restore(backup,restored)["restored"])
        service2 = BenchmarkRegistryService(
            Database(restored,self.root/"restored-audit.jsonl")
        )
        service2.db.init()
        self.assertIsNotNone(service2.get(definition.id))
        run2 = service2.get_run(run.id)
        self.assertIsNotNone(run2)
        assert run2 is not None
        self.assertEqual(run2.result_sha256,run.result_sha256)

    def test_api_admin_mutation_viewer_readback(self) -> None:
        db = self._db()
        reference = self._reference(db)
        payload=self._payload(reference.id).model_dump(mode="json")
        with TestServer(
            db_path=self.db_path,audit_log_path=self.audit_path,seed_demo_data=False
        ) as server:
            viewer = server.request(
                "/api/admin/keys",method="POST",
                body={"label":"benchmark-viewer","role":"viewer"},
            )
            self.assertEqual(viewer.status,201,viewer.text)
            key = viewer.json()["api_key"]
            denied = server.request(
                "/api/cci/benchmarks",method="POST",body=payload,key=key
            )
            self.assertEqual(denied.status,403)
            created = server.request("/api/cci/benchmarks",method="POST",body=payload)
            self.assertEqual(created.status,201,created.text)
            benchmark_id = created.json()["id"]
            first=server.request(
                f"/api/cci/benchmarks/{benchmark_id}/runs",method="POST",
                body={"idempotency_key":"phase5-api-001"},
            )
            self.assertEqual(first.status,201,first.text)
            second=server.request(
                f"/api/cci/benchmarks/{benchmark_id}/runs",method="POST",
                body={"idempotency_key":"phase5-api-002"},
            )
            self.assertEqual(second.status,201,second.text)
            self.assertTrue(second.json()["reproducible"])
            summary = server.request("/api/cci/benchmarks/summary",key=key)
            self.assertEqual(summary.status,200,summary.text)
            self.assertEqual(summary.json()["schema_version"],18)
            self.assertEqual(summary.json()["reproducible_runs"],1)


if __name__ == "__main__":
    unittest.main()
