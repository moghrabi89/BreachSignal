from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from backend.cci.contracts import (
    CapabilityCreate,
    CapabilityMappingCreate,
    ClaimClassification,
    ComparativeScoreRequest,
    ComparisonDimension,
    DimensionComparisonState,
    EvidenceExtractionMethod,
    EvidenceImportRequest,
    MappingDimensionInput,
    ReferenceSourceCreate,
    ScoreRegressionState,
    ScoreState,
    SourceAccessClass,
    SourceType,
)
from backend.cci.evidence import EvidenceIntakeService
from backend.cci.mapper import CapabilityMappingService
from backend.cci.ontology import CapabilityOntologyService
from backend.cci.registry import SourceRegistryService
from backend.cci.scoring import PROFILE_VERSION, ComparativeScoringService
from backend.database import SCHEMA_VERSION, Database
from tests.support import TestServer

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "cci"


class CciScoringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-cci-score-")
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "cci.db"
        self.audit_path = self.root / "audit.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _db(self) -> Database:
        db = Database(self.db_path, self.audit_path)
        db.init()
        return db

    @staticmethod
    def _reference(db: Database):
        return CapabilityOntologyService(db).create(
            CapabilityCreate(
                canonical_name="Reference Comparative Scoring Capability",
                version="1.0",
                behavior_scope="Synthetic Phase 6 comparison reference.",
                parent_id="OVP-05",
                ovp_class_id="OVP-05",
                aliases=["Reference Comparative Score"],
            ),
            actor="admin [key-test]",
        )

    @staticmethod
    def _source(db: Database, suffix: str):
        return SourceRegistryService(db).register_source(
            ReferenceSourceCreate(
                name=f"Phase 6 {suffix}",
                source_type=SourceType.AUTHORIZED_ENVIRONMENT,
                access_class=SourceAccessClass.AUTHORIZED_OBSERVED_ENV,
                canonical_reference=f"urn:breachsignal:phase6:{suffix}",
                provenance=f"Deterministic Phase 6 {suffix} fixture",
            ),
            actor="admin [key-test]",
        )

    @staticmethod
    def _evidence(
        db: Database,
        *,
        source_id: str,
        capability_id: str,
        statement: str,
    ):
        return EvidenceIntakeService(db).import_evidence(
            EvidenceImportRequest(
                source_id=source_id,
                capability_id=capability_id,
                statement=statement,
                classification=ClaimClassification.REPRODUCED_BEHAVIOR,
                content="deterministic reproduced Phase 6 evidence",
                extraction_method=EvidenceExtractionMethod.REPRODUCED_FIXTURE,
                effective_at=datetime.now(UTC),
            ),
            actor="admin [key-test]",
        )

    def _mapping(
        self,
        db: Database,
        *,
        overrides: dict[ComparisonDimension, DimensionComparisonState] | None = None,
        supersedes_mapping_id: str | None = None,
    ):
        reference = self._reference(db)
        reference_source = self._source(db, "reference")
        breachsignal_source = self._source(db, "breachsignal")
        ref_ev = self._evidence(
            db,
            source_id=reference_source.id,
            capability_id=reference.id,
            statement="Reference Phase 6 behavior reproduced",
        )
        bs_ev = self._evidence(
            db,
            source_id=breachsignal_source.id,
            capability_id="OVP-05",
            statement="BreachSignal Phase 6 behavior reproduced",
        )
        overrides = overrides or {}
        dimensions = []
        for dimension in ComparisonDimension:
            state = overrides.get(dimension, DimensionComparisonState.EQUIVALENT)
            dimensions.append(
                MappingDimensionInput(
                    dimension=dimension,
                    state=state,
                    material=True,
                    reference_evidence_ids=(
                        [] if state == DimensionComparisonState.UNKNOWN
                        else [ref_ev.evidence.id]
                    ),
                    breachsignal_evidence_ids=(
                        [] if state == DimensionComparisonState.UNKNOWN
                        else [bs_ev.evidence.id]
                    ),
                    contradicting_evidence_ids=[],
                    explanation=f"Phase 6 deterministic {dimension.value} fixture.",
                )
            )
        return CapabilityMappingService(db).create(
            CapabilityMappingCreate(
                reference_capability_id=reference.id,
                breachsignal_capability_ids=["OVP-05"],
                dimensions=dimensions,
                supersedes_mapping_id=supersedes_mapping_id,
            ),
            actor="admin [key-test]",
        )

    def test_fixture_declares_critical_unknown_fail_closed(self) -> None:
        raw = json.loads(
            (FIXTURES / "scoring_unknown_critical_v1.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(raw["profile_version"], PROFILE_VERSION)
        self.assertEqual(raw["expected_score_state"], "BLOCKED_UNVERIFIED")
        self.assertIsNone(raw["expected_aggregate_score"])

    def test_schema_v15_to_v16_preserves_prior_mapping_marker(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript(
            """
            CREATE TABLE cci_mappings (
                id TEXT PRIMARY KEY,
                marker TEXT NOT NULL
            );
            INSERT INTO cci_mappings VALUES ('map-v15','preserve-me');
            PRAGMA user_version=15;
            """
        )
        conn.close()

        db = Database(self.db_path, self.audit_path)
        db.init()
        with db._read() as migrated:
            version = int(migrated.execute("PRAGMA user_version").fetchone()[0])
            marker = migrated.execute(
                "SELECT marker FROM cci_mappings WHERE id='map-v15'"
            ).fetchone()
            tables = {
                str(row[0])
                for row in migrated.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertEqual(SCHEMA_VERSION, 16)
        self.assertEqual(version, 16)
        self.assertEqual(str(marker[0]), "preserve-me")
        self.assertIn("cci_scores", tables)
        self.assertIn("cci_snapshots", tables)
        for future in (
            "cci_material_deltas",
            "cci_roadmap_candidates",
            "cci_candidate_decisions",
        ):
            self.assertNotIn(future, tables)

    def test_complete_parity_score_is_50_with_full_coverage(self) -> None:
        db = self._db()
        mapping = self._mapping(db)
        score = ComparativeScoringService(db).create(
            ComparativeScoreRequest(mapping_id=mapping.id),
            actor="admin [key-test]",
        )
        self.assertEqual(score.score_state, ScoreState.COMPLETE)
        self.assertEqual(score.aggregate_score, 50.0)
        self.assertEqual(score.coverage_ratio, 1.0)
        self.assertEqual(score.critical_blockers, [])
        self.assertEqual(score.snapshot.regression_state, ScoreRegressionState.BASELINE)
        self.assertTrue(all(item.score == 50.0 for item in score.dimensions))

    def test_unknown_critical_dimension_withholds_aggregate(self) -> None:
        db = self._db()
        mapping = self._mapping(
            db,
            overrides={
                ComparisonDimension.SAFETY_GOVERNANCE:
                    DimensionComparisonState.UNKNOWN
            },
        )
        score = ComparativeScoringService(db).create(
            ComparativeScoreRequest(mapping_id=mapping.id),
            actor="admin [key-test]",
        )
        self.assertEqual(score.score_state, ScoreState.BLOCKED_UNVERIFIED)
        self.assertIsNone(score.aggregate_score)
        self.assertIn(
            ComparisonDimension.SAFETY_GOVERNANCE,
            score.critical_blockers,
        )
        safety = next(
            item
            for item in score.dimensions
            if item.dimension == ComparisonDimension.SAFETY_GOVERNANCE
        )
        self.assertIsNone(safety.score)
        self.assertEqual(safety.status.value, "UNVERIFIED")

    def test_unknown_noncritical_dimension_preserves_partial_coverage(self) -> None:
        db = self._db()
        mapping = self._mapping(
            db,
            overrides={
                ComparisonDimension.TRIGGER: DimensionComparisonState.UNKNOWN
            },
        )
        score = ComparativeScoringService(db).create(
            ComparativeScoreRequest(mapping_id=mapping.id),
            actor="admin [key-test]",
        )
        self.assertEqual(score.score_state, ScoreState.PARTIAL)
        self.assertEqual(score.aggregate_score, 50.0)
        self.assertGreater(score.coverage_ratio, 0.90)
        self.assertLess(score.coverage_ratio, 1.0)
        self.assertEqual(score.critical_blockers, [])

    def test_same_mapping_score_is_idempotent(self) -> None:
        db = self._db()
        mapping = self._mapping(db)
        service = ComparativeScoringService(db)
        first = service.create(
            ComparativeScoreRequest(mapping_id=mapping.id),
            actor="admin [key-test]",
        )
        second = service.create(
            ComparativeScoreRequest(mapping_id=mapping.id),
            actor="admin [key-test]",
        )
        self.assertEqual(first.id, second.id)
        self.assertEqual(first.snapshot.id, second.snapshot.id)
        self.assertEqual(first.snapshot.sequence_no, 1)

    def test_superseding_partial_mapping_records_regression(self) -> None:
        db = self._db()
        first_mapping = self._mapping(db)
        service = ComparativeScoringService(db)
        first = service.create(
            ComparativeScoreRequest(mapping_id=first_mapping.id),
            actor="admin [key-test]",
        )

        # Reuse the same reference capability/subject while creating the
        # successor directly from the first mapping's persisted evidence.
        first_dimensions = first_mapping.dimensions
        changed_dimensions = []
        for item in first_dimensions:
            changed_dimensions.append(
                MappingDimensionInput(
                    dimension=item.dimension,
                    state=(
                        DimensionComparisonState.PARTIAL
                        if item.dimension == ComparisonDimension.TRIGGER
                        else item.state
                    ),
                    material=item.material,
                    reference_evidence_ids=item.reference_evidence_ids,
                    breachsignal_evidence_ids=item.breachsignal_evidence_ids,
                    contradicting_evidence_ids=item.contradicting_evidence_ids,
                    explanation=f"Regression fixture {item.dimension.value}.",
                )
            )
        second_mapping = CapabilityMappingService(db).create(
            CapabilityMappingCreate(
                reference_capability_id=first_mapping.reference_capability.id,
                breachsignal_capability_ids=[
                    item.id for item in first_mapping.breachsignal_capabilities
                ],
                dimensions=changed_dimensions,
                supersedes_mapping_id=first_mapping.id,
            ),
            actor="admin [key-test]",
        )
        second = service.create(
            ComparativeScoreRequest(mapping_id=second_mapping.id),
            actor="admin [key-test]",
        )
        self.assertEqual(first.snapshot.sequence_no, 1)
        self.assertEqual(second.snapshot.sequence_no, 2)
        self.assertEqual(
            second.snapshot.regression_state,
            ScoreRegressionState.REGRESSED,
        )
        self.assertIn(
            ComparisonDimension.TRIGGER,
            second.snapshot.changed_dimensions,
        )
        self.assertLess(float(second.aggregate_score), float(first.aggregate_score))

    def test_backup_restore_preserves_score_and_snapshot(self) -> None:
        db = self._db()
        mapping = self._mapping(db)
        score = ComparativeScoringService(db).create(
            ComparativeScoreRequest(mapping_id=mapping.id),
            actor="admin [key-test]",
        )
        backup = self.root / "backup"
        self.assertTrue(db.backup(backup)["integrity"]["valid"])
        self.assertTrue(db.verify_backup(backup)["valid"])
        restored = self.root / "restored.db"
        self.assertTrue(db.restore(backup, restored)["restored"])
        restored_db = Database(restored, self.root / "restored-audit.jsonl")
        restored_db.init()
        loaded = ComparativeScoringService(restored_db).get(score.id)
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded.snapshot.id, score.snapshot.id)
        self.assertEqual(loaded.aggregate_score, score.aggregate_score)

    def test_api_admin_mutation_viewer_readback(self) -> None:
        db = self._db()
        mapping = self._mapping(db)
        with TestServer(
            db_path=self.db_path,
            audit_log_path=self.audit_path,
            seed_demo_data=False,
        ) as server:
            viewer = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "score-viewer", "role": "viewer"},
            )
            self.assertEqual(viewer.status, 201, viewer.text)
            viewer_key = viewer.json()["api_key"]
            denied = server.request(
                "/api/cci/scores",
                method="POST",
                body={"mapping_id": mapping.id},
                key=viewer_key,
            )
            self.assertEqual(denied.status, 403)

            created = server.request(
                "/api/cci/scores",
                method="POST",
                body={"mapping_id": mapping.id},
            )
            self.assertEqual(created.status, 201, created.text)
            score_id = created.json()["id"]

            listing = server.request("/api/cci/scores", key=viewer_key)
            self.assertEqual(listing.status, 200, listing.text)
            self.assertEqual(listing.json()["total"], 1)
            detail = server.request(f"/api/cci/scores/{score_id}", key=viewer_key)
            self.assertEqual(detail.status, 200, detail.text)
            summary = server.request("/api/cci/scores/summary", key=viewer_key)
            self.assertEqual(summary.status, 200, summary.text)
            self.assertEqual(summary.json()["schema_version"], 16)
            self.assertEqual(summary.json()["profile_version"], PROFILE_VERSION)


if __name__ == "__main__":
    unittest.main()
