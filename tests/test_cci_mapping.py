from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from backend.cci.contracts import (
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
from backend.cci.mapper import (
    CapabilityMappingService,
    MappingConflictError,
    MappingPolicyError,
)
from backend.cci.ontology import CapabilityOntologyService
from backend.cci.registry import SourceRegistryService
from backend.database import SCHEMA_VERSION, Database
from tests.support import TestServer

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "cci"


class CciCapabilityMappingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-cci-mapping-")
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "cci.db"
        self.audit_path = self.root / "audit.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _db(self) -> Database:
        db = Database(self.db_path, self.audit_path)
        db.init()
        return db

    def _reference_capability(self, db: Database):
        return CapabilityOntologyService(db).create(
            CapabilityCreate(
                canonical_name="Reference Application Mapping",
                version="1.0",
                behavior_scope="Reference product application surface mapping behavior.",
                parent_id="OVP-05",
                ovp_class_id="OVP-05",
                aliases=["Reference App Mapping"],
            ),
            actor="admin [key-test]",
        )

    def _source(self, db: Database, suffix: str):
        return SourceRegistryService(db).register_source(
            ReferenceSourceCreate(
                name=f"Authorized {suffix}",
                source_type=SourceType.AUTHORIZED_ENVIRONMENT,
                access_class=SourceAccessClass.AUTHORIZED_OBSERVED_ENV,
                canonical_reference=f"urn:breachsignal:phase4:{suffix}",
                provenance=f"Authorized deterministic Phase 4 {suffix} fixture",
            ),
            actor="admin [key-test]",
        )

    def _evidence(
        self,
        db: Database,
        *,
        source_id: str,
        capability_id: str,
        statement: str,
        content: str,
        classification: ClaimClassification = ClaimClassification.REPRODUCED_BEHAVIOR,
        effective_at: datetime | None = None,
    ):
        if effective_at is None:
            effective_at = datetime.now(UTC)
        method = (
            EvidenceExtractionMethod.REPRODUCED_FIXTURE
            if classification == ClaimClassification.REPRODUCED_BEHAVIOR
            else EvidenceExtractionMethod.AUTHORIZED_OBSERVATION
        )
        return EvidenceIntakeService(db).import_evidence(
            EvidenceImportRequest(
                source_id=source_id,
                capability_id=capability_id,
                statement=statement,
                classification=classification,
                content=content,
                extraction_method=method,
                effective_at=effective_at,
            ),
            actor="admin [key-test]",
        )

    def _strong_fixture(self, db: Database):
        reference = self._reference_capability(db)
        reference_source = self._source(db, "reference")
        breachsignal_source = self._source(db, "breachsignal")
        reference_evidence = self._evidence(
            db,
            source_id=reference_source.id,
            capability_id=reference.id,
            statement="Reference capability reproduced",
            content="reference mapping behavior reproduced deterministically",
        )
        breachsignal_evidence = self._evidence(
            db,
            source_id=breachsignal_source.id,
            capability_id="OVP-05",
            statement="BreachSignal capability reproduced",
            content="BreachSignal mapping behavior reproduced deterministically",
        )
        return reference, reference_evidence, breachsignal_evidence

    @staticmethod
    def _dimension(
        reference_evidence_id: str,
        breachsignal_evidence_id: str,
        *,
        dimension: ComparisonDimension = ComparisonDimension.EXECUTION_MECHANISM,
        state: DimensionComparisonState = DimensionComparisonState.EQUIVALENT,
        contradicting: list[str] | None = None,
        explanation: str = "Deterministic fixture comparison.",
    ) -> MappingDimensionInput:
        return MappingDimensionInput(
            dimension=dimension,
            state=state,
            material=True,
            reference_evidence_ids=[reference_evidence_id],
            breachsignal_evidence_ids=[breachsignal_evidence_id],
            contradicting_evidence_ids=contradicting or [],
            explanation=explanation,
        )

    def _mapping(
        self,
        reference_id: str,
        dimensions: list[MappingDimensionInput],
        *,
        supersedes_mapping_id: str | None = None,
    ) -> CapabilityMappingCreate:
        return CapabilityMappingCreate(
            reference_capability_id=reference_id,
            breachsignal_capability_ids=["OVP-05"],
            dimensions=dimensions,
            supersedes_mapping_id=supersedes_mapping_id,
        )

    def test_phase4_fixture_vocabulary_is_fail_honest(self) -> None:
        fixture = json.loads(
            (FIXTURES / "mapping_verdicts_v1.json").read_text(encoding="utf-8")
        )
        verdicts = {item["name"]: item["expected_verdict"] for item in fixture["scenarios"]}
        self.assertEqual(verdicts["all_equivalent_strong_current"], "PARITY")
        self.assertEqual(verdicts["mixed_equivalent_partial"], "PARTIAL")
        self.assertEqual(verdicts["all_absent_verified_strong_current"], "GAP")
        self.assertEqual(verdicts["unknown_dimension"], "UNVERIFIED")
        self.assertEqual(verdicts["material_contradiction"], "UNVERIFIED")
        self.assertFalse(fixture["rules"]["superior_without_benchmark"])

    def test_schema_v13_to_current_preserves_existing_evidence_row(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript(
            """
            CREATE TABLE cci_capabilities (
                id TEXT PRIMARY KEY,
                natural_key TEXT NOT NULL UNIQUE,
                canonical_name TEXT NOT NULL,
                normalized_name TEXT NOT NULL,
                version TEXT NOT NULL,
                behavior_scope TEXT NOT NULL,
                parent_id TEXT,
                ovp_class_id TEXT NOT NULL,
                immutable_ovp_root INTEGER NOT NULL DEFAULT 0,
                description TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            INSERT INTO cci_capabilities VALUES (
                'OVP-05','root-05','Application Surface Mapping',
                'application surface mapping','1.0','Application Surface Mapping',
                NULL,'OVP-05',1,'root','system',
                '2026-11-08T00:00:00+00:00','2026-11-08T00:00:00+00:00'
            );
            CREATE TABLE cci_evidence (
                id TEXT PRIMARY KEY,
                marker TEXT NOT NULL
            );
            INSERT INTO cci_evidence VALUES ('evidence-v13','preserve-me');
            PRAGMA user_version=13;
            """
        )
        conn.close()

        db = Database(self.db_path, self.audit_path)
        db.init()
        with db._read() as migrated:
            version = int(migrated.execute("PRAGMA user_version").fetchone()[0])
            row = migrated.execute(
                "SELECT marker FROM cci_evidence WHERE id='evidence-v13'"
            ).fetchone()
            tables = {
                str(item[0])
                for item in migrated.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertEqual(SCHEMA_VERSION, 17)
        self.assertEqual(version, 17)
        self.assertEqual(str(row[0]), "preserve-me")
        self.assertIn("cci_mappings", tables)
        self.assertIn("cci_benchmark_definitions", tables)
        self.assertIn("cci_benchmark_runs", tables)
        self.assertIn("cci_benchmark_results", tables)
        self.assertIn("cci_scores", tables)
        self.assertIn("cci_snapshots", tables)
        self.assertIn("cci_material_deltas", tables)
        for future in (
            "cci_roadmap_candidates",
            "cci_candidate_decisions",
        ):
            self.assertNotIn(future, tables)

    def test_strong_current_equivalence_yields_parity(self) -> None:
        db = self._db()
        reference, ref_ev, bs_ev = self._strong_fixture(db)
        mapping = CapabilityMappingService(db).create(
            self._mapping(
                reference.id,
                [self._dimension(ref_ev.evidence.id, bs_ev.evidence.id)],
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(mapping.verdict, ComparisonVerdict.PARITY)
        self.assertGreaterEqual(mapping.confidence, 0.75)
        self.assertEqual(mapping.freshness_state.value, "CURRENT")
        self.assertFalse(mapping.material_contradiction_open)
        self.assertEqual(mapping.enrichment_plan, [])

    def test_mixed_equivalent_and_partial_yields_partial(self) -> None:
        db = self._db()
        reference, ref_ev, bs_ev = self._strong_fixture(db)
        mapping = CapabilityMappingService(db).create(
            self._mapping(
                reference.id,
                [
                    self._dimension(
                        ref_ev.evidence.id,
                        bs_ev.evidence.id,
                        dimension=ComparisonDimension.EXECUTION_MECHANISM,
                    ),
                    self._dimension(
                        ref_ev.evidence.id,
                        bs_ev.evidence.id,
                        dimension=ComparisonDimension.OPERATOR_VISIBILITY,
                        state=DimensionComparisonState.PARTIAL,
                    ),
                ],
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(mapping.verdict, ComparisonVerdict.PARTIAL)

    def test_verified_absence_on_all_material_dimensions_yields_gap(self) -> None:
        db = self._db()
        reference, ref_ev, bs_ev = self._strong_fixture(db)
        mapping = CapabilityMappingService(db).create(
            self._mapping(
                reference.id,
                [
                    self._dimension(
                        ref_ev.evidence.id,
                        bs_ev.evidence.id,
                        state=DimensionComparisonState.ABSENT_VERIFIED,
                        explanation="Authorized reproduced fixture verifies insufficiency.",
                    )
                ],
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(mapping.verdict, ComparisonVerdict.GAP)
        self.assertGreaterEqual(mapping.confidence, 0.75)

    def test_unknown_never_becomes_gap(self) -> None:
        db = self._db()
        reference, ref_ev, bs_ev = self._strong_fixture(db)
        dimension = MappingDimensionInput(
            dimension=ComparisonDimension.DECISION_LOGIC,
            state=DimensionComparisonState.UNKNOWN,
            material=True,
            reference_evidence_ids=[ref_ev.evidence.id],
            breachsignal_evidence_ids=[],
            explanation="BreachSignal side remains unknown.",
        )
        mapping = CapabilityMappingService(db).create(
            self._mapping(reference.id, [dimension]),
            actor="admin [key-test]",
        )
        self.assertEqual(mapping.verdict, ComparisonVerdict.UNVERIFIED)
        self.assertTrue(
            any(item.rule_id == "CCI_CLOSE_UNKNOWN_DIMENSION" for item in mapping.enrichment_plan)
        )

    def test_superior_candidate_is_blocked_until_phase5_benchmark(self) -> None:
        db = self._db()
        reference, ref_ev, bs_ev = self._strong_fixture(db)
        mapping = CapabilityMappingService(db).create(
            self._mapping(
                reference.id,
                [
                    self._dimension(
                        ref_ev.evidence.id,
                        bs_ev.evidence.id,
                        state=DimensionComparisonState.BREACHSIGNAL_SUPERIOR,
                    )
                ],
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(mapping.verdict, ComparisonVerdict.UNVERIFIED)
        self.assertEqual(mapping.benchmark_ids, [])
        self.assertTrue(
            any(
                item.rule_id == "CCI_REQUIRE_REPRODUCIBLE_BENCHMARK"
                and not item.execution_authorized
                for item in mapping.enrichment_plan
            )
        )

    def test_material_contradiction_is_first_enrichment_priority(self) -> None:
        db = self._db()
        reference, ref_ev, bs_ev = self._strong_fixture(db)
        contradiction = self._evidence(
            db,
            source_id=self._source(db, "contradiction").id,
            capability_id=reference.id,
            statement="Contradicting reference observation",
            content="independent fixture contradicts the compared behavior",
        )
        mapping = CapabilityMappingService(db).create(
            self._mapping(
                reference.id,
                [
                    self._dimension(
                        ref_ev.evidence.id,
                        bs_ev.evidence.id,
                        contradicting=[contradiction.evidence.id],
                    )
                ],
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(mapping.verdict, ComparisonVerdict.UNVERIFIED)
        self.assertTrue(mapping.material_contradiction_open)
        self.assertEqual(
            mapping.enrichment_plan[0].rule_id,
            "CCI_RESOLVE_MATERIAL_CONTRADICTION",
        )
        self.assertFalse(mapping.enrichment_plan[0].execution_authorized)

    def test_stale_evidence_forces_unverified_and_revalidation(self) -> None:
        db = self._db()
        reference = self._reference_capability(db)
        old_source = self._source(db, "old-reference")
        bs_source = self._source(db, "current-bs")
        old = self._evidence(
            db,
            source_id=old_source.id,
            capability_id=reference.id,
            statement="Old reference behavior",
            content="old authorized observation",
            classification=ClaimClassification.OBSERVED_FACT,
            effective_at=datetime.now(UTC) - timedelta(days=90),
        )
        current = self._evidence(
            db,
            source_id=bs_source.id,
            capability_id="OVP-05",
            statement="Current BreachSignal behavior",
            content="current authorized observation",
            classification=ClaimClassification.OBSERVED_FACT,
        )
        mapping = CapabilityMappingService(db).create(
            self._mapping(
                reference.id,
                [self._dimension(old.evidence.id, current.evidence.id)],
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(mapping.verdict, ComparisonVerdict.UNVERIFIED)
        self.assertEqual(mapping.freshness_state.value, "STALE")
        self.assertTrue(
            any(
                item.rule_id == "CCI_REVALIDATE_STALE_OR_UNKNOWN"
                for item in mapping.enrichment_plan
            )
        )

    def test_evidence_capability_mismatch_fails_closed(self) -> None:
        db = self._db()
        reference, ref_ev, bs_ev = self._strong_fixture(db)
        wrong = MappingDimensionInput(
            dimension=ComparisonDimension.INPUTS,
            state=DimensionComparisonState.EQUIVALENT,
            material=True,
            reference_evidence_ids=[bs_ev.evidence.id],
            breachsignal_evidence_ids=[ref_ev.evidence.id],
            explanation="Deliberate mismatch.",
        )
        with self.assertRaises(MappingPolicyError):
            CapabilityMappingService(db).create(
                self._mapping(reference.id, [wrong]),
                actor="admin [key-test]",
            )

    def test_supersession_preserves_history_and_prevents_fork(self) -> None:
        db = self._db()
        reference, ref_ev, bs_ev = self._strong_fixture(db)
        service = CapabilityMappingService(db)
        first = service.create(
            self._mapping(
                reference.id,
                [
                    self._dimension(
                        ref_ev.evidence.id,
                        bs_ev.evidence.id,
                        explanation="First mapping snapshot.",
                    )
                ],
            ),
            actor="admin [key-test]",
        )
        second = service.create(
            self._mapping(
                reference.id,
                [
                    self._dimension(
                        ref_ev.evidence.id,
                        bs_ev.evidence.id,
                        explanation="Second mapping snapshot after review.",
                    )
                ],
                supersedes_mapping_id=first.id,
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(second.supersedes_mapping_id, first.id)
        self.assertIsNotNone(service.get(first.id))
        self.assertEqual(service.list(active_only=True).total, 1)
        self.assertEqual(service.summary().total_mappings, 2)
        self.assertEqual(service.summary().active_mappings, 1)

        with self.assertRaises(MappingConflictError):
            service.create(
                self._mapping(
                    reference.id,
                    [
                        self._dimension(
                            ref_ev.evidence.id,
                            bs_ev.evidence.id,
                            explanation="Forked supersession must fail.",
                        )
                    ],
                    supersedes_mapping_id=first.id,
                ),
                actor="admin [key-test]",
            )

    def test_backup_restore_preserves_mapping_and_evidence_links(self) -> None:
        db = self._db()
        reference, ref_ev, bs_ev = self._strong_fixture(db)
        created = CapabilityMappingService(db).create(
            self._mapping(
                reference.id,
                [self._dimension(ref_ev.evidence.id, bs_ev.evidence.id)],
            ),
            actor="admin [key-test]",
        )
        backup_dir = self.root / "backup"
        self.assertTrue(db.backup(backup_dir)["integrity"]["valid"])
        self.assertTrue(db.verify_backup(backup_dir)["valid"])
        restored_path = self.root / "restored.db"
        self.assertTrue(db.restore(backup_dir, restored_path)["restored"])
        restored_db = Database(restored_path, self.root / "restored-audit.jsonl")
        restored_db.init()
        restored = CapabilityMappingService(restored_db).get(created.id)
        self.assertIsNotNone(restored)
        assert restored is not None
        self.assertEqual(restored.verdict, ComparisonVerdict.PARITY)
        self.assertEqual(
            set(restored.supporting_evidence_ids),
            {ref_ev.evidence.id, bs_ev.evidence.id},
        )

    def test_api_admin_create_viewer_read_and_matrix_summary(self) -> None:
        db = self._db()
        reference, ref_ev, bs_ev = self._strong_fixture(db)
        payload = self._mapping(
            reference.id,
            [self._dimension(ref_ev.evidence.id, bs_ev.evidence.id)],
        ).model_dump(mode="json")

        with TestServer(
            db_path=self.db_path,
            audit_log_path=self.audit_path,
            seed_demo_data=False,
        ) as server:
            viewer_res = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "mapping-viewer", "role": "viewer"},
            )
            self.assertEqual(viewer_res.status, 201, viewer_res.text)
            viewer_key = viewer_res.json()["api_key"]

            denied = server.request(
                "/api/cci/mappings",
                method="POST",
                body=payload,
                key=viewer_key,
            )
            self.assertEqual(denied.status, 403)

            created = server.request(
                "/api/cci/mappings",
                method="POST",
                body=payload,
            )
            self.assertEqual(created.status, 201, created.text)
            self.assertEqual(created.json()["verdict"], "PARITY")
            mapping_id = created.json()["id"]

            listing = server.request("/api/cci/mappings", key=viewer_key)
            self.assertEqual(listing.status, 200, listing.text)
            self.assertEqual(listing.json()["total"], 1)
            detail = server.request(
                f"/api/cci/mappings/{mapping_id}",
                key=viewer_key,
            )
            self.assertEqual(detail.status, 200, detail.text)
            summary = server.request("/api/cci/mappings/summary", key=viewer_key)
            self.assertEqual(summary.status, 200, summary.text)
            self.assertEqual(summary.json()["active_mappings"], 1)
            self.assertEqual(summary.json()["by_verdict"]["PARITY"], 1)
            self.assertEqual(summary.json()["schema_version"], 17)


if __name__ == "__main__":
    unittest.main()
