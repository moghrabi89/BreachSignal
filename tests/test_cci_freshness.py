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
    DimensionComparisonState,
    EvidenceExtractionMethod,
    EvidenceImportRequest,
    FreshnessSaturationState,
    MappingDimensionInput,
    MaterialDeltaType,
    ReferenceSourceCreate,
    SourceAccessClass,
    SourceHealthObservationRequest,
    SourceHealthState,
    SourceType,
)
from backend.cci.evidence import EvidenceIntakeService
from backend.cci.freshness import FreshnessDeltaService
from backend.cci.mapper import CapabilityMappingService
from backend.cci.ontology import CapabilityOntologyService
from backend.cci.registry import SourceRegistryService
from backend.cci.source_policy import source_ttl_days
from backend.database import SCHEMA_VERSION, Database
from tests.support import TestServer

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "cci"


class CciFreshnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-cci-fresh-")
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
    def _source(db: Database, suffix: str = "reference"):
        return SourceRegistryService(db).register_source(
            ReferenceSourceCreate(
                name=f"Phase 7 {suffix}",
                source_type=SourceType.AUTHORIZED_ENVIRONMENT,
                access_class=SourceAccessClass.AUTHORIZED_OBSERVED_ENV,
                canonical_reference=f"urn:breachsignal:phase7:{suffix}",
                provenance=f"Deterministic Phase 7 {suffix} fixture",
            ),
            actor="admin [key-test]",
        )

    @staticmethod
    def _reference(db: Database):
        return CapabilityOntologyService(db).create(
            CapabilityCreate(
                canonical_name="Reference Freshness Capability",
                version="1.0",
                behavior_scope="Synthetic Phase 7 reference freshness behavior.",
                parent_id="OVP-05",
                ovp_class_id="OVP-05",
                aliases=["Reference Freshness"],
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
        effective_at: datetime,
    ):
        return EvidenceIntakeService(db).import_evidence(
            EvidenceImportRequest(
                source_id=source_id,
                capability_id=capability_id,
                statement=statement,
                classification=ClaimClassification.REPRODUCED_BEHAVIOR,
                content="deterministic reproduced Phase 7 evidence",
                extraction_method=EvidenceExtractionMethod.REPRODUCED_FIXTURE,
                effective_at=effective_at,
            ),
            actor="admin [key-test]",
        )

    def test_fixture_and_frozen_ttl_policy(self) -> None:
        raw = json.loads(
            (FIXTURES / "freshness_unavailable_v1.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(raw["fixture_id"], "CCI-FIX-010")
        self.assertFalse(raw["expected_false_absence"])
        self.assertEqual(
            source_ttl_days(
                {
                    "access_class": "AUTHORIZED_OBSERVED_ENV",
                    "source_type": "AUTHORIZED_ENVIRONMENT",
                }
            ),
            30,
        )
        self.assertEqual(
            source_ttl_days(
                {
                    "access_class": "PUBLIC_STANDARD_RESEARCH",
                    "source_type": "RESEARCH",
                }
            ),
            365,
        )
        self.assertEqual(
            source_ttl_days(
                {
                    "access_class": "PUBLIC_PRIMARY",
                    "source_type": "DOCUMENTATION",
                }
            ),
            60,
        )

    def test_schema_v16_to_current_preserves_delta_and_adds_phase8(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript(
            """
            CREATE TABLE cci_scores (id TEXT PRIMARY KEY, marker TEXT NOT NULL);
            INSERT INTO cci_scores VALUES ('score-v16','preserve-me');
            PRAGMA user_version=16;
            """
        )
        conn.close()
        db = Database(self.db_path, self.audit_path)
        db.init()
        with db._read() as migrated:
            version = int(migrated.execute("PRAGMA user_version").fetchone()[0])
            marker = migrated.execute(
                "SELECT marker FROM cci_scores WHERE id='score-v16'"
            ).fetchone()
            tables = {
                str(row[0])
                for row in migrated.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertEqual(SCHEMA_VERSION, 18)
        self.assertEqual(version, 18)
        self.assertEqual(str(marker[0]), "preserve-me")
        self.assertIn("cci_material_deltas", tables)
        self.assertIn("cci_roadmap_candidates", tables)
        self.assertIn("cci_candidate_decisions", tables)

    def test_unavailable_source_downgrades_evidence_without_false_gap(self) -> None:
        db = self._db()
        source = self._source(db)
        reference = self._reference(db)
        now = datetime.now(UTC).replace(microsecond=0)
        ref_ev = self._evidence(
            db,
            source_id=source.id,
            capability_id=reference.id,
            statement="Reference behavior is reproduced",
            effective_at=now,
        )
        bs_source = self._source(db, "breachsignal")
        bs_ev = self._evidence(
            db,
            source_id=bs_source.id,
            capability_id="OVP-05",
            statement="BreachSignal behavior is reproduced",
            effective_at=now,
        )
        mapping = CapabilityMappingService(db).create(
            CapabilityMappingCreate(
                reference_capability_id=reference.id,
                breachsignal_capability_ids=["OVP-05"],
                dimensions=[
                    MappingDimensionInput(
                        dimension=ComparisonDimension.EXECUTION_MECHANISM,
                        state=DimensionComparisonState.EQUIVALENT,
                        material=True,
                        reference_evidence_ids=[ref_ev.evidence.id],
                        breachsignal_evidence_ids=[bs_ev.evidence.id],
                        contradicting_evidence_ids=[],
                        explanation="Phase 7 current parity fixture.",
                    )
                ],
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(mapping.verdict.value, "PARITY")
        original_confidence = ref_ev.evidence.confidence

        service = FreshnessDeltaService(db)
        observed = service.observe_source(
            source.id,
            SourceHealthObservationRequest(
                health_state=SourceHealthState.UNAVAILABLE,
                successful_read=False,
            ),
            actor="admin [key-test]",
            now=now + timedelta(minutes=1),
        )
        self.assertEqual(observed.source.health_state, SourceHealthState.UNAVAILABLE)
        self.assertEqual(observed.source.freshness_state.value, "STALE")
        self.assertTrue(observed.material_change)
        assert observed.delta is not None
        self.assertEqual(observed.delta.delta_type, MaterialDeltaType.SOURCE_HEALTH)
        self.assertEqual(observed.delta.revalidation_rule_id, "CCI_REFRESH_SOURCE")

        sweep = service.sweep(
            actor="admin [key-test]",
            now=now + timedelta(minutes=2),
        )
        stale = EvidenceIntakeService(db).get_evidence(ref_ev.evidence.id)
        self.assertIsNotNone(stale)
        assert stale is not None
        self.assertEqual(stale.freshness_state.value, "STALE")
        self.assertLess(stale.confidence, original_confidence)
        claim = EvidenceIntakeService(db).get_claim(ref_ev.claim.id)
        self.assertIsNotNone(claim)
        assert claim is not None
        self.assertEqual(claim.freshness_state.value, "STALE")
        with db._read() as conn:
            gap_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM cci_mappings WHERE verdict='GAP'"
                ).fetchone()[0]
            )
            revision_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM cci_source_revisions WHERE source_id=?",
                    (source.id,),
                ).fetchone()[0]
            )
        self.assertEqual(gap_count, 0)
        self.assertEqual(revision_count, 2)
        self.assertGreaterEqual(sweep.created_material_deltas, 1)
        self.assertEqual(sweep.saturation_state, FreshnessSaturationState.ACTIVE)

    def test_timestamp_only_success_refresh_does_not_create_delta_churn(self) -> None:
        db = self._db()
        source = self._source(db)
        service = FreshnessDeltaService(db)
        now = datetime.now(UTC).replace(microsecond=0)
        first = service.observe_source(
            source.id,
            SourceHealthObservationRequest(
                health_state=SourceHealthState.HEALTHY,
                successful_read=True,
            ),
            actor="admin [key-test]",
            now=now,
        )
        self.assertTrue(first.material_change)
        count_before = service.summary().material_deltas
        second = service.observe_source(
            source.id,
            SourceHealthObservationRequest(
                health_state=SourceHealthState.HEALTHY,
                successful_read=True,
            ),
            actor="admin [key-test]",
            now=now + timedelta(minutes=5),
        )
        self.assertFalse(second.material_change)
        self.assertIsNone(second.delta)
        self.assertEqual(service.summary().material_deltas, count_before)

    def test_clean_three_pivot_sweep_saturates_and_deduplicates(self) -> None:
        db = self._db()
        source = self._source(db)
        now = datetime.now(UTC).replace(microsecond=0)
        service = FreshnessDeltaService(db)
        service.observe_source(
            source.id,
            SourceHealthObservationRequest(
                health_state=SourceHealthState.HEALTHY,
                successful_read=True,
            ),
            actor="admin [key-test]",
            now=now,
        )
        first = service.sweep(
            actor="admin [key-test]",
            now=now + timedelta(minutes=1),
        )
        self.assertEqual(first.saturation_state, FreshnessSaturationState.SATURATED)
        self.assertEqual(first.no_yield_pivots, 3)
        saturation_before = service.summary().saturation_markers
        second = service.sweep(
            actor="admin [key-test]",
            now=now + timedelta(minutes=2),
        )
        self.assertEqual(second.saturation_state, FreshnessSaturationState.SATURATED)
        self.assertGreaterEqual(second.deduplicated_deltas, 1)
        self.assertEqual(service.summary().saturation_markers, saturation_before)

    def test_ttl_expiry_schedules_revalidation(self) -> None:
        db = self._db()
        source = self._source(db)
        now = datetime.now(UTC).replace(microsecond=0)
        evidence = self._evidence(
            db,
            source_id=source.id,
            capability_id="OVP-05",
            statement="TTL expiry fixture",
            effective_at=now,
        )
        service = FreshnessDeltaService(db)
        result = service.sweep(
            actor="admin [key-test]",
            now=now + timedelta(days=31),
        )
        stale = EvidenceIntakeService(db).get_evidence(evidence.evidence.id)
        self.assertIsNotNone(stale)
        assert stale is not None
        self.assertEqual(stale.freshness_state.value, "STALE")
        evidence_delta = next(
            item
            for item in service.list(material_only=True).items
            if item.delta_type == MaterialDeltaType.EVIDENCE_FRESHNESS
        )
        self.assertEqual(
            evidence_delta.revalidation_rule_id,
            "CCI_REVALIDATE_STALE_OR_UNKNOWN",
        )
        self.assertIsNotNone(evidence_delta.revalidation_due_at)
        self.assertGreaterEqual(result.scheduled_revalidations, 1)

    def test_backup_restore_and_api_rbac(self) -> None:
        db = self._db()
        source = self._source(db)
        service = FreshnessDeltaService(db)
        service.observe_source(
            source.id,
            SourceHealthObservationRequest(
                health_state=SourceHealthState.UNAVAILABLE,
                successful_read=False,
            ),
            actor="admin [key-test]",
        )
        backup = self.root / "backup"
        self.assertTrue(db.backup(backup)["integrity"]["valid"])
        restored = self.root / "restored.db"
        self.assertTrue(db.restore(backup, restored)["restored"])
        restored_db = Database(restored, self.root / "restored-audit.jsonl")
        restored_db.init()
        self.assertEqual(
            FreshnessDeltaService(restored_db).summary().material_deltas,
            1,
        )

        with TestServer(
            db_path=self.db_path,
            audit_log_path=self.audit_path,
            seed_demo_data=False,
        ) as server:
            viewer = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "delta-viewer", "role": "viewer"},
            )
            self.assertEqual(viewer.status, 201, viewer.text)
            viewer_key = viewer.json()["api_key"]

            denied = server.request(
                "/api/cci/freshness/sweep",
                method="POST",
                key=viewer_key,
            )
            self.assertEqual(denied.status, 403)
            listing = server.request("/api/cci/deltas", key=viewer_key)
            self.assertEqual(listing.status, 200, listing.text)
            summary = server.request("/api/cci/deltas/summary", key=viewer_key)
            self.assertEqual(summary.status, 200, summary.text)
            self.assertEqual(summary.json()["schema_version"], 18)
            observed = server.request(
                f"/api/cci/freshness/sources/{source.id}/observe",
                method="POST",
                body={"health_state": "DEGRADED", "successful_read": False},
            )
            self.assertEqual(observed.status, 200, observed.text)


if __name__ == "__main__":
    unittest.main()
