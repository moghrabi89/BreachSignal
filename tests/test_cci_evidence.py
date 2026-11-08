from __future__ import annotations

import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from backend.cci.contracts import (
    ClaimClassification,
    ContradictionResolutionRequest,
    EvidenceContentFormat,
    EvidenceExtractionMethod,
    EvidenceImportRequest,
    ReferenceSourceCreate,
    SourceAccessClass,
    SourceType,
)
from backend.cci.evidence import (
    EvidenceConflictError,
    EvidenceIntakeService,
    EvidencePolicyError,
)
from backend.cci.registry import SourceRegistryService
from backend.database import SCHEMA_VERSION, Database
from tests.support import TestServer

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "cci"


class CciEvidenceModelTests(unittest.TestCase):
    def test_public_package_exports_phase3_contracts(self) -> None:
        from backend.cci import CciClaim
        from backend.cci import EvidenceImportRequest as ExportedEvidenceImportRequest
        from backend.cci import EvidenceIntakeService as ExportedEvidenceIntakeService

        self.assertIsNotNone(CciClaim)
        self.assertIs(ExportedEvidenceImportRequest, EvidenceImportRequest)
        self.assertIs(ExportedEvidenceIntakeService, EvidenceIntakeService)

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-cci-evidence-")
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "cci.db"
        self.audit_path = self.root / "audit.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _db(self) -> Database:
        db = Database(self.db_path, self.audit_path)
        db.init()
        return db

    def _source(
        self,
        db: Database,
        *,
        name: str = "Authorized Fixture",
        access: SourceAccessClass = SourceAccessClass.AUTHORIZED_OBSERVED_ENV,
        source_type: SourceType = SourceType.AUTHORIZED_ENVIRONMENT,
        reference: str = "urn:breachsignal:fixture:phase3",
    ):
        return SourceRegistryService(db).register_source(
            ReferenceSourceCreate(
                name=name,
                source_type=source_type,
                access_class=access,
                canonical_reference=reference,
                provenance="Deterministic Phase 3 test source",
            ),
            actor="admin [key-test]",
        )

    @staticmethod
    def _payload(
        source_id: str,
        *,
        capability_id: str = "OVP-05",
        statement: str = "Capability behavior is present",
        classification: ClaimClassification = ClaimClassification.REPRODUCED_BEHAVIOR,
        content: str = "fixture behavior reproduced deterministically",
        method: EvidenceExtractionMethod = EvidenceExtractionMethod.REPRODUCED_FIXTURE,
        effective_at: datetime | None = None,
        supersedes_claim_id: str | None = None,
        contradicts_claim_ids: list[str] | None = None,
        contradiction_rationale: str = "",
    ) -> EvidenceImportRequest:
        if effective_at is None and classification in {
            ClaimClassification.OBSERVED_FACT,
            ClaimClassification.REPRODUCED_BEHAVIOR,
        }:
            effective_at = datetime.now(UTC)
        return EvidenceImportRequest(
            source_id=source_id,
            capability_id=capability_id,
            statement=statement,
            classification=classification,
            content=content,
            content_format=EvidenceContentFormat.TEXT,
            extraction_method=method,
            effective_at=effective_at,
            supersedes_claim_id=supersedes_claim_id,
            contradicts_claim_ids=contradicts_claim_ids or [],
            contradiction_rationale=contradiction_rationale,
        )

    def test_current_schema_preserves_phase3_evidence_tables(self) -> None:
        db = self._db()
        with db._read() as conn:
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            tables = {
                str(row[0])
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertEqual(SCHEMA_VERSION, 17)
        self.assertEqual(version, 17)
        self.assertIn("cci_claims", tables)
        self.assertIn("cci_evidence", tables)
        self.assertIn("cci_contradictions", tables)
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

    def test_marketing_and_reproduced_claims_never_collapse(self) -> None:
        fixture = json.loads(
            (FIXTURES / "evidence_claim_classification_v1.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertFalse(fixture["expected"]["marketing_equals_reproduced"])

        db = self._db()
        source = self._source(db)
        service = EvidenceIntakeService(db)

        marketing = service.import_evidence(
            self._payload(
                source.id,
                statement="Autonomous capability claimed",
                classification=ClaimClassification.MARKETING_CLAIM,
                content="autonomous capability claimed",
                method=EvidenceExtractionMethod.MANUAL_IMPORT,
                effective_at=None,
            ),
            actor="admin [key-test]",
        )
        reproduced = service.import_evidence(
            self._payload(
                source.id,
                statement="Autonomous capability claimed",
                classification=ClaimClassification.REPRODUCED_BEHAVIOR,
                content="fixture behavior reproduced deterministically",
            ),
            actor="admin [key-test]",
        )
        self.assertNotEqual(marketing.claim.id, reproduced.claim.id)
        self.assertEqual(marketing.claim.classification.value, "MARKETING_CLAIM")
        self.assertEqual(reproduced.claim.classification.value, "REPRODUCED_BEHAVIOR")
        self.assertLess(marketing.evidence.confidence, 0.40)
        self.assertGreaterEqual(reproduced.evidence.confidence, 0.85)

    def test_documentation_claim_is_capped_below_high_confidence(self) -> None:
        db = self._db()
        source = self._source(
            db,
            name="Public Product Docs",
            access=SourceAccessClass.PUBLIC_PRIMARY,
            source_type=SourceType.DOCUMENTATION,
            reference="https://example.com/docs",
        )
        result = EvidenceIntakeService(db).import_evidence(
            self._payload(
                source.id,
                classification=ClaimClassification.DOCUMENTATION_CLAIM,
                content="Product documentation states the behavior.",
                method=EvidenceExtractionMethod.MANUAL_IMPORT,
                effective_at=datetime.now(UTC),
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(result.evidence.confidence, 0.69)
        self.assertEqual(result.evidence.confidence_band.value, "MODERATE")

    def test_stale_fixture_downgrades_without_absence_semantics(self) -> None:
        fixture = json.loads(
            (FIXTURES / "freshness_stale_v1.json").read_text(encoding="utf-8")
        )
        self.assertFalse(fixture["expected"]["capability_absent"])
        db = self._db()
        source = self._source(
            db,
            name="Old Public Docs",
            access=SourceAccessClass.PUBLIC_PRIMARY,
            source_type=SourceType.DOCUMENTATION,
            reference="https://example.com/old-docs",
        )
        result = EvidenceIntakeService(db).import_evidence(
            self._payload(
                source.id,
                classification=ClaimClassification.DOCUMENTATION_CLAIM,
                content="Historical documentation claim.",
                method=EvidenceExtractionMethod.MANUAL_IMPORT,
                effective_at=datetime(2026, 1, 1, tzinfo=UTC),
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(result.evidence.freshness_state.value, "STALE")
        self.assertLess(result.evidence.confidence, 0.69)

    def test_raw_secret_content_is_not_persisted_or_exposed(self) -> None:
        db = self._db()
        source = self._source(db)
        secret = "phase3-super-secret-token"
        result = EvidenceIntakeService(db).import_evidence(
            self._payload(
                source.id,
                classification=ClaimClassification.INFERRED_BEHAVIOR,
                content=(
                    f"Authorization: Bearer {secret}\n"
                    f"api_key={secret}\nbehavior observed indirectly"
                ),
                method=EvidenceExtractionMethod.STRUCTURED_IMPORT,
                effective_at=None,
            ),
            actor="admin [key-test]",
        )
        rendered = json.dumps(result.model_dump(mode="json"), ensure_ascii=False)
        self.assertNotIn(secret, rendered)
        self.assertIn("[REDACTED]", result.evidence.safe_excerpt)
        self.assertEqual(result.evidence.sensitivity.value, "REDACTED")
        self.assertEqual(len(result.evidence.content_sha256), 64)
        with db._read() as conn:
            columns = {
                str(row["name"])
                for row in conn.execute("PRAGMA table_info(cci_evidence)").fetchall()
            }
            row = conn.execute(
                "SELECT safe_excerpt, source_provenance FROM cci_evidence WHERE id = ?",
                (result.evidence.id,),
            ).fetchone()
        self.assertNotIn("content", columns)
        self.assertNotIn(secret, str(row["safe_excerpt"]))
        self.assertNotIn(secret, str(row["source_provenance"]))

    def test_invalid_json_isolated_before_any_write(self) -> None:
        db = self._db()
        source = self._source(db)
        service = EvidenceIntakeService(db)
        payload = EvidenceImportRequest(
            source_id=source.id,
            capability_id="OVP-05",
            statement="Structured claim",
            classification=ClaimClassification.INFERRED_BEHAVIOR,
            content="{not-json",
            content_format=EvidenceContentFormat.JSON,
            extraction_method=EvidenceExtractionMethod.STRUCTURED_IMPORT,
        )
        with self.assertRaises(EvidencePolicyError):
            service.import_evidence(payload, actor="admin [key-test]")
        with db._read() as conn:
            count = int(conn.execute("SELECT COUNT(*) FROM cci_evidence").fetchone()[0])
        self.assertEqual(count, 0)

    def test_duplicate_evidence_identity_fails_closed(self) -> None:
        db = self._db()
        source = self._source(db)
        service = EvidenceIntakeService(db)
        payload = self._payload(source.id)
        service.import_evidence(payload, actor="admin [key-test]")
        with self.assertRaises(EvidenceConflictError):
            service.import_evidence(payload, actor="admin [key-test]")

    def test_supersession_requires_stronger_class_and_preserves_history(self) -> None:
        db = self._db()
        source = self._source(db)
        service = EvidenceIntakeService(db)
        weak = service.import_evidence(
            self._payload(
                source.id,
                classification=ClaimClassification.MARKETING_CLAIM,
                content="marketing statement",
                method=EvidenceExtractionMethod.MANUAL_IMPORT,
                effective_at=None,
            ),
            actor="admin [key-test]",
        )
        strong = service.import_evidence(
            self._payload(
                source.id,
                classification=ClaimClassification.REPRODUCED_BEHAVIOR,
                content="reproduced proof",
                supersedes_claim_id=weak.claim.id,
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(strong.claim.supersedes_claim_id, weak.claim.id)
        self.assertIsNotNone(service.get_claim(weak.claim.id))
        with self.assertRaises(EvidencePolicyError):
            service.import_evidence(
                self._payload(
                    source.id,
                    statement="weaker replacement",
                    classification=ClaimClassification.MARKETING_CLAIM,
                    content="weak replacement",
                    method=EvidenceExtractionMethod.MANUAL_IMPORT,
                    effective_at=None,
                    supersedes_claim_id=strong.claim.id,
                ),
                actor="admin [key-test]",
            )

    def test_contradiction_is_retained_and_high_current_evidence_resolves_it(self) -> None:
        fixture = json.loads(
            (FIXTURES / "contradiction_unverified_v1.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertTrue(fixture["mapping"]["material_contradiction_open"])

        db = self._db()
        source = self._source(db)
        service = EvidenceIntakeService(db)
        target = service.import_evidence(
            self._payload(
                source.id,
                statement="Endpoint allows object access",
                classification=ClaimClassification.OBSERVED_FACT,
                content="authorized observation supports object access",
                method=EvidenceExtractionMethod.AUTHORIZED_OBSERVATION,
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(target.claim.confidence, 0.80)

        contradiction = service.import_evidence(
            self._payload(
                source.id,
                statement="Endpoint rejects object access",
                classification=ClaimClassification.REPRODUCED_BEHAVIOR,
                content="fixture consistently rejects object access",
                contradicts_claim_ids=[target.claim.id],
                contradiction_rationale="Reproduced behavior conflicts with prior observation.",
            ),
            actor="admin [key-test]",
        )
        refreshed = service.get_claim(target.claim.id)
        self.assertIsNotNone(refreshed)
        assert refreshed is not None
        self.assertEqual(refreshed.contradiction_state.value, "OPEN")
        self.assertLessEqual(refreshed.confidence, 0.69)
        self.assertEqual(len(contradiction.contradictions), 1)
        contradiction_graph = service.graph(capability_id="OVP-05")
        graph_node_ids = {node.id for node in contradiction_graph.nodes}
        for edge in contradiction_graph.edges:
            self.assertIn(edge.source_id, graph_node_ids)
            self.assertIn(edge.target_id, graph_node_ids)

        resolver = service.import_evidence(
            self._payload(
                source.id,
                statement="Independent current retest supports object access",
                classification=ClaimClassification.REPRODUCED_BEHAVIOR,
                content="independent current retest fixture supports object access",
            ),
            actor="admin [key-test]",
        )
        resolved = service.resolve_contradiction(
            contradiction.contradictions[0].id,
            ContradictionResolutionRequest(
                resolution_evidence_id=resolver.evidence.id,
                rationale="Current high-confidence retest adjudicated the contradiction.",
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(resolved.state.value, "RESOLVED")
        after = service.get_claim(target.claim.id)
        self.assertIsNotNone(after)
        assert after is not None
        self.assertEqual(after.contradiction_state.value, "RESOLVED")
        self.assertEqual(after.confidence, 0.80)

    def test_graph_read_model_contains_traceable_edges_only(self) -> None:
        db = self._db()
        source = self._source(db)
        service = EvidenceIntakeService(db)
        result = service.import_evidence(
            self._payload(source.id),
            actor="admin [key-test]",
        )
        graph = service.graph(capability_id="OVP-05")
        node_types = {node.node_type for node in graph.nodes}
        relationships = {edge.relationship for edge in graph.edges}
        self.assertEqual(node_types, {"SOURCE", "EVIDENCE", "CLAIM", "CAPABILITY"})
        self.assertTrue({"PROVIDES", "SUPPORTS", "ABOUT"}.issubset(relationships))
        node_ids = {node.id for node in graph.nodes}
        for edge in graph.edges:
            self.assertIn(edge.source_id, node_ids)
            self.assertIn(edge.target_id, node_ids)
        self.assertNotIn(result.evidence.safe_excerpt, {node.label for node in graph.nodes})

    def test_backup_restore_preserves_evidence_hashes_and_contradiction_state(self) -> None:
        db = self._db()
        source = self._source(db)
        service = EvidenceIntakeService(db)
        result = service.import_evidence(
            self._payload(source.id),
            actor="admin [key-test]",
        )
        backup_dir = self.root / "backup"
        self.assertTrue(db.backup(backup_dir)["integrity"]["valid"])
        self.assertTrue(db.verify_backup(backup_dir)["valid"])
        restored_path = self.root / "restored.db"
        self.assertTrue(db.restore(backup_dir, restored_path)["restored"])

        restored_db = Database(restored_path, self.root / "restored-audit.jsonl")
        restored_db.init()
        restored = EvidenceIntakeService(restored_db).get_evidence(result.evidence.id)
        self.assertIsNotNone(restored)
        assert restored is not None
        self.assertEqual(restored.content_sha256, result.evidence.content_sha256)
        self.assertEqual(restored.provenance_sha256, result.evidence.provenance_sha256)

    def test_caller_cannot_set_confidence_or_freshness(self) -> None:
        base = {
            "source_id": "source",
            "capability_id": "OVP-05",
            "statement": "Server-derived truth fields",
            "classification": "MARKETING_CLAIM",
            "content": "bounded fixture",
        }
        with self.assertRaises(ValueError):
            EvidenceImportRequest(**base, confidence=0.99)
        with self.assertRaises(ValueError):
            EvidenceImportRequest(**base, freshness_state="CURRENT")

    def test_contradiction_target_ids_are_bounded(self) -> None:
        with self.assertRaises(ValueError):
            EvidenceImportRequest(
                source_id="source",
                capability_id="OVP-05",
                statement="Bounded contradiction ID",
                classification=ClaimClassification.CONTRADICTED,
                content="contradiction fixture",
                contradicts_claim_ids=["x" * 65],
                contradiction_rationale="Bound check",
            )

    def test_api_admin_import_viewer_read_and_raw_content_absence(self) -> None:
        with TestServer(
            db_path=self.db_path,
            audit_log_path=self.audit_path,
            seed_demo_data=False,
        ) as server:
            source_response = server.request(
                "/api/cci/sources",
                method="POST",
                body={
                    "name": "API Phase 3 Fixture",
                    "source_type": "AUTHORIZED_ENVIRONMENT",
                    "access_class": "AUTHORIZED_OBSERVED_ENV",
                    "canonical_reference": "urn:breachsignal:fixture:api-phase3",
                    "provenance": "API deterministic test",
                },
            )
            self.assertEqual(source_response.status, 201, source_response.text)
            source_id = source_response.json()["id"]

            viewer_res = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "evidence-viewer", "role": "viewer"},
            )
            self.assertEqual(viewer_res.status, 201, viewer_res.text)
            viewer_key = viewer_res.json()["api_key"]

            body = {
                "source_id": source_id,
                "capability_id": "OVP-05",
                "statement": "API evidence claim",
                "classification": "INFERRED_BEHAVIOR",
                "content": "token=api-phase3-secret safe evidence",
                "content_format": "TEXT",
                "extraction_method": "STRUCTURED_IMPORT",
            }
            denied = server.request(
                "/api/cci/evidence",
                method="POST",
                body=body,
                key=viewer_key,
            )
            self.assertEqual(denied.status, 403)

            created = server.request(
                "/api/cci/evidence",
                method="POST",
                body=body,
            )
            self.assertEqual(created.status, 201, created.text)
            self.assertNotIn("api-phase3-secret", created.text)
            evidence_id = created.json()["evidence"]["id"]

            listing = server.request("/api/cci/evidence", key=viewer_key)
            self.assertEqual(listing.status, 200, listing.text)
            self.assertEqual(listing.json()["total"], 1)
            self.assertNotIn("api-phase3-secret", listing.text)

            detail = server.request(
                f"/api/cci/evidence/{evidence_id}",
                key=viewer_key,
            )
            self.assertEqual(detail.status, 200, detail.text)
            self.assertNotIn("api-phase3-secret", detail.text)

            graph = server.request(
                "/api/cci/evidence/graph?capability_id=OVP-05",
                key=viewer_key,
            )
            self.assertEqual(graph.status, 200, graph.text)
            self.assertTrue(graph.json()["edges"])


if __name__ == "__main__":
    unittest.main()
