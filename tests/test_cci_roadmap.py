from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from backend.cci.contracts import (
    CandidateDecisionType,
    RoadmapCandidateDecisionRequest,
    RoadmapGenerationRequest,
)
from backend.cci.roadmap import RoadmapCandidateService, RoadmapPolicyError
from backend.database import SCHEMA_VERSION, Database
from tests.support import TestServer


class CciRoadmapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-cci-roadmap-")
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
    def _seed_gap(db: Database, *, freshness: str = "CURRENT") -> None:
        now = datetime.now(UTC).replace(microsecond=0).isoformat()
        dimensions = json.dumps(
            [
                {
                    "dimension": "SAFETY_GOVERNANCE",
                    "state": "ABSENT_VERIFIED",
                    "material": True,
                }
            ],
            separators=(",", ":"),
        )
        with db._write() as conn:
            conn.execute(
                """
                INSERT INTO cci_sources (
                    id,natural_key,name,source_type,access_class,canonical_reference,
                    provenance,health_state,freshness_state,policy_decision,
                    policy_reason,created_by,created_at,updated_at
                ) VALUES (
                    'src-roadmap','src-roadmap','Roadmap fixture','AUTHORIZED_ENVIRONMENT',
                    'AUTHORIZED_OBSERVED_ENV','urn:cci:roadmap:source',
                    'Deterministic Phase 8 fixture','HEALTHY','CURRENT','ALLOW',
                    'fixture','test',?,?,?
                )
                """,
                (now, now, now),
            )
            conn.execute(
                """
                INSERT INTO cci_capabilities (
                    id,natural_key,canonical_name,normalized_name,version,
                    behavior_scope,parent_id,ovp_class_id,immutable_ovp_root,
                    description,created_by,created_at,updated_at
                ) VALUES (
                    'ref-roadmap','ref-roadmap','Reference Roadmap Capability',
                    'reference roadmap capability','1.0','Phase 8 reference behavior',
                    'OVP-05','OVP-05',0,'fixture','test',?,?
                )
                """,
                (now, now),
            )
            conn.execute(
                """
                INSERT INTO cci_claims (
                    id,natural_key,capability_id,statement,normalized_statement,
                    classification,confidence,confidence_band,freshness_state,
                    contradiction_state,created_by,created_at,updated_at
                ) VALUES (
                    'claim-roadmap','claim-roadmap','ref-roadmap',
                    'Reference gap reproduced','reference gap reproduced',
                    'REPRODUCED_BEHAVIOR',0.95,'VERY_HIGH','CURRENT','NONE',
                    'test',?,?
                )
                """,
                (now, now),
            )
            conn.execute(
                """
                INSERT INTO cci_evidence (
                    id,natural_key,claim_id,source_id,capability_id,
                    content_sha256,provenance_sha256,source_reference,
                    source_access_class,source_type,source_provenance,
                    extraction_method,content_format,safe_excerpt,redaction_count,
                    sensitivity,confidence,confidence_band,freshness_state,
                    effective_at,captured_at,created_by,created_at
                ) VALUES (
                    'evidence-roadmap','evidence-roadmap','claim-roadmap',
                    'src-roadmap','ref-roadmap',
                    ?,?,'urn:cci:roadmap:source','AUTHORIZED_OBSERVED_ENV',
                    'AUTHORIZED_ENVIRONMENT','Deterministic Phase 8 fixture',
                    'REPRODUCED_FIXTURE','TEXT','reproduced fixture',0,'PUBLIC',
                    0.95,'VERY_HIGH','CURRENT',?,?, 'test',?
                )
                """,
                ("a" * 64, "b" * 64, now, now, now),
            )
            conn.execute(
                """
                INSERT INTO cci_mappings (
                    id,natural_key,reference_capability_id,reference_ovp_class_id,
                    breachsignal_capability_ids_json,breachsignal_ovp_class_ids_json,
                    verdict,confidence,confidence_band,freshness_state,
                    material_contradiction_open,supporting_evidence_ids_json,
                    contradicting_evidence_ids_json,benchmark_ids_json,
                    dimensions_json,dimension_explanation,enrichment_plan_json,
                    created_by,created_at
                ) VALUES (
                    'mapping-roadmap','mapping-roadmap','ref-roadmap','OVP-05',
                    '["OVP-05"]','["OVP-05"]','GAP',0.92,'VERY_HIGH',?,
                    0,'["evidence-roadmap"]','[]','[]',?,
                    'Verified material gap fixture','[]','test',?
                )
                """,
                (freshness, dimensions, now),
            )
            conn.execute(
                """
                INSERT INTO cci_scores (
                    id,natural_key,mapping_id,subject_key,profile_version,
                    score_state,aggregate_score,coverage_ratio,
                    critical_blockers_json,dimensions_json,score_explanation,
                    created_by,created_at
                ) VALUES (
                    'score-roadmap','score-roadmap','mapping-roadmap',
                    'ref-roadmap::OVP-05','CCI_SCORE_V1','COMPLETE',25.0,1.0,
                    '[]','[]','Deterministic score fixture','test',?
                )
                """,
                (now,),
            )
            conn.execute(
                """
                INSERT INTO cci_material_deltas (
                    id,natural_key,delta_type,material,mapping_id,score_id,
                    before_state_json,after_state_json,reason,saturation_state,
                    created_by,created_at
                ) VALUES (
                    'delta-roadmap','delta-roadmap','MAPPING_CHANGE',1,
                    'mapping-roadmap','score-roadmap','{}','{"verdict":"GAP"}',
                    'Material gap fixture','ACTIVE','test',?
                )
                """,
                (now,),
            )

    def test_schema_v17_to_v18_adds_only_roadmap_tables(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript(
            """
            CREATE TABLE cci_material_deltas (
                id TEXT PRIMARY KEY, marker TEXT NOT NULL
            );
            INSERT INTO cci_material_deltas VALUES ('delta-v17','preserve-me');
            PRAGMA user_version=17;
            """
        )
        conn.close()
        db = Database(self.db_path, self.audit_path)
        db.init()
        with db._read() as migrated:
            version = int(migrated.execute("PRAGMA user_version").fetchone()[0])
            marker = migrated.execute(
                "SELECT marker FROM cci_material_deltas WHERE id='delta-v17'"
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
        self.assertIn("cci_roadmap_candidates", tables)
        self.assertIn("cci_candidate_decisions", tables)

    def test_generate_is_evidence_backed_idempotent_and_never_authorizes_implementation(
        self,
    ) -> None:
        db = self._db()
        self._seed_gap(db)
        service = RoadmapCandidateService(db)
        first = service.generate(RoadmapGenerationRequest(), actor="admin [key-test]")
        self.assertEqual(first.generated, 1)
        candidate = first.candidates[0]
        self.assertEqual(candidate.status.value, "PENDING_REVIEW")
        self.assertEqual(candidate.policy_state.value, "PASS")
        self.assertEqual(
            candidate.reproducibility_state.value, "REPRODUCED_EVIDENCE"
        )
        self.assertFalse(candidate.implementation_authorized)
        self.assertFalse(candidate.planner_trace["execution_authorized"])
        self.assertEqual(candidate.planner_rule_id, "CCI_CREATE_ROADMAP_CANDIDATE")

        second = service.generate(RoadmapGenerationRequest(), actor="admin [key-test]")
        self.assertEqual(second.generated, 0)
        self.assertEqual(second.deduplicated, 1)
        self.assertEqual(second.candidates[0].id, candidate.id)
        self.assertEqual(service.summary().implementation_authorized_count, 0)

    def test_policy_blocked_candidate_cannot_be_approved(self) -> None:
        db = self._db()
        self._seed_gap(db, freshness="STALE")
        service = RoadmapCandidateService(db)
        candidate = service.generate(
            RoadmapGenerationRequest(), actor="admin [key-test]"
        ).candidates[0]
        self.assertEqual(candidate.status.value, "POLICY_BLOCKED")
        with self.assertRaises(RoadmapPolicyError):
            service.decide(
                candidate.id,
                RoadmapCandidateDecisionRequest(
                    decision=CandidateDecisionType.APPROVE_ROADMAP,
                    rationale="Attempted approval must fail closed.",
                ),
                actor="admin [key-test]",
            )

    def test_human_roadmap_approval_persists_but_remains_non_executing(self) -> None:
        db = self._db()
        self._seed_gap(db)
        service = RoadmapCandidateService(db)
        candidate = service.generate(
            RoadmapGenerationRequest(), actor="admin [key-test]"
        ).candidates[0]
        result = service.decide(
            candidate.id,
            RoadmapCandidateDecisionRequest(
                decision=CandidateDecisionType.APPROVE_ROADMAP,
                rationale="Evidence-backed roadmap priority accepted for human planning.",
            ),
            actor="admin [key-test]",
        )
        self.assertEqual(result.candidate.status.value, "APPROVED_FOR_ROADMAP")
        self.assertFalse(result.candidate.implementation_authorized)
        self.assertFalse(result.decision.implementation_authorized)

        restarted = Database(self.db_path, self.audit_path)
        restarted.init()
        readback = RoadmapCandidateService(restarted).get(candidate.id)
        self.assertIsNotNone(readback)
        assert readback is not None
        self.assertEqual(readback.status.value, "APPROVED_FOR_ROADMAP")
        self.assertEqual(len(readback.decisions), 1)
        self.assertFalse(readback.implementation_authorized)

    def test_api_rbac_and_decision_audit(self) -> None:
        with TestServer() as server:
            db = server.app.state.db
            self._seed_gap(db)
            db.create_api_key(
                "viewer-roadmap-test-key", "viewer-roadmap", "viewer", "default"
            )
            viewer = server.request(
                "/api/cci/roadmap-candidates/generate",
                method="POST",
                body={},
                key="viewer-roadmap-test-key",
            )
            self.assertEqual(viewer.status, 403)

            generated = server.request(
                "/api/cci/roadmap-candidates/generate",
                method="POST",
                body={},
            )
            self.assertEqual(generated.status, 200)
            candidate = generated.json()["candidates"][0]
            listing = server.request(
                "/api/cci/roadmap-candidates?limit=10",
                key="viewer-roadmap-test-key",
            )
            self.assertEqual(listing.status, 200)
            self.assertEqual(listing.json()["total"], 1)

            decision = server.request(
                f"/api/cci/roadmap-candidates/{candidate['id']}/decision",
                method="POST",
                body={
                    "decision": "APPROVE_ROADMAP",
                    "rationale": "Human roadmap approval only.",
                },
            )
            self.assertEqual(decision.status, 200)
            self.assertFalse(
                decision.json()["candidate"]["implementation_authorized"]
            )
            self.assertEqual(
                decision.json()["candidate"]["status"],
                "APPROVED_FOR_ROADMAP",
            )
            with db._read() as conn:
                audit_count = int(
                    conn.execute(
                        """
                        SELECT COUNT(*) FROM audit_logs
                        WHERE event_type = 'CCI_ROADMAP_CANDIDATE_DECISION'
                        """
                    ).fetchone()[0]
                )
            self.assertEqual(audit_count, 1)


if __name__ == "__main__":
    unittest.main()
