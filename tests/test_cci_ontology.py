from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from backend.cci.contracts import CapabilityCreate
from backend.cci.ontology import (
    OVP_ROOTS,
    CapabilityConflictError,
    CapabilityOntologyService,
    CapabilityParentError,
)
from backend.database import SCHEMA_VERSION, Database
from tests.support import TestServer

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "cci"


class CciCapabilityOntologyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-cci-ontology-")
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
    def _mapping_payload() -> dict:
        return json.loads(
            (FIXTURES / "ontology_mapping_v1.json").read_text(encoding="utf-8")
        )["input"]

    def test_current_schema_seeds_exact_frozen_ovp_roots(self) -> None:
        db = self._db()
        service = CapabilityOntologyService(db)
        roots = service.list(roots_only=True, limit=100).items
        self.assertEqual(SCHEMA_VERSION, 15)
        self.assertEqual(len(roots), 17)
        self.assertEqual(
            [(item.id, item.canonical_name) for item in roots],
            list(OVP_ROOTS),
        )
        self.assertTrue(all(item.immutable_ovp_root for item in roots))
        self.assertTrue(all(item.parent_id is None for item in roots))
        self.assertEqual(
            [item.ovp_class_id for item in roots],
            [f"OVP-{index:02d}" for index in range(1, 18)],
        )

    def test_schema_v11_to_current_preserves_phase1_source_state(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript(
            """
            CREATE TABLE cci_sources (
                id TEXT PRIMARY KEY,
                natural_key TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                source_type TEXT NOT NULL,
                access_class TEXT NOT NULL,
                canonical_reference TEXT NOT NULL UNIQUE,
                license_identifier TEXT NOT NULL DEFAULT '',
                provenance TEXT NOT NULL,
                health_state TEXT NOT NULL DEFAULT 'UNKNOWN',
                freshness_state TEXT NOT NULL DEFAULT 'UNKNOWN',
                policy_decision TEXT NOT NULL,
                policy_reason TEXT NOT NULL DEFAULT '',
                last_successful_read_at TEXT,
                last_checked_at TEXT,
                fresh_until TEXT,
                notes TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE cci_source_revisions (
                id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                revision_no INTEGER NOT NULL,
                snapshot_sha256 TEXT NOT NULL,
                snapshot_json TEXT NOT NULL,
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (source_id) REFERENCES cci_sources(id) ON DELETE RESTRICT,
                UNIQUE (source_id, revision_no)
            );
            INSERT INTO cci_sources (
                id, natural_key, name, source_type, access_class,
                canonical_reference, provenance, policy_decision,
                created_by, created_at, updated_at
            ) VALUES (
                'cci-src-v11', 'nk-v11', 'Phase 1 Source', 'DOCUMENTATION',
                'PUBLIC_PRIMARY', 'https://example.com/phase1', 'v11 fixture',
                'ALLOW', 'test', '2026-11-08T00:00:00+00:00',
                '2026-11-08T00:00:00+00:00'
            );
            PRAGMA user_version=11;
            """
        )
        conn.close()

        db = Database(self.db_path, self.audit_path)
        db.init()

        with db._read() as migrated:
            version = int(migrated.execute("PRAGMA user_version").fetchone()[0])
            source = migrated.execute(
                "SELECT id, name FROM cci_sources WHERE id='cci-src-v11'"
            ).fetchone()
            root_count = int(
                migrated.execute(
                    "SELECT COUNT(*) FROM cci_capabilities "
                    "WHERE immutable_ovp_root=1"
                ).fetchone()[0]
            )
        self.assertEqual(version, 15)
        self.assertEqual(dict(source), {"id": "cci-src-v11", "name": "Phase 1 Source"})
        self.assertEqual(root_count, 17)
        with db._read() as migrated:
            tables = {
                str(row[0])
                for row in migrated.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertIn("cci_claims", tables)
        self.assertIn("cci_evidence", tables)
        self.assertIn("cci_contradictions", tables)
        self.assertIn("cci_mappings", tables)

    def test_fixture_mapping_alias_resolution_and_restart(self) -> None:
        db = self._db()
        service = CapabilityOntologyService(db)
        payload = CapabilityCreate.model_validate(self._mapping_payload())
        created = service.create(payload, actor="admin [key-test]")
        self.assertEqual(created.parent_id, "OVP-08")
        self.assertEqual(created.ovp_class_id, "OVP-08")
        self.assertFalse(created.immutable_ovp_root)

        canonical = service.resolve("Object Authorization Validation")
        alias = service.resolve("idor-validation")
        self.assertIsNotNone(canonical)
        self.assertIsNotNone(alias)
        assert canonical is not None and alias is not None
        self.assertEqual(canonical.capability.id, created.id)
        self.assertEqual(canonical.matched_by, "CANONICAL")
        self.assertEqual(alias.capability.id, created.id)
        self.assertEqual(alias.matched_by, "ALIAS")

        restarted = CapabilityOntologyService(Database(self.db_path, self.audit_path))
        restarted.db.init()
        readback = restarted.get(created.id)
        self.assertIsNotNone(readback)
        assert readback is not None
        self.assertIn("IDOR Validation", readback.aliases)

    def test_alias_item_length_is_bounded(self) -> None:
        payload = self._mapping_payload()
        payload["aliases"] = ["x" * 201]
        with self.assertRaises(ValueError):
            CapabilityCreate.model_validate(payload)

    def test_cross_ovp_parent_drift_is_blocked(self) -> None:
        service = CapabilityOntologyService(self._db())
        payload = self._mapping_payload()
        payload["ovp_class_id"] = "OVP-09"
        with self.assertRaises(CapabilityParentError):
            service.create(
                CapabilityCreate.model_validate(payload),
                actor="admin [key-test]",
            )

    def test_alias_collision_fixture_fails_without_merge(self) -> None:
        fixture = json.loads(
            (FIXTURES / "ontology_alias_collision_v1.json").read_text(
                encoding="utf-8"
            )
        )
        service = CapabilityOntologyService(self._db())
        first = service.create(
            CapabilityCreate.model_validate(fixture["first"]),
            actor="admin [key-test]",
        )
        with self.assertRaises(CapabilityConflictError):
            service.create(
                CapabilityCreate.model_validate(fixture["second"]),
                actor="admin [key-test]",
            )
        preserved = service.get(first.id)
        self.assertIsNotNone(preserved)
        assert preserved is not None
        self.assertEqual(preserved.ovp_class_id, "OVP-08")
        self.assertEqual(
            service.list(ovp_class_id="OVP-09", limit=100).total,
            1,
            "Only immutable OVP-09 root should remain after rejected collision.",
        )

    def test_backup_restore_preserves_taxonomy_and_aliases(self) -> None:
        db = self._db()
        service = CapabilityOntologyService(db)
        created = service.create(
            CapabilityCreate.model_validate(self._mapping_payload()),
            actor="admin [key-test]",
        )
        backup_dir = self.root / "backup"
        backup = db.backup(backup_dir)
        self.assertTrue(backup["integrity"]["valid"])
        self.assertTrue(db.verify_backup(backup_dir)["valid"])

        restored_path = self.root / "restored.db"
        result = db.restore(backup_dir, restored_path)
        self.assertTrue(result["restored"])

        restored_db = Database(restored_path, self.root / "restored-audit.jsonl")
        restored_db.init()
        restored = CapabilityOntologyService(restored_db).get(created.id)
        self.assertIsNotNone(restored)
        assert restored is not None
        self.assertEqual(restored.ovp_class_id, "OVP-08")
        self.assertIn("IDOR Validation", restored.aliases)

    def test_api_admin_mutation_viewer_read_and_alias_resolution(self) -> None:
        with TestServer(
            db_path=self.db_path,
            audit_log_path=self.audit_path,
            seed_demo_data=False,
        ) as server:
            viewer_res = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "ontology-viewer", "role": "viewer"},
            )
            self.assertEqual(viewer_res.status, 201, viewer_res.text)
            viewer_key = viewer_res.json()["api_key"]

            roots = server.request(
                "/api/cci/capabilities?roots_only=true&limit=100",
                key=viewer_key,
            )
            self.assertEqual(roots.status, 200, roots.text)
            self.assertEqual(roots.json()["total"], 17)

            denied = server.request(
                "/api/cci/capabilities",
                method="POST",
                body=self._mapping_payload(),
                key=viewer_key,
            )
            self.assertEqual(denied.status, 403)

            created = server.request(
                "/api/cci/capabilities",
                method="POST",
                body=self._mapping_payload(),
            )
            self.assertEqual(created.status, 201, created.text)
            capability_id = created.json()["id"]

            resolved = server.request(
                "/api/cci/capabilities/resolve?label=IDOR%20Validation",
                key=viewer_key,
            )
            self.assertEqual(resolved.status, 200, resolved.text)
            self.assertEqual(resolved.json()["capability"]["id"], capability_id)

            collision = server.request(
                f"/api/cci/capabilities/{capability_id}/aliases",
                method="POST",
                body={"alias": "BFLA Detection"},
            )
            self.assertEqual(collision.status, 409)


if __name__ == "__main__":
    unittest.main()
