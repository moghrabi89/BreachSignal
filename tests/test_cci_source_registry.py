from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from backend.cci.contracts import (
    ReferenceSourceCreate,
    SourceAccessClass,
    SourceType,
)
from backend.cci.registry import (
    SourceConflictError,
    SourcePolicyBlockedError,
    SourceRegistryService,
)
from backend.database import SCHEMA_VERSION, Database
from tests.support import TestServer


class CciSourceRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-cci-source-")
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "cci.db"
        self.audit_path = self.root / "audit.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _payload(self, reference: str = "https://example.com/cci-docs") -> ReferenceSourceCreate:
        return ReferenceSourceCreate(
            name="Example Reference",
            source_type=SourceType.DOCUMENTATION,
            access_class=SourceAccessClass.PUBLIC_PRIMARY,
            canonical_reference=reference,
            provenance="Deterministic Phase 1 test fixture",
        )

    def test_schema_v10_to_current_migration_preserves_existing_data(self) -> None:
        conn = sqlite3.connect(self.db_path)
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
                'asset-v10', 'example.com', 'Example', 'Technology', 'HIGH',
                '2026-11-08T00:00:00+00:00'
            );
            PRAGMA user_version=10;
            """
        )
        conn.close()

        db = Database(self.db_path, self.audit_path)
        db.init()

        with db._read() as migrated:
            version = int(migrated.execute("PRAGMA user_version").fetchone()[0])
            row = migrated.execute(
                "SELECT id, domain FROM assets WHERE id = 'asset-v10'"
            ).fetchone()
            tables = {
                item[0]
                for item in migrated.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertEqual(version, 17)
        self.assertEqual(version, SCHEMA_VERSION)
        self.assertEqual(dict(row), {"id": "asset-v10", "domain": "example.com"})
        self.assertIn("cci_sources", tables)
        self.assertIn("cci_source_revisions", tables)
        self.assertIn("cci_capabilities", tables)
        self.assertIn("cci_capability_aliases", tables)
        self.assertIn("cci_claims", tables)
        self.assertIn("cci_evidence", tables)
        self.assertIn("cci_contradictions", tables)
        self.assertIn("cci_mappings", tables)

    def test_create_persist_restart_and_revision_readback(self) -> None:
        db = Database(self.db_path, self.audit_path)
        db.init()
        registry = SourceRegistryService(db)

        created = registry.register_source(self._payload(), actor="admin [key-test]")
        self.assertTrue(created.id.startswith("cci-src-"))
        self.assertEqual(created.health_state.value, "UNKNOWN")
        self.assertEqual(created.freshness_state.value, "UNKNOWN")
        self.assertEqual(created.policy_decision.value, "ALLOW")

        restarted_db = Database(self.db_path, self.audit_path)
        restarted_db.init()
        restarted = SourceRegistryService(restarted_db).get_source(created.id)
        self.assertIsNotNone(restarted)
        assert restarted is not None
        self.assertEqual(restarted.id, created.id)
        self.assertEqual(restarted.canonical_reference, "https://example.com/cci-docs")

        revisions = restarted_db.list_cci_source_revisions(created.id)
        self.assertEqual(len(revisions), 1)
        self.assertEqual(revisions[0]["revision_no"], 1)
        self.assertEqual(len(revisions[0]["snapshot_sha256"]), 64)

        with self.assertRaises(SourceConflictError):
            SourceRegistryService(restarted_db).register_source(
                self._payload(),
                actor="admin [key-test]",
            )

    def test_policy_blocks_restricted_and_secret_bearing_references(self) -> None:
        db = Database(self.db_path, self.audit_path)
        db.init()
        registry = SourceRegistryService(db)

        restricted = ReferenceSourceCreate(
            name="Restricted",
            source_type=SourceType.OTHER,
            access_class=SourceAccessClass.RESTRICTED_PROHIBITED,
            canonical_reference="https://example.com/restricted",
            provenance="Blocked test source",
        )
        with self.assertRaises(SourcePolicyBlockedError):
            registry.register_source(restricted, actor="admin [key-test]")

        with self.assertRaises(ValueError):
            registry.register_source(
                self._payload("https://example.com/docs?token=secret"),
                actor="admin [key-test]",
            )

        with self.assertRaises(ValueError):
            ReferenceSourceCreate(
                **self._payload().model_dump(mode="json"),
                health_state="HEALTHY",
            )

    def test_canonical_identity_suppresses_tracking_and_query_order_noise(self) -> None:
        db = Database(self.db_path, self.audit_path)
        db.init()
        registry = SourceRegistryService(db)
        first = self._payload(
            "https://EXAMPLE.com/docs?utm_source=campaign&lang=en&view=full"
        )
        created = registry.register_source(first, actor="admin [key-test]")
        self.assertEqual(
            created.canonical_reference,
            "https://example.com/docs?lang=en&view=full",
        )
        with self.assertRaises(SourceConflictError):
            registry.register_source(
                self._payload(
                    "https://example.com/docs?view=full&lang=en&utm_medium=email"
                ),
                actor="admin [key-test]",
            )

    def test_backup_verify_restore_preserves_cci_source_and_revision(self) -> None:
        db = Database(self.db_path, self.audit_path)
        db.init()
        created = SourceRegistryService(db).register_source(
            self._payload(),
            actor="admin [key-test]",
        )

        backup_dir = self.root / "backup"
        backup = db.backup(backup_dir)
        self.assertTrue(backup["integrity"]["valid"])
        verification = db.verify_backup(backup_dir)
        self.assertTrue(verification["valid"], verification)

        restored_path = self.root / "restored.db"
        restored_result = db.restore(backup_dir, restored_path)
        self.assertTrue(restored_result["restored"], restored_result)

        restored_db = Database(restored_path, self.root / "restored-audit.jsonl")
        restored_db.init()
        restored = SourceRegistryService(restored_db).get_source(created.id)
        self.assertIsNotNone(restored)
        assert restored is not None
        self.assertEqual(restored.id, created.id)
        revisions = restored_db.list_cci_source_revisions(created.id)
        self.assertEqual(len(revisions), 1)
        self.assertEqual(revisions[0]["snapshot_sha256"], db.list_cci_source_revisions(created.id)[0]["snapshot_sha256"])

    def test_api_admin_create_viewer_read_and_restart(self) -> None:
        source_id = ""
        with TestServer(
            db_path=self.db_path,
            audit_log_path=self.audit_path,
            seed_demo_data=False,
        ) as server:
            viewer_res = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "cci-viewer", "role": "viewer"},
            )
            self.assertEqual(viewer_res.status, 201, viewer_res.text)
            viewer_key = viewer_res.json()["api_key"]

            denied = server.request(
                "/api/cci/sources",
                method="POST",
                body=self._payload().model_dump(mode="json"),
                key=viewer_key,
            )
            self.assertEqual(denied.status, 403)

            created = server.request(
                "/api/cci/sources",
                method="POST",
                body=self._payload().model_dump(mode="json"),
            )
            self.assertEqual(created.status, 201, created.text)
            source_id = created.json()["id"]

            listing = server.request("/api/cci/sources", key=viewer_key)
            self.assertEqual(listing.status, 200, listing.text)
            self.assertEqual(listing.json()["total"], 1)

        with TestServer(
            db_path=self.db_path,
            audit_log_path=self.audit_path,
            seed_demo_data=False,
        ) as restarted:
            detail = restarted.request(f"/api/cci/sources/{source_id}")
            self.assertEqual(detail.status, 200, detail.text)
            self.assertEqual(detail.json()["id"], source_id)
            summary = restarted.request("/api/cci/summary")
            self.assertEqual(summary.status, 200, summary.text)
            self.assertEqual(summary.json()["total_sources"], 1)
            self.assertEqual(summary.json()["schema_version"], 17)


if __name__ == "__main__":
    unittest.main()
