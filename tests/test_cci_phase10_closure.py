from __future__ import annotations

import sqlite3
import tempfile
import tomllib
import unittest
from pathlib import Path

from backend.database import SCHEMA_VERSION, Database

ROOT = Path(__file__).resolve().parents[1]

CCI_TABLES = {
    "cci_sources",
    "cci_source_revisions",
    "cci_capabilities",
    "cci_capability_aliases",
    "cci_claims",
    "cci_evidence",
    "cci_contradictions",
    "cci_mappings",
    "cci_benchmark_definitions",
    "cci_benchmark_runs",
    "cci_benchmark_results",
    "cci_scores",
    "cci_snapshots",
    "cci_material_deltas",
    "cci_roadmap_candidates",
    "cci_candidate_decisions",
}


class CciPhase10ClosureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-cci-phase10-")
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "baseline-v10.db"
        self.audit_path = self.root / "audit.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _create_v10_baseline(self) -> None:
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
                'asset-phase10-v10',
                'example.com',
                'Phase 10 baseline',
                'Technology',
                'HIGH',
                '2026-11-08T00:00:00+00:00'
            );
            PRAGMA user_version=10;
            """
        )
        conn.close()

    @staticmethod
    def _readback(db: Database) -> dict[str, object]:
        with db._read() as conn:
            tables = {
                str(row[0])
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
                if str(row[0]).startswith("cci_")
            }
            root_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM cci_capabilities WHERE immutable_ovp_root=1"
                ).fetchone()[0]
            )
            marker = conn.execute(
                "SELECT domain FROM assets WHERE id='asset-phase10-v10'"
            ).fetchone()
            foreign_keys = conn.execute("PRAGMA foreign_key_check").fetchall()
            integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        return {
            "tables": tables,
            "root_count": root_count,
            "marker": str(marker[0]) if marker else None,
            "foreign_keys": foreign_keys,
            "integrity": integrity,
            "version": version,
        }

    def test_v10_to_v18_then_backup_verify_restore_preserves_complete_cci_state(self) -> None:
        self._create_v10_baseline()
        db = Database(self.db_path, self.audit_path)
        db.init()

        before = self._readback(db)
        self.assertEqual(SCHEMA_VERSION, 18)
        self.assertEqual(before["version"], 18)
        self.assertEqual(before["tables"], CCI_TABLES)
        self.assertEqual(before["root_count"], 17)
        self.assertEqual(before["marker"], "example.com")
        self.assertEqual(before["foreign_keys"], [])
        self.assertEqual(before["integrity"], "ok")

        backup_dir = self.root / "backup"
        backup = db.backup(backup_dir)
        self.assertTrue(backup["integrity"]["valid"], backup)
        verification = db.verify_backup(backup_dir)
        self.assertTrue(verification["valid"], verification)

        restored_path = self.root / "restored.db"
        restored = db.restore(backup_dir, restored_path)
        self.assertTrue(restored["restored"], restored)
        restored_db = Database(restored_path, self.root / "restored-audit.jsonl")
        restored_db.init()
        after = self._readback(restored_db)
        self.assertEqual(after, before)

    def test_release_workflow_requires_tag_sha_and_asset_readback(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        for required in (
            'git rev-parse "${TAG}^{commit}"',
            "target_commitish",
            "release-assets.sha256",
            'gh release download "$TAG" --dir release-readback',
            "sha256sum -c release-assets.sha256",
            '"source_sha"',
            '"ci_run_id"',
            '"version"',
            '"tag"',
            '"schema_version"',
        ):
            self.assertIn(required, workflow)

    def test_current_release_identity_and_schema_docs_follow_canonical_metadata(self) -> None:
        with (ROOT / "pyproject.toml").open("rb") as handle:
            version = str(tomllib.load(handle)["project"]["version"])

        current_docs = (
            ROOT / "README.md",
            ROOT / "SECURITY.md",
            ROOT / "docs" / "API.md",
            ROOT / "docs" / "ARCHITECTURE.md",
            ROOT / "docs" / "README.md",
        )
        for path in current_docs:
            self.assertIn(
                version,
                path.read_text(encoding="utf-8"),
                f"{path.name} must identify canonical version {version}",
            )

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        operations = (ROOT / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
        self.assertIn(f"SQLite WAL Schema v{SCHEMA_VERSION}", readme)
        self.assertIn(
            f"current schema version: {SCHEMA_VERSION}",
            operations,
        )


if __name__ == "__main__":
    unittest.main()
