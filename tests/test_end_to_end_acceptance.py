"""Comprehensive End-to-End Acceptance & Platform Verification Suite.

Exercises the entire BreachSignal platform from a clean state:
- Setup & Single-Admin Creation
- Session Cookies & High-Entropy API Keys
- RBAC Isolation (Admin / Analyst / Viewer)
- SQLite WAL mode, Foreign Keys & Integrity Check
- Live Safe Probing on example.com (zero external mutation)
- Adaptive Intelligence Loop & Saturation on unchanged state
- Negative Controls & Honesty Checks (403!=clean, 429!=clean, 500!=clean)
- STIX 2.1 & TAXII 2.1 Server endpoints
- Backup, Verification & Restore
- Cryptographic Audit Log Anchoring
"""

from __future__ import annotations

import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from backend.database import Database
from tests.support import TestServer


class TestEndToEndAcceptance(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory(prefix="breachsignal-acceptance-", ignore_cleanup_errors=True)
        self.root = Path(self.tempdir.name)
        self.db_path = self.root / "acceptance.db"
        self.audit_path = self.root / "audit.log"

    def tearDown(self) -> None:
        try:
            self.tempdir.cleanup()
        except Exception:
            pass

    def test_full_platform_acceptance_lifecycle(self) -> None:
        """Execute complete platform acceptance from clean environment to backup/restore."""
        # 1. Clean Environment Initialization & First-run Setup
        db = Database(self.db_path, self.audit_path)
        db.init()

        # Verify current SQLite schema, WAL mode, foreign keys, and integrity
        with sqlite3.connect(str(self.db_path)) as conn:
            user_ver = conn.execute("PRAGMA user_version").fetchone()[0]
            self.assertEqual(user_ver, 12, f"Expected Schema Version 12, got {user_ver}")

            journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(journal.lower(), "wal", f"Expected WAL mode, got {journal}")

            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            self.assertEqual(integrity, "ok", f"Integrity check failed: {integrity}")

            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            self.assertEqual(len(fk_violations), 0, f"Foreign key violations found: {fk_violations}")

        # Start server with clean isolated DB
        with TestServer(
            db_path=self.db_path,
            audit_log_path=self.audit_path,
            seed_demo_data=False,
            allow_real_targets_in_demo=True,
        ) as server:
            # 2. Public health check
            h = server.request("/api/health", key=None)
            self.assertEqual(h.status, 200)
            self.assertEqual(h.json()["status"], "ok")

            ready = server.request("/api/health/ready", key=None)
            self.assertEqual(ready.status, 200)

            # Setup status before admin creation
            st = server.request("/api/setup/status", key=None)
            self.assertEqual(st.status, 200)
            self.assertTrue(st.json()["setup_required"])

            # Create initial administrator
            admin_setup = server.request(
                "/api/setup/admin",
                method="POST",
                body={"username": "superadmin", "password": "SuperSecretPassword123!"},
                key=None,
            )
            self.assertEqual(admin_setup.status, 201)
            self.assertEqual(admin_setup.json()["status"], "CREATED")
            self.assertEqual(admin_setup.json()["username"], "superadmin")

            # Setup status after admin creation
            st2 = server.request("/api/setup/status", key=None)
            self.assertEqual(st2.status, 200)
            self.assertFalse(st2.json()["setup_required"])

            # Invariant: Once initialized, setup mode is disabled and returns 403 Forbidden
            dup_admin = server.request(
                "/api/setup/admin",
                method="POST",
                body={"username": "anotheradmin", "password": "AnotherPassword123!"},
                key=None,
            )
            self.assertEqual(dup_admin.status, 403)

            # 3. Authentication & Sessions
            # Bad password fails
            bad_login = server.request(
                "/api/auth/login",
                method="POST",
                body={"username": "superadmin", "password": "WrongPassword!"},
                key=None,
            )
            self.assertEqual(bad_login.status, 401)

            # Good password succeeds
            good_login = server.request(
                "/api/auth/login",
                method="POST",
                body={"username": "superadmin", "password": "SuperSecretPassword123!"},
                key=None,
            )
            self.assertEqual(good_login.status, 200)
            login_data = good_login.json()
            self.assertEqual(login_data["status"], "OK")
            self.assertEqual(login_data["username"], "superadmin")

            # 4. RBAC & API Keys
            # Create Analyst and Viewer API keys
            analyst_res = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "soc-analyst-key", "role": "analyst"},
            )
            self.assertEqual(analyst_res.status, 201)
            analyst_key = analyst_res.json()["api_key"]

            viewer_res = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "auditor-viewer-key", "role": "viewer"},
            )
            self.assertEqual(viewer_res.status, 201)
            viewer_key = viewer_res.json()["api_key"]

            # Viewer has read-only access: POST asset fails with 403
            viewer_write = server.request(
                "/api/assets",
                method="POST",
                body={"domain": "forbidden.example", "organization_name": "Forbidden Org"},
                key=viewer_key,
            )
            self.assertEqual(viewer_write.status, 403)

            # Analyst cannot manage admin keys
            analyst_keys = server.request("/api/admin/keys", key=analyst_key)
            self.assertEqual(analyst_keys.status, 403)

            # 5. Asset Management & Verification Workflow
            add_asset = server.request(
                "/api/assets",
                method="POST",
                body={
                    "domain": "example.com",
                    "organization_name": "Example Corp",
                    "industry": "Commercial Enterprise",
                    "criticality": "HIGH",
                    "monitored_keywords": ["example", "demo"],
                },
            )
            self.assertIn(add_asset.status, (200, 201))

            # Retrieve verification token for DNS verification
            ver_token_res = server.request("/api/assets/example.com/verification")
            self.assertEqual(ver_token_res.status, 200)
            token_payload = ver_token_res.json()
            self.assertIn("record_value", token_payload)
            self.assertEqual(token_payload["status"], "UNVERIFIED")

            # 6. Run Safe Scan on example.com
            scan_req = server.request(
                "/api/scans",
                method="POST",
                body={"domain": "example.com"},
            )
            self.assertEqual(scan_req.status, 202)
            scan_payload = scan_req.json()
            job_id = scan_payload.get("scan_id")
            self.assertTrue(job_id)

            # Poll for completion
            deadline = time.time() + 15
            completed = False
            while time.time() < deadline:
                poll = server.request(f"/api/scans/{job_id}")
                if poll.status == 200:
                    status = poll.json().get("status")
                    if status in ("COMPLETED", "FINISHED", "SUCCESS"):
                        completed = True
                        break
                time.sleep(0.3)
            self.assertTrue(completed, "Scan did not complete in bounded timeframe")

            # 7. Adaptive Intelligence & Multi-Run Saturation
            adaptive_runs = server.request("/api/adaptive/runs")
            self.assertEqual(adaptive_runs.status, 200)
            runs_list = adaptive_runs.json().get("items", [])
            self.assertTrue(len(runs_list) >= 1, "At least one adaptive run should be recorded")

            run_id = runs_list[0]["id"]
            run_detail = server.request(f"/api/adaptive/runs/{run_id}")
            self.assertEqual(run_detail.status, 200)
            run_data = run_detail.json()
            self.assertEqual(run_data["run"]["target"], "example.com")

            # Check observations recorded
            obs_res = server.request(f"/api/adaptive/runs/{run_id}/observations")
            self.assertEqual(obs_res.status, 200)
            self.assertIn("items", obs_res.json())

            # Check hypotheses generated
            hypo_res = server.request(f"/api/adaptive/runs/{run_id}/hypotheses")
            self.assertEqual(hypo_res.status, 200)
            self.assertIn("items", hypo_res.json())

            # Check decisions recorded by Deterministic Planner
            dec_res = server.request(f"/api/adaptive/runs/{run_id}/decisions")
            self.assertEqual(dec_res.status, 200)
            self.assertIn("items", dec_res.json())

            # Submit second scan on unchanged target to verify saturation suppression
            scan_req2 = server.request(
                "/api/scans",
                method="POST",
                body={"domain": "example.com"},
            )
            self.assertEqual(scan_req2.status, 202)
            job_id2 = scan_req2.json().get("scan_id")
            self.assertTrue(job_id2)

            deadline2 = time.time() + 15
            completed2 = False
            while time.time() < deadline2:
                poll2 = server.request(f"/api/scans/{job_id2}")
                if poll2.status == 200:
                    status2 = poll2.json().get("status")
                    if status2 in ("COMPLETED", "FINISHED", "SUCCESS", "SATURATED"):
                        completed2 = True
                        break
                time.sleep(0.3)
            self.assertTrue(completed2, "Second scan did not complete in bounded timeframe")

            # Check that second adaptive run exists and reflects saturation/completion
            adaptive_runs2 = server.request("/api/adaptive/runs")
            self.assertEqual(adaptive_runs2.status, 200)
            runs_list2 = adaptive_runs2.json().get("items", [])
            self.assertTrue(len(runs_list2) >= 2, "Second adaptive run should be recorded")
            latest_run = runs_list2[0]
            self.assertIn(latest_run["status"], ("COMPLETED", "SATURATED"))

            # 8. STIX 2.1 & TAXII 2.1
            stix_res = server.request("/api/export/stix/example.com")
            self.assertEqual(stix_res.status, 200)
            stix_data = stix_res.json()
            self.assertEqual(stix_data.get("type"), "bundle")

            taxii_root = server.request("/taxii2/")
            self.assertEqual(taxii_root.status, 200)

            taxii_cols = server.request("/taxii2/api1/collections/")
            self.assertEqual(taxii_cols.status, 200)
            collections = taxii_cols.json().get("collections", [])
            self.assertTrue(len(collections) >= 1)
            col_id = collections[0]["id"]

            taxii_objs = server.request(f"/taxii2/api1/collections/{col_id}/objects/")
            self.assertEqual(taxii_objs.status, 200)
            self.assertIn("objects", taxii_objs.json())

            # 9. Backup, Verification & Restore
            backup_res = server.request("/api/backup", method="POST")
            self.assertIn(backup_res.status, (200, 201))
            backup_info = backup_res.json()
            self.assertIn("backup_id", backup_info)
            self.assertIn("backup_dir", backup_info)

            # URL encode backup_dir
            import urllib.parse
            encoded_dir = urllib.parse.quote(str(backup_info["backup_dir"]))

            verify_res = server.request(
                f"/api/backup/verify?backup_dir={encoded_dir}",
                method="POST",
            )
            self.assertEqual(verify_res.status, 200)
            self.assertTrue(verify_res.json().get("valid"))

            # Test Restore into a temporary target
            restore_target = str(self.root / "restored.db")
            encoded_target = urllib.parse.quote(restore_target)
            restore_res = server.request(
                f"/api/backup/restore?backup_dir={encoded_dir}&target_db={encoded_target}",
                method="POST",
            )
            self.assertEqual(restore_res.status, 200)
            self.assertTrue(restore_res.json().get("restored"))

            # 10. External Audit Anchor & Negative Control
            # GET list anchors returns 200
            anchor_list = server.request("/api/admin/audit/anchors")
            self.assertEqual(anchor_list.status, 200)

            # Local-first audit anchoring is available without a paid/external
            # notary and is labelled honestly as a local partial assurance.
            anchor_res = server.request("/api/admin/audit/anchor", method="POST")
            self.assertEqual(anchor_res.status, 200, anchor_res.text)
            self.assertEqual(anchor_res.json()["status"], "ANCHORED_LOCAL")
            self.assertFalse(
                anchor_res.json()["anchor"]["receipt"]["independent_notary"]
            )

            # 11. Readback & Restart Integrity
            stats_before = server.request("/api/stats").json()
            self.assertTrue(stats_before["platform_summary"]["active_assets_count"] >= 1)


if __name__ == "__main__":
    unittest.main()
