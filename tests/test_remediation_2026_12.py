"""Regression tests for the 2026-12 remediation round."""

from __future__ import annotations

import logging
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from backend.config import ConfigError, load_settings
from backend.main import create_app

API_KEY = "k" * 32
CREDENTIALS = {"username": "admin", "password": "Correct-Horse-1"}
PLACEHOLDER = "replace-with-a-random-32-byte-key"


class _AppCase(unittest.TestCase):
    overrides: dict[str, object] = {}

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.settings = load_settings(
            {
                "db_path": self.root / "bs.db",
                "audit_log_path": self.root / "audit.jsonl",
                "api_key": API_KEY,
                "allowed_hosts": ("*",),
                "rate_limit_per_minute": 10_000,
                **self.overrides,
            }
        )
        self.app = create_app(self.settings)
        self.db = self.app.state.db
        self.client = TestClient(self.app)
        self.key = {"X-API-Key": API_KEY}

    def login(self) -> dict[str, str]:
        self.assertEqual(self.client.post("/api/setup/admin", json=CREDENTIALS).status_code, 201)
        self.assertEqual(self.client.post("/api/auth/login", json=CREDENTIALS).status_code, 200)
        return {"X-CSRF-Token": self.client.cookies["breachsignal_csrf"]}


class StartupTests(unittest.TestCase):
    def test_app_starts_without_configured_api_key(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            settings = load_settings(
                {
                    "db_path": Path(tmp) / "bs.db",
                    "audit_log_path": Path(tmp) / "audit.jsonl",
                    "api_key": "bs-dev-generated-for-test-000000",
                    "generated_api_key": True,
                }
            )
            previous = logging.root.manager.disable
            logging.disable(logging.NOTSET)
            try:
                create_app(settings)
            finally:
                logging.disable(previous)

    def test_placeholder_key_is_never_accepted(self) -> None:
        with mock.patch.dict("os.environ", {"BREACHSIGNAL_API_KEY": PLACEHOLDER}):
            with mock.patch.dict("os.environ", {"ENVIRONMENT": "development"}):
                settings = load_settings()
                self.assertNotEqual(settings.api_key, PLACEHOLDER)
                self.assertTrue(settings.generated_api_key)
            with mock.patch.dict(
                "os.environ",
                {"ENVIRONMENT": "production", "ALLOWED_HOSTS": "a.example", "DEMO_MODE": "false"},
            ):
                with self.assertRaises(ConfigError):
                    load_settings()


class SessionSecurityTests(_AppCase):
    def test_lockout_blocks_even_the_correct_password(self) -> None:
        self.client.post("/api/setup/admin", json=CREDENTIALS)
        wrong = {**CREDENTIALS, "password": "wrong-password"}
        codes = [self.client.post("/api/auth/login", json=wrong).status_code for _ in range(7)]
        self.assertEqual(codes, [401] * 5 + [429] * 2)
        self.assertEqual(self.client.post("/api/auth/login", json=CREDENTIALS).status_code, 429)

    def test_session_writes_require_csrf_token(self) -> None:
        csrf = self.login()
        body = {"label": "key", "role": "viewer"}
        self.assertEqual(self.client.post("/api/admin/keys", json=body).status_code, 403)
        self.assertEqual(
            self.client.post(
                "/api/admin/keys", json=body, headers={"X-CSRF-Token": "forged"}
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/api/admin/keys", json=body, headers=csrf).status_code, 201
        )
        self.assertEqual(self.client.get("/api/admin/keys").status_code, 200)

    def test_logout_requires_csrf_token(self) -> None:
        csrf = self.login()
        self.assertEqual(self.client.post("/api/auth/logout").status_code, 403)
        self.assertEqual(self.client.post("/api/auth/logout", headers=csrf).status_code, 200)
        self.assertEqual(self.client.get("/api/me").status_code, 401)

    def test_password_change_works_and_revokes_sessions(self) -> None:
        csrf = self.login()
        response = self.client.post(
            "/api/auth/password/change",
            json={"old_password": CREDENTIALS["password"], "new_password": "Another-Pass-9"},
            headers=csrf,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/api/me").status_code, 401)
        new = {**CREDENTIALS, "password": "Another-Pass-9"}
        self.assertEqual(self.client.post("/api/auth/login", json=new).status_code, 200)

    def test_idle_session_is_rejected(self) -> None:
        self.login()
        stale = (datetime.now(UTC) - timedelta(hours=9)).isoformat()
        with self.db._write() as conn:
            conn.execute("UPDATE sessions SET last_seen_at = ?", (stale,))
        self.assertEqual(self.client.get("/api/me").status_code, 401)


class ProductionSetupTests(_AppCase):
    overrides = {"environment": "production"}

    def test_setup_requires_admin_api_key(self) -> None:
        self.assertEqual(self.client.post("/api/setup/admin", json=CREDENTIALS).status_code, 401)
        self.assertEqual(
            self.client.post("/api/setup/admin", json=CREDENTIALS, headers=self.key).status_code,
            201,
        )


class ScanQueueTests(_AppCase):
    overrides = {"scan_queue_size": 3}

    def _job(self, job_id: str, status: str) -> None:
        self.db.create_scan_job(
            job_id=job_id, target="x.example", request_id=None, data_origin="LIVE"
        )
        self.db.update_scan_job(job_id, status=status, finished_at=datetime.now(UTC).isoformat())

    def test_finished_jobs_do_not_fill_the_queue(self) -> None:
        for index in range(6):
            self._job(f"done-{index}", "COMPLETED")
        response = self.client.post("/api/scans", json={"domain": "x.example"}, headers=self.key)
        self.assertEqual(response.status_code, 202)

    def test_active_jobs_fill_the_queue(self) -> None:
        for index in range(3):
            self._job(f"busy-{index}", "RUNNING")
        response = self.client.post("/api/scans", json={"domain": "x.example"}, headers=self.key)
        self.assertEqual(response.status_code, 503)

    def test_result_id_is_persisted(self) -> None:
        self._job("job", "RUNNING")
        self.db.update_scan_job("job", status="COMPLETED", result_id="scan-abc")
        self.assertEqual(self.db.get_scan_job("job")["result_id"], "scan-abc")


class BackupConfinementTests(_AppCase):
    def test_paths_outside_the_data_directory_are_rejected(self) -> None:
        for url in (
            "/api/backup?backup_dir=/tmp/elsewhere",
            "/api/backup?backup_dir=../../escape",
            "/api/backup?evidence_dir=/etc",
            "/api/backup/verify?backup_dir=/etc",
            "/api/backup/restore?backup_dir=/etc",
        ):
            with self.subTest(url=url):
                self.assertEqual(self.client.post(url, headers=self.key).status_code, 422)


if __name__ == "__main__":
    unittest.main()
