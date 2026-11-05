from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

from fastapi import HTTPException
from starlette.requests import Request

from backend.auth import (
    CSRF_COOKIE,
    DEFAULT_TENANT,
    Principal,
    actor_key_id,
    audit_actor,
    csrf_cookie_settings,
    current_tenant,
    generate_api_key,
    generate_csrf_token,
    get_current_principal,
    hash_password,
    make_auth_dependency,
    require_admin,
    require_role,
    session_cookie_settings,
    set_current_principal,
    validate_csrf_token,
    validate_tenant_id,
    verify_password,
)
from backend.database import Database


def _request(
    *,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
) -> Request:
    raw_headers: list[tuple[bytes, bytes]] = []
    for key, value in (headers or {}).items():
        raw_headers.append((key.lower().encode(), value.encode()))
    if cookies:
        cookie = "; ".join(f"{key}={value}" for key, value in cookies.items())
        raw_headers.append((b"cookie", cookie.encode()))
    return Request({"type": "http", "method": "GET", "path": "/", "headers": raw_headers})


class AuthPrimitiveTests(unittest.TestCase):
    def tearDown(self) -> None:
        set_current_principal(None)

    def test_identity_password_and_api_key_primitives(self) -> None:
        self.assertEqual(validate_tenant_id("Default-01"), "default-01")
        with self.assertRaises(ValueError):
            validate_tenant_id("!")
        with self.assertRaises(ValueError):
            generate_api_key("owner")

        api_key = generate_api_key("admin")
        self.assertTrue(api_key.startswith("bs-admin-"))

        password_hash = hash_password("correct horse battery staple")
        self.assertTrue(verify_password("correct horse battery staple", password_hash))
        self.assertFalse(verify_password("wrong", password_hash))

        self.assertEqual(current_tenant(), DEFAULT_TENANT)
        self.assertEqual(audit_actor(), "system")
        self.assertIsNone(actor_key_id())

        principal = Principal("key-1", "local-admin", "admin", DEFAULT_TENANT)
        set_current_principal(principal)
        self.assertEqual(get_current_principal(), principal)
        self.assertEqual(current_tenant(), DEFAULT_TENANT)
        self.assertEqual(actor_key_id(), "key-1")
        self.assertEqual(audit_actor(), "local-admin [key-1]")

    def test_role_csrf_and_cookie_helpers(self) -> None:
        principal = Principal("key-2", "admin", "admin", DEFAULT_TENANT)
        request = _request()
        request.state.principal = principal
        self.assertEqual(asyncio.run(require_role("admin")(request)), principal)
        self.assertEqual(require_admin(request), principal)

        denied = _request()
        denied.state.principal = Principal("key-3", "viewer", "viewer", DEFAULT_TENANT)
        with self.assertRaises(HTTPException) as exc:
            asyncio.run(require_role("admin")(denied))
        self.assertEqual(exc.exception.status_code, 403)
        with self.assertRaises(HTTPException) as exc:
            require_admin(denied)
        self.assertEqual(exc.exception.status_code, 403)

        anonymous = _request()
        with self.assertRaises(HTTPException) as exc:
            asyncio.run(require_role("admin")(anonymous))
        self.assertEqual(exc.exception.status_code, 401)

        csrf = generate_csrf_token()
        csrf_request = _request(headers={"X-CSRF-Token": csrf}, cookies={CSRF_COOKIE: csrf})
        validate_csrf_token(csrf_request)
        with self.assertRaises(HTTPException):
            validate_csrf_token(_request())
        with self.assertRaises(HTTPException):
            validate_csrf_token(_request(headers={"X-CSRF-Token": "bad"}, cookies={CSRF_COOKIE: csrf}))

        dev = SimpleNamespace(is_production=False)
        prod = SimpleNamespace(is_production=True)
        self.assertFalse(session_cookie_settings(dev)["secure"])
        self.assertTrue(session_cookie_settings(prod)["secure"])
        self.assertFalse(csrf_cookie_settings(dev)["httponly"])

    def test_auth_dependency_supports_api_key_and_session_without_fallback(self) -> None:
        api_principal = Principal("api-1", "automation", "analyst", DEFAULT_TENANT)
        session_principal = Principal("admin-1", "local-admin", "admin", DEFAULT_TENANT)

        dep = make_auth_dependency(
            SimpleNamespace(),
            lambda token: api_principal if token == "good-api" else None,
            lambda token: session_principal if token == "good-session" else None,
        )

        req = _request()
        resolved = asyncio.run(dep(req, "good-api"))
        self.assertEqual(resolved.auth_type, "api_key")

        req = _request(cookies={"breachsignal_session": "good-session"})
        resolved = asyncio.run(dep(req, None))
        self.assertEqual(resolved.auth_type, "session")

        req = _request(headers={"Authorization": "Bearer good-api"})
        resolved = asyncio.run(dep(req, None))
        self.assertEqual(resolved.key_id, "api-1")

        with self.assertRaises(HTTPException) as exc:
            asyncio.run(dep(_request(), None))
        self.assertEqual(exc.exception.status_code, 401)

        with self.assertRaises(HTTPException) as exc:
            asyncio.run(dep(_request(), "bad-api"))
        self.assertEqual(exc.exception.status_code, 401)


class DatabaseRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-runtime-")
        self.root = Path(self.tmp.name)
        self.db = Database(self.root / "breachsignal.db", self.root / "audit.jsonl")
        self.db.init()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_scan_job_lifecycle_and_crash_recovery(self) -> None:
        created = self.db.create_scan_job("job-1", "example.com", "req-1", "LIVE")
        self.assertEqual(created["status"], "QUEUED")
        self.assertEqual(self.db.get_scan_job("job-1")["target"], "example.com")
        self.assertIsNone(self.db.get_scan_job("missing"))

        jobs, total = self.db.list_scan_jobs(limit=500, offset=-10)
        self.assertEqual(total, 1)
        self.assertEqual(jobs[0]["id"], "job-1")
        self.assertFalse(self.db.update_scan_job("job-1"))

        started = datetime.now(UTC).isoformat()
        finished = datetime.now(UTC).isoformat()
        self.assertTrue(
            self.db.update_scan_job(
                "job-1",
                status="COMPLETED",
                started_at=started,
                finished_at=finished,
                result={"ok": True},
                result_id="result-1",
            )
        )
        job = self.db.get_scan_job("job-1")
        self.assertEqual(job["status"], "COMPLETED")
        self.assertEqual(job["result_id"], "result-1")
        self.assertIsNone(job["result"])

        self.db.create_scan_job("job-stale", "example.net")
        old = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
        with self.db._write() as conn:
            conn.execute(
                "UPDATE scan_jobs SET status = 'RUNNING', created_at = ? WHERE id = ?",
                (old, "job-stale"),
            )
        self.assertEqual(self.db.cleanup_stale_jobs(older_than_seconds=60), 1)
        stale = self.db.get_scan_job("job-stale")
        self.assertEqual(stale["status"], "FAILED")
        self.assertIn("process restart", stale["error"])

    def test_admin_session_login_and_integrity_lifecycle(self) -> None:
        admin = self.db.create_admin_user("admin", "hash-1")
        self.assertIsNotNone(admin)
        self.assertIsNone(self.db.create_admin_user("admin", "hash-2"))
        self.assertTrue(self.db.admin_user_exists())

        by_name = self.db.get_admin_user("admin")
        self.assertEqual(by_name["id"], admin["id"])
        self.assertEqual(self.db.get_admin_user_by_id(admin["id"])["username"], "admin")
        self.assertIsNone(self.db.get_admin_user("missing"))
        self.assertIsNone(self.db.get_admin_user_by_id("missing"))

        future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        session = self.db.create_session(admin["id"], "token-hash", future)
        self.assertIsNotNone(session)
        self.assertIsNone(self.db.create_session(admin["id"], "token-hash", future))
        self.assertEqual(self.db.get_session("token-hash")["user_id"], admin["id"])
        self.db.touch_session("token-hash")
        self.assertTrue(self.db.revoke_session("token-hash"))
        self.assertIsNone(self.db.get_session("token-hash"))

        past = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
        self.db.create_session(admin["id"], "expired-hash", past)
        self.assertIsNone(self.db.get_session("expired-hash"))

        self.db.create_session(admin["id"], "token-a", future)
        self.db.create_session(admin["id"], "token-b", future)
        self.assertGreaterEqual(self.db.revoke_all_sessions(admin["id"]), 2)

        self.db.record_login_attempt("admin", "127.0.0.1", False)
        self.db.record_login_attempt("admin", "127.0.0.1", False)
        self.db.record_login_attempt("admin", "127.0.0.1", True)
        self.assertEqual(self.db.failed_login_count("127.0.0.1", 900), 2)

        integrity = self.db.integrity_check()
        self.assertTrue(integrity["valid"])
        self.assertTrue(integrity["foreign_key_valid"])
        self.assertEqual(integrity["integrity"], "ok")

    def test_backup_verify_tamper_and_restore(self) -> None:
        admin = self.db.create_admin_user("restore-admin", "hash")
        self.assertIsNotNone(admin)

        self.db.audit_log_path.write_text('{"event":"test"}\n', encoding="utf-8")
        evidence = self.root / "evidence"
        reports = self.root / "reports"
        evidence.mkdir()
        reports.mkdir()
        (evidence / "sample.txt").write_text("evidence", encoding="utf-8")
        (reports / "report.txt").write_text("report", encoding="utf-8")
        config = self.root / ".env"
        config.write_text("DEMO_MODE=false\n", encoding="utf-8")

        backup_dir = self.root / "backup"
        result = self.db.backup(backup_dir, evidence, reports, config)
        self.assertTrue(result["integrity"]["valid"])
        self.assertTrue((backup_dir / "breachsignal.db").exists())
        self.assertTrue((backup_dir / "manifest.json").exists())

        verified = self.db.verify_backup(backup_dir)
        self.assertTrue(verified["valid"])
        self.assertGreaterEqual(len(verified["manifest"]["files"]), 4)

        restored_db = self.root / "restored" / "breachsignal.db"
        restored = self.db.restore(backup_dir, restored_db)
        self.assertTrue(restored["restored"])
        self.assertEqual(Path(restored["target_db"]), restored_db)
        self.assertEqual(self.db.get_admin_user("restore-admin")["username"], "restore-admin")

        missing = self.db.verify_backup(self.root / "missing-backup")
        self.assertFalse(missing["valid"])

        tamper_dir = self.root / "tampered"
        self.db.backup(tamper_dir, evidence, reports, config)
        (tamper_dir / "evidence" / "sample.txt").write_text("tampered", encoding="utf-8")
        tampered = self.db.verify_backup(tamper_dir)
        self.assertFalse(tampered["valid"])
        self.assertTrue(any("Hash mismatch" in error for error in tampered["errors"]))

        rejected = self.db.restore(tamper_dir, self.root / "should-not-restore.db")
        self.assertFalse(rejected["restored"])


if __name__ == "__main__":
    unittest.main()
