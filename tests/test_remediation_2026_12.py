"""Regression tests for the 2026-12 remediation round."""

from __future__ import annotations

import logging
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock
from urllib.parse import unquote

from fastapi.testclient import TestClient

from backend.adaptive.exploitability_contracts import (
    CleanupRequirement,
    ExploitabilityHypothesis,
    ImpactClass,
    ProofBoundary,
    ProofClass,
)
from backend.adaptive.workers.exploitability_prover import (
    ControlledExploitabilityProver,
    _default_executor,
)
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


class ProverEvidenceTests(unittest.TestCase):
    """The prover must not confirm exploitability without evidence."""

    def _prove(self, finding_type: str, executor):
        prover = ControlledExploitabilityProver(executor=executor)
        hypothesis = ExploitabilityHypothesis.create(
            finding_id="f",
            finding_type=finding_type,
            target_endpoint="/x",
            claimed_weakness="w",
            expected_impact=ImpactClass.INTEGRITY,
            proposed_proof_class=ProofClass.READ_ONLY_PROOF,
        )
        return prover.prove_readonly_or_marker("https://t.example", hypothesis, ProofBoundary())

    def test_static_or_reflecting_pages_prove_nothing(self) -> None:
        methods: list[str] = []

        def executor(url: str, method: str = "GET", **_: object) -> dict[str, object]:
            methods.append(method)
            probe = unquote(url.partition("probe=")[2])
            return {"status": 200, "text": f"order 149 total 49 root: {probe}"}

        for family in ("SSTI", "COMMAND_INJECTION", "LFI", "SQL_INJECTION", "OTHER"):
            with self.subTest(family=family):
                self.assertFalse(self._prove(family, executor).is_exploitable)
        self.assertEqual(set(methods), {"GET"})

    def test_marker_present_without_payload_is_rejected(self) -> None:
        def executor(url: str, **_: object) -> dict[str, object]:
            return {"status": 200, "text": "root:x:0:0:root"}

        observation = self._prove("LFI", executor)
        self.assertFalse(observation.is_exploitable)
        self.assertEqual(observation.stop_reason, "MARKER_PRESENT_IN_CONTROL")

    def test_reflection_outside_html_is_not_xss(self) -> None:
        def executor(url: str, **_: object) -> dict[str, object]:
            probe = unquote(url.partition("probe=")[2])
            return {"status": 200, "text": probe, "headers": {"content-type": "application/json"}}

        self.assertFalse(self._prove("XSS", executor).is_exploitable)

    def test_accepted_post_without_state_change_is_inconclusive(self) -> None:
        def executor(url: str, method: str = "GET", **_: object) -> dict[str, object]:
            return {"status": 200, "text": '{"items": []}'}

        hypothesis = ExploitabilityHypothesis.create(
            finding_id="f",
            finding_type="UNAUTHORIZED_MUTATION",
            target_endpoint="/x",
            claimed_weakness="w",
            expected_impact=ImpactClass.INTEGRITY,
            proposed_proof_class=ProofClass.CONTROLLED_STATE_CHANGE_PROOF,
        )
        observation = ControlledExploitabilityProver(
            executor=executor
        ).prove_controlled_mutation_with_rollback(
            "https://t.example",
            hypothesis,
            ProofBoundary(),
            CleanupRequirement(cleanup_endpoint="/x/1", cleanup_method="DELETE"),
        )
        self.assertFalse(observation.is_exploitable)
        self.assertEqual(observation.stop_reason, "MUTATION_NOT_OBSERVED")

    def test_default_executor_blocks_internal_destinations(self) -> None:
        response = _default_executor("http://127.0.0.1:80/")
        self.assertEqual(response["status"], 0)


class FrontendMarkupSinkTests(unittest.TestCase):
    def test_no_script_uses_an_html_parsing_sink(self) -> None:
        sinks = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write")
        scripts = sorted((Path(__file__).resolve().parent.parent / "frontend").glob("*.js"))
        self.assertTrue(scripts)
        for script in scripts:
            source = script.read_text(encoding="utf-8")
            with self.subTest(script=script.name):
                self.assertEqual([sink for sink in sinks if sink in source], [])


if __name__ == "__main__":
    unittest.main()
