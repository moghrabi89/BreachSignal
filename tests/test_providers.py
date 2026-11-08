from __future__ import annotations

import asyncio
import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from backend.adaptive.normalizer import ObservationNormalizer
from backend.collectors.base import CollectorOutcome, build_finding
from backend.collectors.provider_intelligence import collect_breach_intelligence
from backend.config import Settings
from backend.database import Database
from backend.models import ScanRequest, SeverityLevel, ThreatSource
from backend.providers.audit import anchor as anchor_audit_provider
from backend.providers.breach import check_pwned_password_sha1
from backend.providers.contracts import (
    CoverageState,
    EvidenceOrigin,
    ProviderKind,
    ProviderResult,
    ProviderStatus,
    aggregate_coverage,
)
from backend.providers.notifications import send as send_notification
from backend.providers.registry import ProviderRegistry
from backend.providers.transport import ProviderTransportError, provider_http_request
from tests.support import TestServer


class FakeEvidenceDb:
    def __init__(self, *, threats=None, stealers=None) -> None:
        self.threats = list(threats or [])
        self.stealers = list(stealers or [])

    def list_threats(self, **_kwargs):
        return self.threats, len(self.threats)

    def list_stealers(self, **_kwargs):
        return self.stealers, len(self.stealers)


class FakeDeliveryDb:
    def __init__(self) -> None:
        self.keys: set[str] = set()
        self.completed: list[tuple[str, str]] = []

    def reserve_provider_delivery(self, *, idempotency_key: str, **_kwargs) -> bool:
        if idempotency_key in self.keys:
            return False
        self.keys.add(idempotency_key)
        return True

    def complete_provider_delivery(
        self, *, idempotency_key: str, status: str, **_kwargs
    ) -> bool:
        self.completed.append((idempotency_key, status))
        return True


class FakeAuditDb:
    def __init__(self) -> None:
        self.anchors: list[dict] = []
        self.logs: list[dict] = []

    def audit_chain_head(self):
        return {"head": "abc123", "entry_count": 4, "last_entry_id": 4}

    def record_audit_anchor(
        self,
        audit_head: str,
        entry_count: int,
        remote_status=None,
        remote_ip="",
        receipt=None,
    ):
        row = {
            "id": "anchor-local-1",
            "audit_head": audit_head,
            "entry_count": entry_count,
            "remote_status": remote_status,
            "remote_ip": remote_ip,
            "receipt": receipt or {},
        }
        self.anchors.append(row)
        return row

    def add_audit_log(self, **kwargs):
        self.logs.append(kwargs)


class ProviderCoverageTests(unittest.TestCase):
    def test_partial_sources_never_aggregate_to_no_results(self) -> None:
        results = [
            ProviderResult(
                provider="local-evidence",
                kind=ProviderKind.BREACH,
                status=ProviderStatus.READY,
                coverage=CoverageState.PARTIAL_COVERAGE,
                origin=EvidenceOrigin.LOCAL,
                authoritative=False,
            ),
            ProviderResult(
                provider="misp",
                kind=ProviderKind.BREACH,
                status=ProviderStatus.UNAVAILABLE,
                coverage=CoverageState.UNVERIFIED,
                origin=EvidenceOrigin.EXTERNAL_FREE,
                authoritative=False,
            ),
        ]
        self.assertEqual(aggregate_coverage(results), CoverageState.PARTIAL_COVERAGE)
        self.assertNotEqual(aggregate_coverage(results), CoverageState.NO_RESULTS)

    def test_authoritative_exposure_wins_over_partial_sources(self) -> None:
        results = [
            ProviderResult(
                provider="local-evidence",
                kind=ProviderKind.BREACH,
                status=ProviderStatus.READY,
                coverage=CoverageState.VERIFIED_EXPOSURE,
                origin=EvidenceOrigin.LOCAL,
                authoritative=True,
            ),
            ProviderResult(
                provider="hibp",
                kind=ProviderKind.BREACH,
                status=ProviderStatus.DISABLED,
                coverage=CoverageState.UNVERIFIED,
                origin=EvidenceOrigin.EXTERNAL_OPTIONAL,
            ),
        ]
        self.assertEqual(aggregate_coverage(results), CoverageState.VERIFIED_EXPOSURE)

    def test_local_breach_absence_is_partial_not_clean(self) -> None:
        settings = Settings(breach_provider="local")
        request = ScanRequest(domain="example.com", hibp_enabled=False)
        outcome = asyncio.run(
            collect_breach_intelligence(
                "example.com",
                settings,
                request,
                FakeEvidenceDb(),
            )
        )
        self.assertEqual(outcome.status, "ok")
        self.assertEqual(outcome.details["coverage_state"], "PARTIAL_COVERAGE")
        self.assertTrue(outcome.details["false_clean_prohibited"])

    def test_provider_normalizer_preserves_coverage_and_legacy_urlscan_signal(self) -> None:
        finding = build_finding(
            prefix="urlscan-provider",
            key="one",
            domain="example.com",
            source=ThreatSource.SURFACE_OSINT.value,
            source_channel="urlscan provider",
            severity=SeverityLevel.INFO.value,
            title="Provider observation",
            summary="Provider observation for normalization.",
            raw_payload="{}",
            mitre="T1595",
            confidence=0.8,
            remediation="Review.",
            data_origin="LIVE",
        )
        outcome = CollectorOutcome(
            name="Local Web Intelligence Providers",
            layer=3,
            status="ok",
            data_origin="LIVE",
            findings=[],
            details={
                "coverage_state": "PARTIAL_COVERAGE",
                "provider_results": [
                    {
                        "provider": "urlscan",
                        "status": "READY",
                        "coverage": "OBSERVED_EVIDENCE",
                        "origin": "EXTERNAL_OPTIONAL",
                        "authoritative": False,
                        "evidence": [{"findings": [finding]}],
                    }
                ],
            },
        )
        bundle = ObservationNormalizer().normalize_outcomes(
            target="example.com",
            run_id="run-provider-normalizer",
            outcomes=[outcome],
        )
        self.assertTrue(
            any(
                item["observation_type"] == "PROVIDER_COVERAGE"
                and item["collector"] == "provider:urlscan"
                for item in bundle.observations
            )
        )
        self.assertTrue(
            any(
                item["observation_type"] == "FINDING"
                and item["collector"].startswith("urlscan.io")
                for item in bundle.observations
            )
        )


class PwnedPasswordProviderTests(unittest.TestCase):
    def test_pwned_passwords_uses_sha1_k_anonymity_only(self) -> None:
        sha1_hash = "ABCDE" + ("1" * 35)
        with mock.patch(
            "backend.providers.breach.safe_request",
            return_value={
                "status": 200,
                "text": f"{'1' * 35}:42\n{'2' * 35}:5\n",
                "headers": {},
                "url": "https://api.pwnedpasswords.com/range/ABCDE",
                "ip": "203.0.113.10",
            },
        ) as request:
            result = check_pwned_password_sha1(sha1_hash, Settings())

        self.assertEqual(result.coverage, CoverageState.VERIFIED_EXPOSURE)
        self.assertEqual(result.evidence[0]["pwned_count"], 42)
        self.assertEqual(result.evidence[0]["hash_prefix"], "ABCDE")
        args = request.call_args.args
        self.assertTrue(args[0].endswith("/ABCDE"))
        serialized = json.dumps(result.to_dict())
        self.assertNotIn(sha1_hash, serialized)

    def test_pwned_passwords_rejects_raw_password_like_input(self) -> None:
        with self.assertRaises(ValueError):
            check_pwned_password_sha1("CorrectHorseBatteryStaple", Settings())

    def test_registry_reports_configured_not_ready_before_live_query(self) -> None:
        payload = ProviderRegistry(Settings(), FakeEvidenceDb()).snapshot()
        item = next(
            row for row in payload["items"] if row["provider"] == "pwned-passwords"
        )
        self.assertEqual(item["status"], "CONFIGURED")
        self.assertGreaterEqual(payload["summary"]["configured"], 1)


class ProviderTransportTests(unittest.TestCase):
    def test_private_provider_transport_requires_explicit_host_allowlist(self) -> None:
        settings = Settings(
            provider_allowed_hosts=("ntfy",),
            provider_allow_insecure_http=True,
        )
        with self.assertRaises(ProviderTransportError):
            provider_http_request(
                "http://unlisted.internal:8080/message",
                settings,
                method="POST",
                payload={"message": "blocked before network"},
            )


class NotificationProviderTests(unittest.TestCase):
    def test_notification_delivery_is_idempotent(self) -> None:
        db = FakeDeliveryDb()
        settings = Settings(
            notification_provider="ntfy",
            ntfy_url="http://ntfy",
            ntfy_topic="breachsignal",
        )
        with mock.patch(
            "backend.providers.notifications._deliver_once",
            return_value={"status": 202, "text": "accepted"},
        ) as delivery:
            first = send_notification(
                db,
                settings,
                title="Alert",
                message="One deterministic event",
                metadata={"finding_id": "f-1"},
            )
            second = send_notification(
                db,
                settings,
                title="Alert",
                message="One deterministic event",
                metadata={"finding_id": "f-1"},
            )
        self.assertEqual(first["status"], "DELIVERED")
        self.assertEqual(second["status"], "DEDUPLICATED")
        delivery.assert_called_once()
        self.assertEqual(db.completed[0][1], "DELIVERED")


class AuditProviderTests(unittest.TestCase):
    def test_local_hashchain_is_honest_partial_anchor_not_worm_claim(self) -> None:
        db = FakeAuditDb()
        result = anchor_audit_provider(
            db,
            Settings(audit_anchor_provider="local_hashchain"),
            "admin",
        )
        self.assertEqual(result["status"], "ANCHORED_LOCAL")
        receipt = result["anchor"]["receipt"]
        self.assertFalse(receipt["independent_notary"])
        self.assertEqual(receipt["coverage"], "PARTIAL_COVERAGE")

    def test_immudb_anchor_uses_secret_env_and_verified_readback(self) -> None:
        db = FakeAuditDb()
        expected_value = base64.b64encode(
            b'{"audit_head":"abc123","entry_count":4,"last_entry_id":4}'
        ).decode("ascii")

        def command_result(args, **_kwargs):
            if "safeset" in args:
                return {"status": "OK", "stdout": "tx: 1", "stderr": ""}
            return {
                "status": "OK",
                "stdout": f"value: {expected_value}",
                "stderr": "",
            }

        settings = Settings(
            audit_anchor_provider="immudb",
            immudb_address="immudb",
            immudb_password="not-on-command-line",
        )
        with (
            mock.patch("backend.providers.audit.binary_available", return_value=True),
            mock.patch(
                "backend.providers.audit.run_command", side_effect=command_result
            ) as command,
        ):
            result = anchor_audit_provider(db, settings, "admin")

        self.assertEqual(result["status"], "ANCHORED")
        self.assertTrue(result["anchor"]["receipt"]["readback_verified"])
        self.assertEqual(command.call_count, 2)
        for call in command.call_args_list:
            args = call.args[0]
            self.assertNotIn("not-on-command-line", args)
            self.assertEqual(
                call.kwargs["cwd"],
                Path(settings.immudb_roots_path).resolve(),
            )
            self.assertEqual(
                call.kwargs["env"]["HOME"],
                str(Path(settings.immudb_roots_path).resolve()),
            )
            self.assertEqual(
                call.kwargs["env"]["IMMUCLIENT_PASSWORD"],
                "not-on-command-line",
            )


class ProviderRegistryApiTests(unittest.TestCase):
    def test_registry_snapshot_does_not_expose_provider_secrets(self) -> None:
        settings = Settings(
            misp_url="https://misp.internal",
            misp_api_key="misp-secret-value",
            opencti_url="https://opencti.internal",
            opencti_token="opencti-secret-value",
            ntfy_token="ntfy-secret-value",
        )
        payload = ProviderRegistry(settings, FakeEvidenceDb()).snapshot()
        serialized = json.dumps(payload)
        self.assertNotIn("misp-secret-value", serialized)
        self.assertNotIn("opencti-secret-value", serialized)
        self.assertNotIn("ntfy-secret-value", serialized)
        self.assertEqual(payload["architecture"], "provider-v1")

    def test_authenticated_provider_health_api_readback(self) -> None:
        with TestServer() as server:
            response = server.request("/api/providers")
            self.assertEqual(response.status, 200, response.text)
            payload = response.json()
            self.assertEqual(payload["architecture"], "provider-v1")
            self.assertIn("items", payload)
            self.assertGreater(len(payload["items"]), 5)


class ProviderDeliveryPersistenceTests(unittest.TestCase):
    def test_delivery_idempotency_persists_in_sqlite(self) -> None:
        with tempfile.TemporaryDirectory(prefix="breachsignal-provider-db-") as tmp:
            root = Path(tmp)
            db = Database(root / "test.db", root / "audit.jsonl")
            db.init()
            self.assertTrue(
                db.reserve_provider_delivery(
                    provider="ntfy",
                    kind="NOTIFICATION",
                    idempotency_key="provider-key-1",
                    details={"title": "hello"},
                )
            )
            self.assertFalse(
                db.reserve_provider_delivery(
                    provider="ntfy",
                    kind="NOTIFICATION",
                    idempotency_key="provider-key-1",
                    details={"title": "duplicate"},
                )
            )
            self.assertTrue(
                db.complete_provider_delivery(
                    idempotency_key="provider-key-1",
                    status="DELIVERED",
                    details={"remote_status": 202},
                )
            )
            items, total = db.list_provider_deliveries()
            self.assertEqual(total, 1)
            self.assertEqual(items[0]["status"], "DELIVERED")
            self.assertEqual(items[0]["details"]["remote_status"], 202)


if __name__ == "__main__":
    unittest.main()

