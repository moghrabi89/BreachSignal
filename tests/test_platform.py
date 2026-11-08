"""
End-to-end and unit tests for BreachSignal.

The suite uses only the Python standard library and the already-installed
FastAPI/uvicorn/pydantic stack. No test contacts the public Internet: scans
disable the live DNS/TLS/HTTP and Certificate Transparency collectors, and
every domain is an IANA-reserved documentation name.
"""

from __future__ import annotations

import ast
import json
import logging
import os
import time
import tomllib
import unittest
from unittest import mock

from backend.collectors.stealer_ingest import parse_stealer_text
from backend.config import DEFAULT_APP_VERSION, PROJECT_ROOT, ConfigError, Settings, load_settings
from backend.engine.nlp_extractor import ThreatEntityExtractor
from backend.engine.risk_scorer import ThreatRiskScorer
from backend.engine.stix_generator import STIX21BundleGenerator, validate_bundle
from backend.logging_config import JsonFormatter, configure_logging
from backend.security import SafeRequestError, safe_request, sign_payload
from tests.support import TEST_API_KEY, TestServer


class HealthAndAuthTests(unittest.TestCase):
    def test_public_health_and_protected_stats(self) -> None:
        with TestServer() as server:
            response = server.request("/api/health", key=None)
            self.assertEqual(response.status, 200)
            self.assertEqual(response.json()["status"], "ok")

            response = server.request("/health", key=None)
            self.assertEqual(response.status, 200)
            self.assertEqual(response.json()["status"], "ok")

            response = server.request("/api/stats", key=None)
            self.assertEqual(response.status, 401)

            response = server.request("/api/stats")
            self.assertEqual(response.status, 200)
            payload = response.json()
            self.assertIn("platform_summary", payload)
            self.assertIn("data_quality", payload)
            self.assertFalse(payload["demo_mode"] is None)

    def test_api_key_is_never_accepted_in_query_string(self) -> None:
        with TestServer() as server:
            response = server.request(f"/api/stats?api_key={TEST_API_KEY}", key=None)
            self.assertEqual(response.status, 401)

    def test_bearer_token_is_accepted(self) -> None:
        with TestServer() as server:
            response = server.request(
                "/api/stats",
                key=None,
                headers={"Authorization": f"Bearer {TEST_API_KEY}"},
            )
            self.assertEqual(response.status, 200)

    def test_public_config_does_not_leak_secrets(self) -> None:
        with TestServer() as server:
            response = server.request("/api/config", key=None)
            self.assertEqual(response.status, 200)
            payload = response.json()
            self.assertNotIn("api_key", payload)
            self.assertNotIn("BREACHSIGNAL_API_KEY", json.dumps(payload))
            self.assertTrue(payload["demo_mode"])

    def test_metrics_requires_authentication_by_default(self) -> None:
        with TestServer() as server:
            self.assertEqual(server.request("/metrics", key=None).status, 401)
            response = server.request("/metrics")
            self.assertEqual(response.status, 200)
            self.assertIn("breachsignal_requests_total", response.text)


class RbacSingleInstanceTests(unittest.TestCase):
    def _create_key(self, server: TestServer, role: str) -> str:
        response = server.request(
            "/api/admin/keys",
            method="POST",
            body={"label": f"{role}-local", "role": role},
        )
        self.assertEqual(response.status, 201, response.text)
        payload = response.json()
        self.assertIn("api_key", payload)
        self.assertNotIn("key_hash", payload)
        return payload["api_key"]

    def test_viewer_is_read_only_and_cannot_manage_keys(self) -> None:
        with TestServer(seed_demo_data=True) as server:
            viewer_key = self._create_key(server, "viewer")
            me = server.request("/api/me", key=viewer_key)
            self.assertEqual(me.status, 200)
            self.assertEqual(me.json()["role"], "viewer")
            self.assertFalse(me.json()["capabilities"]["write"])

            self.assertEqual(server.request("/api/stats", key=viewer_key).status, 200)
            write = server.request(
                "/api/scan",
                method="POST",
                key=viewer_key,
                body={"domain": "example.com", "deep_scan_surface": False},
            )
            self.assertEqual(write.status, 403)
            self.assertEqual(server.request("/api/admin/keys", key=viewer_key).status, 403)

    def test_analyst_can_write_but_cannot_manage_keys(self) -> None:
        with TestServer() as server:
            analyst_key = self._create_key(server, "analyst")
            response = server.request(
                "/api/assets",
                method="POST",
                key=analyst_key,
                body={
                    "domain": "example.com",
                    "organization_name": "Example Org",
                    "industry": "Testing",
                    "criticality": "HIGH",
                    "monitored_keywords": ["example"],
                },
            )
            self.assertEqual(response.status, 200, response.text)
            self.assertEqual(server.request("/api/admin/keys", key=analyst_key).status, 403)

    def test_single_instance_all_keys_share_database(self) -> None:
        """Single-instance: all API keys access the same database, no tenant isolation."""
        with TestServer(seed_demo_data=False) as server:
            key_a = self._create_key(server, "analyst")
            created = server.request(
                "/api/assets",
                method="POST",
                key=key_a,
                body={
                    "domain": "example.com",
                    "organization_name": "Example Org",
                    "industry": "Testing",
                    "criticality": "HIGH",
                    "monitored_keywords": [],
                },
            )
            self.assertEqual(created.status, 200, created.text)

            # All keys see the same assets (single database)
            assets = server.request("/api/assets", key=key_a).json()
            self.assertEqual(len(assets), 1)
            self.assertEqual(assets[0]["organization_name"], "Example Org")

            # Stats reflect the shared database
            stats = server.request("/api/stats", key=key_a).json()
            self.assertEqual(stats["platform_summary"]["active_assets_count"], 1)

    def test_admin_key_can_create_other_keys(self) -> None:
        """Only admin keys can create API keys; analyst/viewer cannot."""
        with TestServer(seed_demo_data=False) as server:
            admin_key = self._create_key(server, "admin")
            # Admin can create keys
            response = server.request(
                "/api/admin/keys",
                method="POST",
                key=admin_key,
                body={"label": "viewer-key", "role": "viewer"},
            )
            self.assertEqual(response.status, 201, response.text)

            # Analyst cannot create keys
            analyst_key = self._create_key(server, "analyst")
            response = server.request(
                "/api/admin/keys",
                method="POST",
                key=analyst_key,
                body={"label": "analyst-key", "role": "analyst"},
            )
            self.assertEqual(response.status, 403, response.text)

            # Viewer cannot create keys
            viewer_key = self._create_key(server, "viewer")
            response = server.request(
                "/api/admin/keys",
                method="POST",
                key=viewer_key,
                body={"label": "viewer-key2", "role": "viewer"},
            )
            self.assertEqual(response.status, 403, response.text)

    def test_tenant_selection_is_rejected(self) -> None:
        """Single-instance API must reject caller-selected tenant IDs."""
        with TestServer() as server:
            response = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "invalid-tenant-key", "role": "viewer", "tenant_id": "other"},
            )
            self.assertEqual(response.status, 422, response.text)

    def test_revoked_key_is_rejected(self) -> None:
        with TestServer() as server:
            key = self._create_key(server, "viewer")
            listed = server.request("/api/admin/keys").json()["items"]
            key_id = next(item["id"] for item in listed if item["role"] == "viewer")
            revoked = server.request(f"/api/admin/keys/{key_id}", method="DELETE")
            self.assertEqual(revoked.status, 200, revoked.text)
            self.assertEqual(server.request("/api/stats", key=key).status, 401)


class RemediationWebhookTests(unittest.TestCase):
    def _scan_and_get_threat(self, server: TestServer) -> str:
        response = server.request(
            "/api/scan",
            method="POST",
            body={
                "domain": "example.com",
                "deep_scan_surface": False,
                "include_simulated": True,
            },
        )
        self.assertEqual(response.status, 200, response.text)
        return response.json()["threats"][0]["id"]

    def test_webhook_dry_run_does_not_mark_or_send(self) -> None:
        with TestServer() as server:
            threat_id = self._scan_and_get_threat(server)
            with mock.patch("backend.main.safe_webhook_post") as delivery:
                response = server.request(
                    f"/api/threats/{threat_id}/remediate",
                    method="POST",
                    body={
                        "confirm": True,
                        "action": "WEBHOOK",
                        "target_url": "https://soar.example.test/hook",
                        "dry_run": True,
                    },
                )
            self.assertEqual(response.status, 200, response.text)
            self.assertEqual(response.json()["status"], "DRY_RUN")
            self.assertFalse(response.json()["external_action_executed"])
            delivery.assert_not_called()
            current = server.request(f"/api/threats/{threat_id}").json()
            self.assertNotEqual(current["status"], "REMEDIATED_AUTOMATICALLY")

    def test_webhook_execution_is_signed_and_marks_threat(self) -> None:
        with TestServer(webhook_signing_secret="soar-secret-0123456789abcdef") as server:
            threat_id = self._scan_and_get_threat(server)
            with mock.patch(
                "backend.main.safe_webhook_post",
                return_value={
                    "status_code": 202,
                    "ip": "203.0.113.20",
                    "response_preview": "queued",
                },
            ) as delivery:
                response = server.request(
                    f"/api/threats/{threat_id}/remediate",
                    method="POST",
                    body={
                        "confirm": True,
                        "action": "WEBHOOK",
                        "target_url": "https://soar.example.test/hook",
                        "dry_run": False,
                    },
                )
            self.assertEqual(response.status, 200, response.text)
            payload = response.json()
            self.assertEqual(payload["status"], "EXECUTED")
            self.assertTrue(payload["external_action_executed"])
            self.assertEqual(payload["remote"]["status_code"], 202)
            delivery.assert_called_once()
            headers = delivery.call_args.args[3]
            self.assertIn("X-BreachSignal-Signature", headers)
            current = server.request(f"/api/threats/{threat_id}").json()
            self.assertEqual(current["status"], "REMEDIATED_AUTOMATICALLY")
            audit = server.request("/api/audit?limit=50").json()
            self.assertTrue(
                any(
                    item["event_type"] == "REMEDIATION_WEBHOOK_DELIVERED" for item in audit["items"]
                )
            )

    def test_webhook_failure_is_dead_lettered(self) -> None:
        with TestServer() as server:
            threat_id = self._scan_and_get_threat(server)
            with mock.patch(
                "backend.main.safe_webhook_post",
                side_effect=RuntimeError("SOAR unavailable"),
            ):
                response = server.request(
                    f"/api/threats/{threat_id}/remediate",
                    method="POST",
                    body={
                        "confirm": True,
                        "action": "WEBHOOK",
                        "target_url": "https://soar.example.test/hook",
                        "dry_run": False,
                    },
                )
            self.assertEqual(response.status, 502, response.text)
            self.assertEqual(response.json()["status"], "FAILED")
            self.assertIn("dlq_id", response.json())

    def test_failed_webhook_can_be_retried_from_dlq(self) -> None:
        with TestServer() as server:
            threat_id = self._scan_and_get_threat(server)
            with mock.patch(
                "backend.main.safe_webhook_post",
                side_effect=RuntimeError("SOAR unavailable"),
            ):
                response = server.request(
                    f"/api/threats/{threat_id}/remediate",
                    method="POST",
                    body={
                        "confirm": True,
                        "action": "WEBHOOK",
                        "target_url": "https://soar.example.test/hook",
                        "dry_run": False,
                    },
                )
            dlq_id = response.json()["dlq_id"]
            with mock.patch(
                "backend.main.safe_webhook_post",
                return_value={
                    "status_code": 202,
                    "ip": "203.0.113.20",
                    "response_preview": "retried",
                },
            ) as retry:
                retried = server.request(
                    f"/api/dlq/{dlq_id}/retry",
                    method="POST",
                )
            self.assertEqual(retried.status, 200, retried.text)
            self.assertEqual(retried.json()["status"], "RETRIED")
            args = retry.call_args.args
            self.assertEqual(args[0], "https://soar.example.test/hook")
            self.assertEqual(args[1]["event"], "breachsignal.remediation")
            self.assertEqual(args[3], {})


class AuditAnchorTests(unittest.TestCase):
    def test_external_anchor_records_receipt_and_is_admin_only(self) -> None:
        with TestServer(
            audit_anchor_provider="webhook",
            audit_anchor_url="https://anchor.example.test/ingest",
            audit_anchor_secret="anchor-secret-0123456789abcdef",
        ) as server:
            viewer = server.request(
                "/api/admin/keys",
                method="POST",
                body={"label": "viewer", "role": "viewer"},
            ).json()["api_key"]
            self.assertEqual(
                server.request("/api/admin/audit/anchor", method="POST", key=viewer).status,
                403,
            )
            with mock.patch(
                "backend.providers.audit.safe_webhook_post",
                return_value={
                    "status_code": 202,
                    "delivered": True,
                    "ip": "203.0.113.10",
                    "response_preview": "accepted",
                },
            ) as delivery:
                response = server.request("/api/admin/audit/anchor", method="POST")
            self.assertEqual(response.status, 200, response.text)
            payload = response.json()
            self.assertEqual(payload["status"], "ANCHORED")
            self.assertEqual(payload["anchor"]["remote_status"], 202)
            self.assertTrue(payload["anchor"]["audit_head"])
            delivery.assert_called_once()
            headers = delivery.call_args.args[3]
            self.assertIn("X-BreachSignal-Signature", headers)

            listed = server.request("/api/admin/audit/anchors")
            self.assertEqual(listed.status, 200)
            self.assertEqual(listed.json()["total"], 1)

    def test_anchor_failure_is_dead_lettered(self) -> None:
        with TestServer(
            audit_anchor_provider="webhook",
            audit_anchor_url="https://anchor.example.test/ingest",
            audit_anchor_secret="anchor-secret-0123456789abcdef",
        ) as server:
            with mock.patch(
                "backend.providers.audit.safe_webhook_post",
                side_effect=RuntimeError("anchor unavailable"),
            ):
                response = server.request("/api/admin/audit/anchor", method="POST")
            self.assertEqual(response.status, 502, response.text)
            self.assertEqual(response.json()["status"], "ANCHOR_FAILED")
            self.assertIn("dlq_id", response.json())


class SecurityHeaderAndCorsTests(unittest.TestCase):
    def test_index_and_api_carry_security_headers(self) -> None:
        with TestServer() as server:
            for path in ("/", "/api/health"):
                response = server.request(path, key=None)
                self.assertEqual(response.status, 200)
                self.assertIn("default-src 'self'", response.headers["content-security-policy"])
                self.assertEqual(response.headers["x-frame-options"], "DENY")
                self.assertEqual(response.headers["x-content-type-options"], "nosniff")
                self.assertIn("referrer-policy", response.headers)
                self.assertIn("x-request-id", response.headers)
                self.assertIn("permissions-policy", response.headers)

    def test_cors_allows_only_configured_origin(self) -> None:
        with TestServer() as server:
            allowed = server.request("/api/stats", headers={"Origin": "http://allowed.test"})
            self.assertEqual(
                allowed.headers.get("access-control-allow-origin"), "http://allowed.test"
            )
            blocked = server.request("/api/stats", headers={"Origin": "https://evil.example"})
            self.assertNotIn("access-control-allow-origin", blocked.headers)

    def test_cors_preflight_does_not_reflect_untrusted_origin(self) -> None:
        with TestServer() as server:
            response = server.request(
                "/api/stats",
                method="OPTIONS",
                key=None,
                headers={
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "X-API-Key",
                },
            )
            self.assertNotIn("access-control-allow-origin", response.headers)


class RateLimitAndBodyLimitTests(unittest.TestCase):
    def test_rate_limit_returns_429_with_retry_after(self) -> None:
        with TestServer(rate_limit_per_minute=2) as server:
            self.assertEqual(server.request("/api/stats").status, 200)
            self.assertEqual(server.request("/api/stats").status, 200)
            response = server.request("/api/stats")
            self.assertEqual(response.status, 429)
            self.assertIn("retry-after", response.headers)

    def test_oversized_body_is_rejected(self) -> None:
        with TestServer(max_body_bytes=1024) as server:
            response = server.request(
                "/api/stealers/ingest",
                method="POST",
                body=b"x" * 4096,
                raw=True,
            )
            self.assertEqual(response.status, 413)


class DemoPolicyAndScanTests(unittest.TestCase):
    def test_demo_mode_blocks_non_reserved_domains(self) -> None:
        with TestServer() as server:
            response = server.request(
                "/api/scan",
                method="POST",
                body={"domain": "real-company.com", "deep_scan_surface": False},
            )
            self.assertEqual(response.status, 403)
            self.assertIn("reserved test domains", response.json()["detail"])

    def test_demo_scan_is_labelled_and_persisted(self) -> None:
        with TestServer() as server:
            response = server.request(
                "/api/scan",
                method="POST",
                body={
                    "domain": "example.com",
                    "deep_scan_surface": False,
                    "deep_scan_code": True,
                    "deep_scan_paste": True,
                    "deep_scan_stealers": True,
                    "deep_scan_teleint": True,
                    "deep_scan_darknet": True,
                    "deep_scan_iab": True,
                    "include_simulated": True,
                },
            )
            self.assertEqual(response.status, 200)
            result = response.json()
            self.assertEqual(result["target_domain"], "example.com")
            self.assertGreater(result["findings_breakdown"]["total"], 0)
            self.assertTrue(result["data_quality"]["simulated"])
            self.assertEqual(result["data_quality"]["live_findings"], 0)
            self.assertEqual(result["data_quality"]["simulated_findings"], 16)
            self.assertTrue(all(item["data_origin"] == "SIMULATED" for item in result["threats"]))
            self.assertTrue(all(item["title"].startswith("[DEMO]") for item in result["threats"]))
            self.assertTrue(
                all(layer["data_origin"] in {"SIMULATED", "NONE"} for layer in result["layers"])
            )

            threats = server.request("/api/threats?limit=2").json()
            self.assertGreaterEqual(threats["total"], 11)
            self.assertEqual(len(threats["items"]), 2)
            self.assertEqual(threats["limit"], 2)

    def test_include_simulated_false_returns_no_fake_evidence(self) -> None:
        with TestServer() as server:
            response = server.request(
                "/api/scan",
                method="POST",
                body={
                    "domain": "example.net",
                    "deep_scan_surface": False,
                    "deep_scan_code": False,
                    "deep_scan_paste": False,
                    "deep_scan_stealers": False,
                    "deep_scan_teleint": False,
                    "deep_scan_darknet": False,
                    "deep_scan_iab": False,
                    "include_simulated": False,
                },
            )
            self.assertEqual(response.status, 200)
            result = response.json()
            self.assertEqual(result["findings_breakdown"]["total"], 0)
            self.assertEqual(result["data_quality"]["simulated_findings"], 0)
            self.assertFalse(result["data_quality"]["simulated"])

    def test_scan_preserves_existing_criticality_unless_explicit(self) -> None:
        with TestServer() as server:
            created = server.request(
                "/api/assets",
                method="POST",
                body={
                    "domain": "example.com",
                    "organization_name": "Criticality Test",
                    "criticality": "CRITICAL",
                },
            ).json()
            self.assertEqual(created["criticality"], "CRITICAL")

            quiet_scan = {
                "domain": "example.com",
                "deep_scan_surface": False,
                "deep_scan_code": False,
                "deep_scan_paste": False,
                "deep_scan_stealers": False,
                "deep_scan_teleint": False,
                "deep_scan_darknet": False,
                "deep_scan_iab": False,
                "include_simulated": False,
            }
            self.assertEqual(
                server.request("/api/scan", method="POST", body=quiet_scan).status, 200
            )
            assets = server.request("/api/assets").json()
            asset = next(item for item in assets if item["domain"] == "example.com")
            self.assertEqual(asset["criticality"], "CRITICAL")

            explicit = {**quiet_scan, "criticality": "LOW"}
            self.assertEqual(server.request("/api/scan", method="POST", body=explicit).status, 200)
            assets = server.request("/api/assets").json()
            asset = next(item for item in assets if item["domain"] == "example.com")
            self.assertEqual(asset["criticality"], "LOW")

    def test_invalid_and_ip_domains_are_rejected(self) -> None:
        with TestServer() as server:
            for domain in ("127.0.0.1", "not-a-domain", "<script>alert(1)</script>.com"):
                response = server.request(
                    "/api/scan",
                    method="POST",
                    body={"domain": domain, "deep_scan_surface": False},
                )
                self.assertEqual(response.status, 422, msg=domain)


class AuditAndOverrideTests(unittest.TestCase):
    def test_override_updates_score_and_audit_chain_detects_tampering(self) -> None:
        with TestServer() as server:
            scan = server.request(
                "/api/scan",
                method="POST",
                body={
                    "domain": "example.com",
                    "deep_scan_surface": False,
                    "include_simulated": True,
                },
            ).json()
            threat_id = scan["threats"][0]["id"]
            original = scan["threats"][0]["risk_score"]

            response = server.request(
                f"/api/threats/{threat_id}/override",
                method="POST",
                body={
                    "new_score": 12.5,
                    "reason": "Validated by analyst during triage",
                },
            )
            self.assertEqual(response.status, 200)
            updated = response.json()
            self.assertEqual(updated["risk_score"], 12.5)
            self.assertEqual(updated["original_risk_score"], original)
            self.assertEqual(updated["analyst_override"], 12.5)

            verify = server.request("/api/audit/verify").json()
            self.assertTrue(verify["valid"])

            with server.app.state.db._write() as connection:
                connection.execute(
                    "UPDATE audit_logs SET action_details = 'tampered' "
                    "WHERE id = (SELECT MIN(id) FROM audit_logs)"
                )
            verify = server.request("/api/audit/verify").json()
            self.assertFalse(verify["valid"])
            self.assertIsNotNone(verify["broken_at"])

    def test_override_rejects_short_reason_and_bad_analyst(self) -> None:
        with TestServer() as server:
            scan = server.request(
                "/api/scan",
                method="POST",
                body={
                    "domain": "example.com",
                    "deep_scan_surface": False,
                    "include_simulated": True,
                },
            ).json()
            threat_id = scan["threats"][0]["id"]
            bad_reason = server.request(
                f"/api/threats/{threat_id}/override",
                method="POST",
                body={"new_score": 10, "analyst_id": "SOC", "reason": "bad"},
            )
            self.assertEqual(bad_reason.status, 422)
            bad_analyst = server.request(
                f"/api/threats/{threat_id}/override",
                method="POST",
                body={
                    "new_score": 10,
                    "analyst_id": "<script>",
                    "reason": "A sufficiently long reason",
                },
            )
            self.assertEqual(bad_analyst.status, 422)


class AssetAndStealerTests(unittest.TestCase):
    def test_asset_crud_and_domain_normalisation(self) -> None:
        with TestServer() as server:
            created = server.request(
                "/api/assets",
                method="POST",
                body={
                    "domain": "https://Example.COM/some/path",
                    "organization_name": "Example Org",
                    "industry": "Technology",
                    "criticality": "HIGH",
                    "monitored_keywords": ["Example", "example"],
                },
            )
            self.assertEqual(created.status, 200)
            asset = created.json()
            self.assertEqual(asset["domain"], "example.com")
            self.assertEqual(asset["monitored_keywords"], ["example"])

            listed = server.request("/api/assets").json()
            self.assertTrue(any(item["domain"] == "example.com" for item in listed))

            deleted = server.request("/api/assets/example.com", method="DELETE")
            self.assertEqual(deleted.status, 200)
            self.assertEqual(server.request("/api/assets/example.com", method="DELETE").status, 404)

    def test_asset_rejects_ip_and_reserved_hostnames(self) -> None:
        with TestServer() as server:
            for domain in ("127.0.0.1", "foo.onion", "router.local"):
                response = server.request(
                    "/api/assets",
                    method="POST",
                    body={"domain": domain, "organization_name": "Bad"},
                )
                self.assertEqual(response.status, 422, msg=domain)

    def test_stealer_ingest_masks_password_and_enforces_demo_policy(self) -> None:
        with TestServer() as server:
            text = (
                "https://example.com:443/login\n"
                "USER: alice@example.com\n"
                "PASS: SuperSecret!123\n\n"
                "https://real-company.com/login\n"
                "USER: bob@real-company.com\n"
                "PASS: AnotherSecret!456\n"
            )
            response = server.request(
                "/api/stealers/ingest",
                method="POST",
                body={"text": text, "source": "unit-test"},
            )
            self.assertEqual(response.status, 200)
            payload = response.json()
            self.assertEqual(payload["accepted"], 1)
            self.assertEqual(payload["disallowed_by_demo_policy"], 1)
            self.assertEqual(payload["records"][0]["password_masked"], "********")
            self.assertNotIn("SuperSecret", response.text)
            self.assertNotIn("AnotherSecret", response.text)

            stored = server.request("/api/stealers?limit=10").json()
            self.assertEqual(stored["total"], 1)
            self.assertEqual(stored["items"][0]["target_domain"], "example.com")
            self.assertNotIn("SuperSecret", json.dumps(stored))

    def test_stealer_revoke_is_datastore_only(self) -> None:
        with TestServer() as server:
            server.request(
                "/api/scan",
                method="POST",
                body={
                    "domain": "example.com",
                    "deep_scan_surface": False,
                    "include_simulated": True,
                },
            )
            records = server.request("/api/stealers?active_only=true&limit=10").json()
            self.assertGreater(records["total"], 0)
            stealer_id = records["items"][0]["id"]
            response = server.request(
                f"/api/stealers/{stealer_id}/revoke",
                method="POST",
                body={"confirm": True},
            )
            self.assertEqual(response.status, 200)
            self.assertFalse(response.json()["external_action_executed"])
            after = server.request("/api/stealers?limit=10").json()
            item = next(item for item in after["items"] if item["id"] == stealer_id)
            self.assertFalse(item["has_active_session"])
            self.assertTrue(item["remediation_status"].startswith("REVOKED"))


class StixAndTaxiiTests(unittest.TestCase):
    def test_stix_export_is_valid_and_deterministic(self) -> None:
        with TestServer() as server:
            server.request(
                "/api/scan",
                method="POST",
                body={
                    "domain": "example.com",
                    "deep_scan_surface": False,
                    "include_simulated": True,
                },
            )
            first = server.request("/api/export/stix/example.com")
            self.assertEqual(first.status, 200)
            self.assertIn("attachment", first.headers["content-disposition"])
            bundle = first.json()
            self.assertIsNone(validate_bundle(bundle))
            self.assertTrue(bundle["objects"])
            self.assertTrue(any(obj["type"] == "indicator" for obj in bundle["objects"]))
            self.assertTrue(
                all(
                    obj.get("x_breachsignal_data_origin") == "SIMULATED"
                    for obj in bundle["objects"]
                    if obj["type"] == "indicator"
                )
            )

    def test_stix_export_rejects_unknown_domain_and_invalid_domain(self) -> None:
        with TestServer() as server:
            self.assertEqual(server.request("/api/export/stix/example.org").status, 404)
            self.assertEqual(server.request("/api/export/stix/127.0.0.1").status, 422)

    def test_taxii_requires_auth_and_returns_stix_objects(self) -> None:
        with TestServer() as server:
            self.assertEqual(server.request("/taxii2/", key=None).status, 401)
            server.request(
                "/api/scan",
                method="POST",
                body={
                    "domain": "example.com",
                    "deep_scan_surface": False,
                    "include_simulated": True,
                },
            )
            discovery = server.request("/taxii2/")
            self.assertEqual(discovery.status, 200)
            self.assertEqual(discovery.json()["api_roots"], ["/taxii2/api1/"])
            self.assertIn("application/taxii+json", discovery.headers["content-type"])
            root = server.request("/taxii2/api1/")
            self.assertEqual(root.status, 200)
            self.assertIn("versions", root.json())
            collections = server.request("/taxii2/api1/collections/").json()
            self.assertEqual(collections["collections"][0]["id"], "breachsignal-threats")
            detail = server.request("/taxii2/api1/collections/breachsignal-threats/")
            self.assertEqual(detail.status, 200)
            self.assertTrue(detail.json()["can_read"])

            objects = server.request(
                "/taxii2/api1/collections/breachsignal-threats/objects/?domain=example.com"
            ).json()
            self.assertTrue(objects["objects"])
            self.assertFalse(objects["more"])

            page = server.request(
                "/taxii2/api1/collections/breachsignal-threats/objects/"
                "?match[type]=indicator&limit=2"
            ).json()
            self.assertEqual(len(page["objects"]), 2)
            self.assertTrue(page["more"])
            self.assertIsNotNone(page["next"])

            indicator_id = page["objects"][0]["id"]
            single = server.request(
                f"/taxii2/api1/collections/breachsignal-threats/objects/{indicator_id}/"
            )
            self.assertEqual(single.status, 200)
            versions = server.request(
                f"/taxii2/api1/collections/breachsignal-threats/objects/{indicator_id}/versions/"
            )
            self.assertEqual(versions.status, 200)
            self.assertTrue(versions.json()["versions"])

            manifest = server.request(
                "/taxii2/api1/collections/breachsignal-threats/manifest/"
            ).json()
            self.assertTrue(manifest["objects"])
            self.assertIn("date_added", manifest["objects"][0])
            self.assertEqual(
                server.request("/taxii2/api1/collections/unknown/objects/").status,
                404,
            )

    def test_iab_containment_records_audit_without_external_action(self) -> None:
        with TestServer() as server:
            server.request(
                "/api/scan",
                method="POST",
                body={
                    "domain": "example.com",
                    "deep_scan_surface": False,
                    "include_simulated": True,
                },
            )
            listings = server.request("/api/iab?limit=10").json()
            self.assertGreater(listings["total"], 0)
            listing_id = listings["items"][0]["id"]
            response = server.request(
                f"/api/iab/{listing_id}/contain",
                method="POST",
                body={"confirm": True},
            )
            self.assertEqual(response.status, 200)
            self.assertFalse(response.json()["external_action_executed"])
            audit = server.request("/api/audit?limit=20").json()
            self.assertTrue(
                any(item["event_type"] == "IAB_CONTAINMENT_REVIEW" for item in audit["items"])
            )


class WebhookSecurityTests(unittest.TestCase):
    def test_ssrf_guard_blocks_private_and_non_http_urls(self) -> None:
        for url in (
            "http://127.0.0.1/",
            "http://localhost/",
            "http://10.0.0.1/",
            "file:///etc/passwd",
            "gopher://example.com/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(SafeRequestError):
                    safe_request(url, timeout=1.0)

    def test_webhook_test_failure_is_dead_lettered(self) -> None:
        with TestServer() as server:
            response = server.request(
                "/api/webhook/test",
                method="POST",
                body={"url": "http://127.0.0.1:8000/", "integration_type": "SIEM"},
            )
            self.assertEqual(response.status, 200)
            payload = response.json()
            self.assertFalse(payload["delivered"])
            self.assertTrue(payload["dlq_id"])
            dlq = server.request("/api/dlq").json()
            self.assertGreaterEqual(dlq["total"], 1)

    def test_webhook_receiver_requires_signature_when_configured(self) -> None:
        body = b'{"event":"unit-test"}'
        secret = "unit-test-secret"
        with TestServer(webhook_signing_secret=secret) as server:
            unsigned = server.request(
                "/api/webhook/receiver", method="POST", body=body, raw=True, key=None
            )
            self.assertEqual(unsigned.status, 401)

            bad = server.request(
                "/api/webhook/receiver",
                method="POST",
                body=body,
                raw=True,
                key=None,
                headers={"X-BreachSignal-Signature": "not-a-signature"},
            )
            self.assertEqual(bad.status, 401)

            timestamp = str(int(time.time()))
            nonce = "unit-test-nonce-0001"
            good = server.request(
                "/api/webhook/receiver",
                method="POST",
                body=body,
                raw=True,
                key=None,
                headers={
                    "X-BreachSignal-Timestamp": timestamp,
                    "X-BreachSignal-Nonce": nonce,
                    "X-BreachSignal-Signature": sign_payload(
                        secret, body, timestamp=timestamp, nonce=nonce
                    ),
                },
            )
            self.assertEqual(good.status, 200)
            self.assertEqual(good.json()["status"], "ACCEPTED")

            array_body = b"[]"
            invalid_ts = str(int(time.time()))
            invalid_nonce = "unit-test-nonce-0002"
            invalid = server.request(
                "/api/webhook/receiver",
                method="POST",
                body=array_body,
                raw=True,
                key=None,
                headers={
                    "X-BreachSignal-Timestamp": invalid_ts,
                    "X-BreachSignal-Nonce": invalid_nonce,
                    "X-BreachSignal-Signature": sign_payload(
                        secret, array_body, timestamp=invalid_ts, nonce=invalid_nonce
                    ),
                },
            )
            self.assertEqual(invalid.status, 400)


class SeedDataTests(unittest.TestCase):
    def test_seed_uses_only_reserved_domains_and_marks_simulated(self) -> None:
        with TestServer(seed_demo_data=True) as server:
            assets = server.request("/api/assets").json()
            self.assertEqual(len(assets), 3)
            for asset in assets:
                self.assertTrue(
                    asset["domain"].endswith(".example") or asset["domain"].endswith(".test")
                )
                self.assertEqual(asset["data_origin"], "SIMULATED")

            threats = server.request("/api/threats?limit=200").json()
            self.assertGreater(threats["total"], 0)
            for item in threats["items"]:
                self.assertEqual(item["data_origin"], "SIMULATED")
                self.assertTrue(item["title"].startswith("[DEMO]"))

            serialized = json.dumps(threats)
            for forbidden in ("bankalbilad", "aramco", "stc.com", "real-company"):
                self.assertNotIn(forbidden, serialized.lower())

    def test_seed_is_idempotent(self) -> None:
        with TestServer(seed_demo_data=True) as server:
            first = len(server.request("/api/assets").json())
            second = len(server.request("/api/assets").json())
            self.assertEqual(first, second)
            self.assertEqual(first, 3)


class EngineUnitTests(unittest.TestCase):
    def test_risk_score_is_bounded_and_severity_ordered(self) -> None:
        critical = ThreatRiskScorer.calculate_score(
            severity="CRITICAL",
            source="Stealer Log (RedLine/Vidar/Lumma)",
            confidence=0.99,
            asset_criticality="CRITICAL",
            has_active_session=True,
        )
        low = ThreatRiskScorer.calculate_score(
            severity="LOW",
            source="Paste Site (Pastebin/Ghostbin)",
            confidence=0.2,
            asset_criticality="LOW",
        )
        self.assertGreater(critical, low)
        self.assertGreaterEqual(critical, 1)
        self.assertLessEqual(critical, 100)
        self.assertGreaterEqual(low, 1)
        self.assertLessEqual(low, 100)

    def test_risk_explanation_is_reproducible(self) -> None:
        explanation = ThreatRiskScorer.explain(
            severity="HIGH",
            source="TELEINT (Telegram/Discord)",
            confidence=0.8,
            asset_criticality="HIGH",
        )
        self.assertEqual(explanation["formula_version"], "3.0")
        self.assertIn("score", explanation)
        self.assertIn("source_weight", explanation)
        self.assertGreaterEqual(explanation["score"], 5.0)
        self.assertLessEqual(explanation["score"], 100.0)

    def test_aggregate_handles_empty_and_bounds(self) -> None:
        self.assertEqual(ThreatRiskScorer.aggregate([]), 0.0)
        value = ThreatRiskScorer.aggregate([100, 80, 60, 40])
        self.assertGreaterEqual(value, 0)
        self.assertLessEqual(value, 100)

    def test_nlp_extractor_finds_entities_and_ignores_files(self) -> None:
        entities = ThreatEntityExtractor.extract_entities(
            "Contact alice@example.com or admin@example.org. "
            "Host 203.0.113.10 runs app.js and CVE-2026-12345. "
            "Wallet 1BoatSLRHtKNngkdXEeobR76b53LETtpyT. "
            "LockBit and RDP access mentioned."
        )
        self.assertIn("alice@example.com", entities["emails"])
        self.assertIn("example.com", entities["domains"])
        self.assertIn("203.0.113.10", entities["ips"])
        self.assertIn("CVE-2026-12345", entities["cves"])
        self.assertTrue(entities["crypto_wallets"]["btc"])
        self.assertTrue(entities["detected_threat_actors"])
        self.assertIn("RDP", entities["decoded_slang"])
        self.assertNotIn("app.js", entities["domains"])

    def test_stix_generator_and_validation(self) -> None:
        bundle = STIX21BundleGenerator.generate_bundle(
            [
                {
                    "id": "threat-1",
                    "target_domain": "example.com",
                    "title": "[DEMO] Test finding",
                    "summary": "Simulated finding for a unit test.",
                    "raw_payload_snippet": "email alice@example.com",
                    "mitre_attack_technique": "T1595 Active Scanning",
                    "confidence": 0.7,
                    "risk_score": 55.0,
                    "severity": "HIGH",
                    "source": "Surface OSINT (DNS/TLS/HTTP)",
                    "timestamp": "2026-01-01T00:00:00Z",
                    "data_origin": "SIMULATED",
                }
            ],
            "example.com",
        )
        self.assertIsNone(validate_bundle(bundle))
        self.assertTrue(any(obj["type"] == "attack-pattern" for obj in bundle["objects"]))
        broken = dict(bundle)
        broken["spec_version"] = "2.0"
        self.assertIsNotNone(validate_bundle(broken))

    def test_stealer_parser_masks_deduplicates_and_skips_invalid(self) -> None:
        text = (
            "https://example.com:443/login\n"
            "USER: alice@example.com\n"
            "PASS: TopSecret1\n\n"
            "https://example.com:443/login\n"
            "USER: alice@example.com\n"
            "PASS: TopSecret1\n\n"
            "not a valid block\n"
        )
        records, skipped = parse_stealer_text(text, "unit-test")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["password_masked"], "********")
        self.assertNotIn("TopSecret1", json.dumps(records))
        self.assertGreaterEqual(skipped, 1)


class ConfigurationGuardTests(unittest.TestCase):
    def test_default_app_version_tracks_pyproject(self) -> None:
        with (PROJECT_ROOT / "pyproject.toml").open("rb") as handle:
            project_version = tomllib.load(handle)["project"]["version"]

        self.assertEqual(DEFAULT_APP_VERSION, project_version)
        self.assertEqual(Settings().version, project_version)

    def test_production_requires_api_key(self) -> None:
        environment = {
            "ENVIRONMENT": "production",
            "DEMO_MODE": "false",
            "BREACHSIGNAL_API_KEY": "",
            "ALLOWED_HOSTS": "cti.example.com",
            "ALLOWED_ORIGINS": "https://cti.example.com",
        }
        with mock.patch.dict(os.environ, environment, clear=False):
            with self.assertRaises(ConfigError):
                load_settings()

    def test_production_rejects_wildcard_hosts(self) -> None:
        environment = {
            "ENVIRONMENT": "production",
            "DEMO_MODE": "false",
            "BREACHSIGNAL_API_KEY": "a" * 32,
            "ALLOWED_HOSTS": "*",
            "ALLOWED_ORIGINS": "https://cti.example.com",
        }
        with mock.patch.dict(os.environ, environment, clear=False):
            with self.assertRaises(ConfigError):
                load_settings()

    def test_production_rejects_demo_mode(self) -> None:
        environment = {
            "ENVIRONMENT": "production",
            "DEMO_MODE": "true",
            "BREACHSIGNAL_API_KEY": "a" * 32,
            "ALLOWED_HOSTS": "cti.example.com",
            "ALLOWED_ORIGINS": "https://cti.example.com",
        }
        with mock.patch.dict(os.environ, environment, clear=False):
            with self.assertRaises(ConfigError):
                load_settings()


class FrontendHygieneTests(unittest.TestCase):
    def test_frontend_has_no_hardcoded_key_inline_handlers_or_real_brands(self) -> None:
        frontend = PROJECT_ROOT / "frontend"
        combined = "\n".join(
            (frontend / name).read_text(encoding="utf-8")
            for name in ("index.html", "app.js", "styles.css")
        )
        self.assertNotIn("bs-live-sec-key", combined)
        self.assertNotIn("BREACHSIGNAL_API_KEY=", combined)
        self.assertNotIn("onclick=", combined.lower())
        for brand in ("bankalbilad", "aramco", "stc.com", "real-company"):
            self.assertNotIn(brand, combined.lower())
        self.assertIn("example.com", combined)
        self.assertIn("sessionStorage", (frontend / "app.js").read_text(encoding="utf-8"))

    def test_env_example_documents_every_supported_variable(self) -> None:
        config_source = (PROJECT_ROOT / "backend" / "config.py").read_text(encoding="utf-8")
        tree = ast.parse(config_source)
        env_readers = {"_env", "_as_bool", "_as_int", "_as_float", "_as_list"}
        supported: set[str] = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id not in env_readers or not node.args:
                continue
            first_arg = node.args[0]
            if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                supported.add(first_arg.value)

        example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
        documented: set[str] = set()
        for raw_line in example.splitlines():
            line = raw_line.strip()
            if line.startswith("#"):
                line = line[1:].strip()
            if "=" not in line:
                continue
            key = line.split("=", 1)[0].strip()
            if key and key.replace("_", "").isalnum() and key.upper() == key:
                documented.add(key)

        self.assertGreaterEqual(len(supported), 48)
        self.assertSetEqual(documented, supported)
        self.assertIn("BREACH_PROVIDER", supported)
        self.assertIn("PROVIDER_ALLOWED_HOSTS", supported)
        self.assertIn("NOTIFICATION_PROVIDER", supported)

    def test_env_example_has_placeholders_and_no_legacy_secret(self) -> None:
        example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("replace-with-a-random-32-byte-key", example)
        self.assertIn("APP_VERSION=", example)
        self.assertIn("RATE_LIMIT_BACKEND=memory", example)
        self.assertIn("ADAPTIVE_EXECUTION_ENABLED=true", example)
        self.assertNotIn("bs-dev-", example)
        self.assertNotIn("SecureTorPass", example)

        # A local .env is intentionally gitignored; validate it only when present.
        env_path = PROJECT_ROOT / ".env"
        if env_path.exists():
            env_text = env_path.read_text(encoding="utf-8")
            self.assertNotIn("super-secret", env_text.lower())
            self.assertNotIn("SecureTorPass", env_text)


class LoggingConfigTests(unittest.TestCase):
    def test_logging_config_creates_json_formatter(self) -> None:
        configure_logging("INFO")
        root = logging.getLogger()
        self.assertTrue(any(isinstance(h, logging.StreamHandler) for h in root.handlers))
        formatter = root.handlers[0].formatter if root.handlers else None
        self.assertIsInstance(formatter, JsonFormatter)


if __name__ == "__main__":
    unittest.main(verbosity=2)
