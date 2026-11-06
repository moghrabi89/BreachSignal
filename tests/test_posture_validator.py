"""Tests for SecurityPostureValidator worker (Phase 5).

Verifies context-aware, bounded, non-destructive security posture validation:
- HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
- Cookie security attributes (Secure, HttpOnly, SameSite)
- API CORS policies (wildcard credentials)
- Detailed server banner disclosures
- Execution limits (max targets, timeouts, cancellations)
- Evidence graph integration & planner governance
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from backend.adaptive import (
    DeterministicPlanner,
    EvidenceGraphService,
    ObservationNormalizer,
    PolicyGate,
)
from backend.adaptive.planner import RuleCandidate
from backend.adaptive.workers.posture_validator import (
    NAME as POSTURE_VALIDATOR_NAME,
)
from backend.adaptive.workers.posture_validator import (
    PostureValidationLimits,
    SecurityPostureValidator,
)
from backend.collectors.base import CollectorOutcome
from backend.database import Database
from backend.security import SafeRequestError


class MockHttpClient:
    def __init__(self, routes: dict[str, dict[str, Any]]) -> None:
        self.routes = routes
        self.call_count = 0

    def __call__(
        self,
        url: str,
        method: str = "GET",
        timeout: float = 5.0,
        max_bytes: int = 65536,
    ) -> dict[str, Any]:
        self.call_count += 1
        alt_url = url[:-1] if url.endswith("/") else url + "/"
        res = self.routes.get(url) or self.routes.get(alt_url)
        if res is not None:
            if "error" in res:
                raise res["error"]
            return {
                "status": res.get("status", 200),
                "headers": res.get("headers", {}),
                "body": res.get("body", b""),
                "text": res.get("text", ""),
                "url": url,
                "ip": "93.184.216.34",
            }
        # Default safe mock response
        return {
            "status": 200,
            "headers": {"content-type": "text/html; charset=utf-8"},
            "body": b"<html><body>OK</body></html>",
            "text": "<html><body>OK</body></html>",
            "url": url,
            "ip": "93.184.216.34",
        }


class SecurityPostureValidatorTests(unittest.TestCase):
    def test_clean_hardened_endpoint_produces_zero_critical_findings(self) -> None:
        routes = {
            "https://example.com/": {
                "status": 200,
                "headers": {
                    "content-type": "text/html; charset=utf-8",
                    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
                    "content-security-policy": "default-src 'self'; script-src 'self'",
                    "x-frame-options": "DENY",
                    "x-content-type-options": "nosniff",
                    "referrer-policy": "strict-origin-when-cross-origin",
                    "permissions-policy": "camera=(), microphone=(), geolocation=()",
                    "server": "cloudflare",
                },
            }
        }
        client = MockHttpClient(routes)
        validator = SecurityPostureValidator(
            limits=PostureValidationLimits(max_targets=1),
            http_client=client,
        )
        res = validator.validate_target("example.com", endpoints_to_inspect=["https://example.com/"])
        self.assertEqual(res.completeness, "COMPLETE")
        self.assertEqual(res.total_inspected, 1)
        self.assertEqual(len(res.findings), 0)

    def test_missing_headers_generates_standard_findings(self) -> None:
        routes = {
            "https://example.com/": {
                "status": 200,
                "headers": {
                    "content-type": "text/html; charset=utf-8",
                    "content-security-policy": "default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval'",
                    "server": "Apache/2.4.41 (Ubuntu)",
                },
            }
        }
        client = MockHttpClient(routes)
        validator = SecurityPostureValidator(
            limits=PostureValidationLimits(max_targets=1),
            http_client=client,
        )
        res = validator.validate_target("example.com", endpoints_to_inspect=["https://example.com/"])
        self.assertEqual(res.completeness, "COMPLETE")

        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("HSTS_MISSING", rule_ids)
        self.assertIn("CSP_UNSAFE_INLINE", rule_ids)
        self.assertIn("CSP_UNSAFE_EVAL", rule_ids)
        self.assertIn("CLICKJACKING_RISK", rule_ids)
        self.assertIn("MISSING_NOSNIFF", rule_ids)
        self.assertIn("SERVER_BANNER_DISCLOSURE", rule_ids)

    def test_cookie_security_evaluation(self) -> None:
        routes = {
            "https://example.com/login": {
                "status": 200,
                "headers": {
                    "content-type": "text/html",
                    "set-cookie": "session_id=abc123xyz; Path=/; Domain=example.com",
                },
            }
        }
        client = MockHttpClient(routes)
        validator = SecurityPostureValidator(http_client=client)
        res = validator.validate_target("example.com", endpoints_to_inspect=["https://example.com/login"])

        rule_ids = {f.rule_id for f in res.findings}
        self.assertIn("COOKIE_MISSING_SECURE", rule_ids)
        self.assertIn("COOKIE_MISSING_HTTPONLY", rule_ids)
        self.assertIn("COOKIE_MISSING_SAMESITE", rule_ids)

    def test_cors_wildcard_credentials_flagged_critical(self) -> None:
        routes = {
            "https://example.com/api/v1/user": {
                "status": 200,
                "headers": {
                    "content-type": "application/json",
                    "access-control-allow-origin": "*",
                    "access-control-allow-credentials": "true",
                },
            }
        }
        client = MockHttpClient(routes)
        validator = SecurityPostureValidator(http_client=client)
        res = validator.validate_target(
            "example.com",
            endpoints_to_inspect=["https://example.com/api/v1/user"],
        )

        cors_finding = next((f for f in res.findings if f.rule_id == "CORS_WILDCARD_CREDENTIALS"), None)
        self.assertIsNotNone(cors_finding)
        self.assertEqual(cors_finding.severity, "CRITICAL")

    def test_limits_enforced_when_endpoint_count_exceeded(self) -> None:
        endpoints = [f"https://example.com/page-{i}" for i in range(10)]
        client = MockHttpClient({})
        validator = SecurityPostureValidator(
            limits=PostureValidationLimits(max_targets=3),
            http_client=client,
        )
        res = validator.validate_target("example.com", endpoints_to_inspect=endpoints)
        self.assertEqual(res.total_inspected, 3)
        self.assertEqual(res.completeness, "LIMIT_REACHED")
        self.assertTrue(res.stats["limits_reached"])

    def test_cancellation_produces_partial_status(self) -> None:
        endpoints = [f"https://example.com/page-{i}" for i in range(5)]
        client = MockHttpClient({})
        validator = SecurityPostureValidator(http_client=client)
        res = validator.validate_target(
            "example.com",
            endpoints_to_inspect=endpoints,
            is_cancelled=lambda: True,
        )
        self.assertEqual(res.completeness, "PARTIAL")
        self.assertEqual(res.total_inspected, 0)

    def test_all_requests_failed_produces_failed_status(self) -> None:
        routes = {
            "https://example.com/": {"error": SafeRequestError("Connection refused")},
        }
        client = MockHttpClient(routes)
        validator = SecurityPostureValidator(
            limits=PostureValidationLimits(max_targets=1),
            http_client=client,
        )
        res = validator.validate_target("example.com", endpoints_to_inspect=["https://example.com/"])
        self.assertEqual(res.completeness, "FAILED")
        self.assertEqual(res.total_inspected, 0)

    def test_as_collector_outcome_structure(self) -> None:
        client = MockHttpClient({})
        validator = SecurityPostureValidator(
            limits=PostureValidationLimits(max_targets=1),
            http_client=client,
        )
        res = validator.validate_target("example.com", endpoints_to_inspect=["https://example.com/"])
        outcome = res.as_collector_outcome()
        self.assertEqual(outcome.name, POSTURE_VALIDATOR_NAME)
        self.assertEqual(outcome.layer, 3)
        self.assertEqual(outcome.data_origin, "VALIDATION_WORKER")
        self.assertIn("findings", outcome.details)
        self.assertIn("endpoint_results", outcome.details)


class PostureEvidenceGraphAndPlannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-posture-")
        root = Path(self.tmp.name)
        self.db_path = root / "test.db"
        self.audit_path = root / "audit.jsonl"
        self.db = Database(self.db_path, self.audit_path)
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.normalizer = ObservationNormalizer()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_normalizer_integrates_posture_validation_outcome_cleanly(self) -> None:
        outcome = CollectorOutcome(
            name=POSTURE_VALIDATOR_NAME,
            layer=3,
            status="ok",
            data_origin="VALIDATION_WORKER",
            details={
                "target": "example.com",
                "total_inspected": 2,
                "completeness": "COMPLETE",
                "stats": {"duration_seconds": 0.5},
                "endpoint_results": [
                    {
                        "url": "https://example.com/",
                        "method": "GET",
                        "status_code": 200,
                        "content_type": "text/html",
                        "is_api": False,
                    },
                    {
                        "url": "https://example.com/api/status",
                        "method": "GET",
                        "status_code": 200,
                        "content_type": "application/json",
                        "is_api": True,
                    },
                ],
                "findings": [
                    {
                        "rule_id": "HSTS_MISSING",
                        "category": "TRANSPORT_SECURITY",
                        "severity": "HIGH",
                        "target_url": "https://example.com/",
                        "title": "HSTS Missing",
                        "description": "No HSTS header.",
                        "recommendation": "Add HSTS.",
                    }
                ],
            },
        )
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-posture-graph",
            outcomes=[outcome],
        )
        readback = self.graph.commit(bundle)
        self.assertEqual(readback["foreign_key_issues"], [])

        obs = self.graph.observations_for_run("run-posture-graph")
        obs_types = {o["observation_type"] for o in obs}
        self.assertIn("SECURITY_POSTURE_ASSESSMENT", obs_types)
        self.assertIn("POSTURE_FINDING", obs_types)

    def test_planner_selects_posture_validator_when_app_topology_exists(self) -> None:
        # Commit an application mapping outcome so APPLICATION and PAGE exist in graph
        mapping_outcome = CollectorOutcome(
            name="ApplicationMapper",
            layer=3,
            status="ok",
            data_origin="PASSIVE_MAPPING",
            details={
                "target": "example.com",
                "completeness": "COMPLETE",
                "pages": [{"url": "https://example.com/", "discovered_url": "https://example.com/"}],
                "endpoints": [{"method": "GET", "path": "/"}],
                "forms": [],
                "scripts": [],
                "openapi_docs": [],
                "auth_surfaces": [],
                "failures": [],
            },
        )
        bundle = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-plan-posture-1",
            outcomes=[mapping_outcome],
        )
        self.graph.commit(bundle)
        delta = self.graph.material_delta_since_prior_run("example.com", "run-plan-posture-1")

        decisions = DeterministicPlanner(self.db).plan_run(
            run_id="run-plan-posture-1",
            target="example.com",
            criticality="HIGH",
            material_delta=delta,
        )
        posture_dec = next((d for d in decisions if d["collector"] == POSTURE_VALIDATOR_NAME), None)
        self.assertIsNotNone(posture_dec)
        self.assertEqual(posture_dec["decision"], "SELECTED")
        self.assertEqual(posture_dec["action"], "VALIDATE_POSTURE")

    def test_planner_skips_posture_validator_when_authoritative_and_no_delta(self) -> None:
        mapping_outcome = CollectorOutcome(
            name="ApplicationMapper",
            layer=3,
            status="ok",
            data_origin="PASSIVE_MAPPING",
            details={
                "target": "example.com",
                "completeness": "COMPLETE",
                "pages": [{"url": "https://example.com/", "discovered_url": "https://example.com/"}],
                "endpoints": [{"method": "GET", "path": "/"}],
                "forms": [],
                "scripts": [],
                "openapi_docs": [],
                "auth_surfaces": [],
                "failures": [],
            },
        )
        posture_outcome = CollectorOutcome(
            name=POSTURE_VALIDATOR_NAME,
            layer=3,
            status="ok",
            data_origin="VALIDATION_WORKER",
            details={
                "target": "example.com",
                "total_inspected": 1,
                "completeness": "COMPLETE",
                "findings": [],
            },
        )
        bundle1 = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-posture-auth-1",
            outcomes=[mapping_outcome, posture_outcome],
        )
        self.graph.commit(bundle1)

        bundle2 = self.normalizer.normalize_outcomes(
            target="example.com",
            run_id="run-posture-auth-2",
            outcomes=[mapping_outcome, posture_outcome],
            previous_run_id="run-posture-auth-1",
        )
        self.graph.commit(bundle2)
        no_delta = self.graph.material_delta_since_prior_run("example.com", "run-posture-auth-2")

        decisions = DeterministicPlanner(self.db).plan_run(
            run_id="run-posture-auth-2",
            target="example.com",
            criticality="HIGH",
            material_delta=no_delta,
        )
        posture_dec = next((d for d in decisions if d["collector"] == POSTURE_VALIDATOR_NAME), None)
        if posture_dec is not None:
            self.assertEqual(posture_dec["decision"], "SKIPPED")

    def test_policy_gate_authorizes_security_posture_validator_under_local_safe(self) -> None:
        gate = PolicyGate()
        policy = gate.policy_for_run("run-policy-posture")
        self.assertIn(POSTURE_VALIDATOR_NAME, policy["allowed_collectors"])

        candidate = RuleCandidate(
            rule_id="POSTURE_VALIDATION",
            trigger="test trigger",
            action_type="VALIDATE_POSTURE",
            collector_name=POSTURE_VALIDATOR_NAME,
            target="example.com",
            hypothesis_id=None,
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=5.0,
            policy_risk=0.0,
            policy_class="LOCAL_SAFE",
        )
        allowed, reason = gate.evaluate(candidate, policy)
        self.assertTrue(allowed)
        self.assertIn("LOCAL_SAFE policy", reason)


if __name__ == "__main__":
    unittest.main()
