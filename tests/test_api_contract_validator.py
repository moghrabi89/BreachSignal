"""Tests for ApiContractValidator worker (Phase 6).

Verifies safe, non-destructive, bounded API contract and exposure validation:
- Parsing OpenAPI 3.x and Swagger 2.0 schemas (JSON and YAML).
- Malformed schema handling without uncaught exceptions.
- Detection and blocking of external $ref references (SSRF protection).
- Operation extraction, security scheme evaluation, and deprecated route detection.
- Correlation of observed endpoints against documented path templates (identifying shadow APIs).
- Missing authentication on sensitive endpoints.
- Read-only probing governance (GET/HEAD/OPTIONS allowed, mutation methods strictly blocked).
- Auth enforcement mismatch detection.
- Normalizer integration and SQLite Evidence Graph commit.
- Adaptive Planner candidate generation, PolicyGate authorization, and saturation logic.
"""

from __future__ import annotations

import json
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
from backend.adaptive.workers.api_validator import (
    NAME as API_VALIDATOR_NAME,
)
from backend.adaptive.workers.api_validator import (
    ApiContractValidator,
    ApiValidationLimits,
)
from backend.collectors.base import CollectorOutcome
from backend.database import Database


class MockHttpClient:
    def __init__(self, routes: dict[str, dict[str, Any]]) -> None:
        self.routes = routes
        self.probed_methods: list[tuple[str, str]] = []
        self.call_count = 0

    def __call__(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        timeout: float = 5.0,
        max_bytes: int = 65536,
    ) -> dict[str, Any]:
        self.call_count += 1
        self.probed_methods.append((method.upper(), url))
        alt_url = url[:-1] if url.endswith("/") else url + "/"
        res = self.routes.get(url) or self.routes.get(alt_url)
        if res is not None:
            if "error" in res:
                raise res["error"]
            return {
                "status_code": res.get("status_code", res.get("status", 200)),
                "headers": res.get("headers", {}),
                "text": res.get("text", ""),
                "body": res.get("body", b""),
                "url": url,
            }
        return {
            "status_code": 404,
            "headers": {"content-type": "application/json"},
            "text": '{"error": "not found"}',
            "body": b'{"error": "not found"}',
            "url": url,
        }


SAMPLE_OPENAPI_3_JSON = json.dumps(
    {
        "openapi": "3.0.1",
        "info": {
            "title": "BreachSignal Sample API",
            "version": "1.0.0",
            "description": "API for test fixtures",
        },
        "servers": [{"url": "https://api.example.com"}],
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                }
            }
        },
        "security": [{"BearerAuth": []}],
        "paths": {
            "/api/v1/health": {
                "get": {
                    "summary": "Health check",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "OK",
                            "content": {"application/json": {}},
                        }
                    },
                }
            },
            "/api/v1/users": {
                "get": {
                    "summary": "List users",
                    "responses": {
                        "200": {
                            "description": "User list",
                            "content": {"application/json": {}},
                        }
                    },
                },
                "post": {
                    "summary": "Create user",
                    "responses": {"201": {"description": "Created"}},
                },
            },
            "/api/v1/users/{id}": {
                "get": {
                    "summary": "Get user by ID",
                    "responses": {
                        "200": {
                            "description": "User details",
                            "content": {"application/json": {}},
                        }
                    },
                },
                "delete": {
                    "summary": "Delete user",
                    "responses": {"204": {"description": "Deleted"}},
                },
            },
            "/api/v1/legacy/export": {
                "get": {
                    "summary": "Legacy export route",
                    "deprecated": True,
                    "responses": {
                        "200": {
                            "description": "Export data",
                            "content": {"application/json": {}},
                        }
                    },
                }
            },
            "/api/v1/admin/keys": {
                "get": {
                    "summary": "Get admin keys",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "Secret keys",
                            "content": {"application/json": {}},
                        }
                    },
                }
            },
        },
    }
)

SAMPLE_SWAGGER_2_YAML = """
swagger: "2.0"
info:
  title: "Legacy Swagger API"
  version: "2.0.0"
basePath: "/v2"
securityDefinitions:
  ApiKeyHeader:
    type: "apiKey"
    name: "X-API-KEY"
    in: "header"
paths:
  /v2/items:
    get:
      summary: "List items"
      produces:
        - "application/json"
      responses:
        200:
          description: "Success"
"""


class ApiContractValidatorTests(unittest.IsolatedAsyncioTestCase):
    async def test_valid_openapi_3_json_parsing_and_extraction(self) -> None:
        validator = ApiContractValidator(
            base_url="https://api.example.com",
            target_domain="api.example.com",
        )
        result = await validator.validate(
            schema_content=SAMPLE_OPENAPI_3_JSON,
            schema_url="https://api.example.com/openapi.json",
        )

        self.assertEqual(result.completeness, "COMPLETE")
        self.assertIsNotNone(result.schema_metadata)
        self.assertEqual(result.schema_metadata.title, "BreachSignal Sample API")
        self.assertTrue(result.schema_metadata.spec_version.startswith("3."))
        self.assertEqual(len(result.operations), 7)
        self.assertIn("/api/v1/health", result.documented_paths)
        self.assertIn("/api/v1/users", result.documented_paths)
        self.assertIn("/api/v1/users/{id}", result.documented_paths)
        self.assertIn("/api/v1/legacy/export", result.deprecated_endpoints)

    async def test_valid_swagger_2_yaml_parsing(self) -> None:
        validator = ApiContractValidator(
            base_url="https://api.example.com",
            target_domain="api.example.com",
        )
        result = await validator.validate(schema_content=SAMPLE_SWAGGER_2_YAML)

        self.assertEqual(result.completeness, "COMPLETE")
        self.assertIsNotNone(result.schema_metadata)
        self.assertEqual(result.schema_metadata.spec_version, "2.0")
        self.assertIn("ApiKeyHeader", result.schema_metadata.security_schemes)
        self.assertEqual(len(result.operations), 1)
        self.assertEqual(result.operations[0].path, "/v2/items")
        self.assertIn("application/json", result.operations[0].content_types)

    async def test_malformed_openapi_content_handled_cleanly(self) -> None:
        validator = ApiContractValidator(
            base_url="https://api.example.com",
            target_domain="api.example.com",
        )
        result = await validator.validate(schema_content="{invalid json and not yaml: [")

        self.assertEqual(result.completeness, "FAILED")
        malformed_finding = next(
            (f for f in result.findings if f.rule_id == "MALFORMED_OPENAPI_SCHEMA"),
            None,
        )
        self.assertIsNotNone(malformed_finding)
        self.assertEqual(malformed_finding.severity, "HIGH")

    async def test_external_ref_is_blocked_and_reported(self) -> None:
        schema_with_external_ref = {
            "openapi": "3.0.0",
            "info": {"title": "External Ref API", "version": "1.0"},
            "paths": {
                "/api/data": {
                    "get": {
                        "responses": {
                            "200": {
                                "schema": {
                                    "$ref": "http://169.254.169.254/latest/meta-data/credentials"
                                }
                            }
                        }
                    }
                }
            },
        }

        mock_http = MockHttpClient({})
        validator = ApiContractValidator(
            base_url="https://api.example.com",
            target_domain="api.example.com",
            http_client=mock_http,
        )
        result = await validator.validate(schema_content=schema_with_external_ref)

        self.assertEqual(result.completeness, "COMPLETE")
        ref_finding = next(
            (f for f in result.findings if f.rule_id == "SCHEMA_EXTERNAL_REF_BLOCKED"),
            None,
        )
        self.assertIsNotNone(ref_finding)
        self.assertEqual(ref_finding.severity, "MEDIUM")
        self.assertIn("169.254.169.254", ref_finding.observed_value)
        # Ensure zero external network calls were made to the blocked ref
        self.assertEqual(mock_http.call_count, 0)

    async def test_undocumented_endpoint_correlation_with_path_templates(self) -> None:
        validator = ApiContractValidator(
            base_url="https://api.example.com",
            target_domain="api.example.com",
        )
        # Observed endpoints from previous crawl / JavaScript analysis
        observed = [
            "/api/v1/health",
            "/api/v1/users/42",  # Matches /api/v1/users/{id} template
            "/api/v1/hidden/debug",  # Undocumented API route!
            "/about-us",  # Non-API page
        ]
        result = await validator.validate(
            schema_content=SAMPLE_OPENAPI_3_JSON,
            observed_endpoints=observed,
        )

        self.assertIn("/api/v1/hidden/debug", result.undocumented_endpoints)
        # /api/v1/users/42 matched the template, so it should not be in undocumented
        self.assertNotIn("/api/v1/users/42", result.undocumented_endpoints)

        undoc_finding = next(
            (
                f
                for f in result.findings
                if f.rule_id == "UNDOCUMENTED_API_ENDPOINT"
                and f.path == "/api/v1/hidden/debug"
            ),
            None,
        )
        self.assertIsNotNone(undoc_finding)
        self.assertEqual(undoc_finding.severity, "INFO")

    async def test_deprecated_endpoint_flagged(self) -> None:
        validator = ApiContractValidator(
            base_url="https://api.example.com",
            target_domain="api.example.com",
        )
        result = await validator.validate(schema_content=SAMPLE_OPENAPI_3_JSON)
        dep_finding = next(
            (
                f
                for f in result.findings
                if f.rule_id == "DEPRECATED_ENDPOINT_EXPOSED"
                and f.path == "/api/v1/legacy/export"
            ),
            None,
        )
        self.assertIsNotNone(dep_finding)
        self.assertEqual(dep_finding.severity, "LOW")

    async def test_missing_security_on_sensitive_operation(self) -> None:
        validator = ApiContractValidator(
            base_url="https://api.example.com",
            target_domain="api.example.com",
        )
        result = await validator.validate(schema_content=SAMPLE_OPENAPI_3_JSON)
        sec_missing = next(
            (
                f
                for f in result.findings
                if f.rule_id == "SECURITY_MISSING_ON_OPERATION"
                and f.path == "/api/v1/admin/keys"
            ),
            None,
        )
        self.assertIsNotNone(sec_missing)
        self.assertEqual(sec_missing.severity, "HIGH")

    async def test_weak_auth_scheme_over_plaintext_http(self) -> None:
        plaintext_basic_schema = {
            "openapi": "3.0.0",
            "info": {"title": "Plaintext Basic API", "version": "1.0"},
            "components": {
                "securitySchemes": {
                    "BasicAuth": {"type": "http", "scheme": "basic"}
                }
            },
            "paths": {
                "/api/login": {
                    "get": {
                        "security": [{"BasicAuth": []}],
                        "responses": {"200": {"description": "OK"}},
                    }
                }
            },
        }
        validator = ApiContractValidator(
            base_url="http://insecure.example.com",  # Plaintext HTTP!
            target_domain="insecure.example.com",
        )
        result = await validator.validate(schema_content=plaintext_basic_schema)
        weak_finding = next(
            (f for f in result.findings if f.rule_id == "WEAK_AUTH_SCHEME"),
            None,
        )
        self.assertIsNotNone(weak_finding)
        self.assertEqual(weak_finding.severity, "HIGH")

    async def test_safe_read_only_probing_executes_and_blocks_mutations(self) -> None:
        routes = {
            "https://api.example.com/api/v1/health": {
                "status_code": 200,
                "headers": {"content-type": "application/json"},
                "text": '{"status": "UP"}',
            },
            "https://api.example.com/api/v1/users": {
                "status_code": 401,
                "headers": {"content-type": "application/json"},
                "text": '{"error": "unauthorized"}',
            },
            "https://api.example.com/api/v1/users/1": {
                "status_code": 401,
                "headers": {"content-type": "application/json"},
                "text": '{"error": "unauthorized"}',
            },
            "https://api.example.com/api/v1/legacy/export": {
                "status_code": 200,
                "headers": {"content-type": "application/json"},
                "text": "[]",
            },
            "https://api.example.com/api/v1/admin/keys": {
                "status_code": 200,
                "headers": {"content-type": "application/json"},
                "text": '{"keys": []}',
            },
        }
        mock_http = MockHttpClient(routes)
        validator = ApiContractValidator(
            base_url="https://api.example.com",
            target_domain="api.example.com",
            http_client=mock_http,
        )

        result = await validator.validate(
            schema_content=SAMPLE_OPENAPI_3_JSON,
            probe_operations=True,
        )

        self.assertEqual(result.completeness, "COMPLETE")
        # Ensure only GET/HEAD/OPTIONS were probed
        for method, _ in mock_http.probed_methods:
            self.assertIn(method, {"GET", "HEAD", "OPTIONS"})
            self.assertNotIn(method, {"POST", "PUT", "DELETE", "PATCH"})

        # Verify POST and DELETE operations in schema were never called
        probed_methods_set = {m for m, _ in mock_http.probed_methods}
        self.assertNotIn("POST", probed_methods_set)
        self.assertNotIn("DELETE", probed_methods_set)

    async def test_auth_enforcement_mismatch_detected_on_probe(self) -> None:
        # Schema says /api/v1/users requires BearerAuth, but mock server returns 200 unauthenticated
        routes = {
            "https://api.example.com/api/v1/users": {
                "status_code": 200,
                "headers": {"content-type": "application/json"},
                "text": '[{"id": 1, "username": "admin"}]',
            }
        }
        mock_http = MockHttpClient(routes)
        validator = ApiContractValidator(
            base_url="https://api.example.com",
            target_domain="api.example.com",
            limits=ApiValidationLimits(max_endpoints_to_probe=2),
            http_client=mock_http,
        )
        result = await validator.validate(
            schema_content=SAMPLE_OPENAPI_3_JSON,
            probe_operations=True,
        )

        mismatch_finding = next(
            (f for f in result.findings if f.rule_id == "AUTH_ENFORCEMENT_MISMATCH"),
            None,
        )
        self.assertIsNotNone(mismatch_finding)
        self.assertEqual(mismatch_finding.severity, "MEDIUM")


class ApiContractEvidenceGraphAndPlannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="breachsignal-api-contract-")
        root = Path(self.tmp.name)
        self.db_path = root / "test.db"
        self.audit_path = root / "audit.jsonl"
        self.db = Database(self.db_path, self.audit_path)
        self.db.init()
        self.graph = EvidenceGraphService(self.db)
        self.normalizer = ObservationNormalizer()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_normalizer_integrates_api_contract_validation_outcome_cleanly(self) -> None:
        run_id = "test-run-api-contract-norm"
        target = "api.example.com"

        outcome_details = {
            "target": target,
            "schema_url": "https://api.example.com/openapi.json",
            "spec_version": "3.0.1",
            "title": "BreachSignal Sample API",
            "total_operations": 5,
            "documented_paths": ["/api/v1/health", "/api/v1/users", "/api/v1/users/{id}"],
            "observed_paths": ["/api/v1/health", "/api/v1/users", "/api/v1/shadow/keys"],
            "undocumented_endpoints": ["/api/v1/shadow/keys"],
            "unobserved_endpoints": ["/api/v1/users/{id}"],
            "deprecated_endpoints": ["/api/v1/legacy/export"],
            "findings": [
                {
                    "rule_id": "UNDOCUMENTED_API_ENDPOINT",
                    "severity": "INFO",
                    "title": "Undocumented API Endpoint",
                    "description": "Shadow endpoint /api/v1/shadow/keys",
                    "recommendation": "Review endpoint",
                    "path": "/api/v1/shadow/keys",
                }
            ],
            "operations": [
                {
                    "path": "/api/v1/health",
                    "method": "GET",
                    "requires_auth": False,
                    "deprecated": False,
                    "summary": "Health check",
                },
                {
                    "path": "/api/v1/users",
                    "method": "GET",
                    "requires_auth": True,
                    "deprecated": False,
                    "summary": "List users",
                },
            ],
            "completeness": "COMPLETE",
            "stats": {"duration_seconds": 0.05},
        }

        outcome = CollectorOutcome(
            name=API_VALIDATOR_NAME,
            layer=3,
            status="ok",
            data_origin="VALIDATION_WORKER",
            details=outcome_details,
            findings=outcome_details["findings"],
            notes="ApiContractValidator analyzed 5 operations.",
        )

        bundle = self.normalizer.normalize_outcomes(target=target, run_id=run_id, outcomes=[outcome])
        readback = self.graph.commit(bundle)
        self.assertEqual(readback["foreign_key_issues"], [])

        obs = self.graph.observations_for_run(run_id)
        obs_types = {o["observation_type"] for o in obs}
        self.assertIn("API_CONTRACT_ASSESSMENT", obs_types)
        self.assertIn("UNDOCUMENTED_API_ENDPOINT", obs_types)
        self.assertIn("API_CONTRACT_FINDING", obs_types)

    def test_planner_selects_api_contract_validator_when_openapi_discovered(self) -> None:
        run_id = "test-run-api-planner-1"
        target = "api.example.com"

        mapping_outcome = CollectorOutcome(
            name="ApplicationMapper",
            layer=3,
            status="ok",
            data_origin="PASSIVE_MAPPING",
            details={
                "target": target,
                "completeness": "COMPLETE",
                "pages": [{"url": f"https://{target}/", "discovered_url": f"https://{target}/"}],
                "endpoints": [{"method": "GET", "path": "/api/v1/users"}],
                "forms": [],
                "scripts": [],
                "openapi_docs": [{"schema_url": f"https://{target}/openapi.json", "spec_version": "3.0.0"}],
                "auth_surfaces": [],
                "failures": [],
            },
        )
        bundle = self.normalizer.normalize_outcomes(target=target, run_id=run_id, outcomes=[mapping_outcome])
        self.graph.commit(bundle)
        delta = self.graph.material_delta_since_prior_run(target, run_id)
        delta["api_check"] = True

        decisions = DeterministicPlanner(self.db).plan_run(
            run_id=run_id,
            target=target,
            criticality="HIGH",
            material_delta=delta,
        )

        api_decision = next(
            (d for d in decisions if d["collector"] == API_VALIDATOR_NAME),
            None,
        )
        self.assertIsNotNone(api_decision)
        self.assertEqual(api_decision["decision"], "SELECTED")
        self.assertEqual(api_decision["rule_id"], "API_CONTRACT_VALIDATION")
        self.assertEqual(api_decision["policy_result"], "PASS")

    def test_planner_skips_api_validator_when_authoritative_and_no_delta(self) -> None:
        run_id = "test-run-api-planner-sat"
        target = "api.example.com"

        mapping_outcome = CollectorOutcome(
            name="ApplicationMapper",
            layer=3,
            status="ok",
            data_origin="PASSIVE_MAPPING",
            details={
                "target": target,
                "completeness": "COMPLETE",
                "pages": [{"url": f"https://{target}/", "discovered_url": f"https://{target}/"}],
                "endpoints": [{"method": "GET", "path": "/api/v1/health"}],
                "forms": [],
                "scripts": [],
                "openapi_docs": [{"schema_url": f"https://{target}/openapi.json", "spec_version": "3.0.0"}],
                "auth_surfaces": [],
                "failures": [],
            },
        )
        api_outcome = CollectorOutcome(
            name=API_VALIDATOR_NAME,
            layer=3,
            status="ok",
            data_origin="VALIDATION_WORKER",
            details={
                "target": target,
                "schema_url": f"https://{target}/openapi.json",
                "completeness": "COMPLETE",
                "operations": [],
                "documented_paths": ["/api/v1/health"],
                "observed_paths": ["/api/v1/health"],
                "undocumented_endpoints": [],
                "findings": [],
            },
            notes="Authoritative API contract assessment.",
        )
        bundle = self.normalizer.normalize_outcomes(target=target, run_id=run_id, outcomes=[mapping_outcome, api_outcome])
        self.graph.commit(bundle)

        run2_id = "test-run-api-planner-sat-2"
        bundle2 = self.normalizer.normalize_outcomes(
            target=target,
            run_id=run2_id,
            outcomes=[mapping_outcome, api_outcome],
            previous_run_id=run_id,
        )
        self.graph.commit(bundle2)
        delta2 = self.graph.material_delta_since_prior_run(target, run2_id)

        decisions = DeterministicPlanner(self.db).plan_run(
            run_id=run2_id,
            target=target,
            criticality="HIGH",
            material_delta=delta2,
        )

        api_decision = next(
            (d for d in decisions if d["collector"] == API_VALIDATOR_NAME),
            None,
        )
        if api_decision:
            self.assertIn(api_decision["decision"], {"SKIPPED", "DEFERRED"})

    def test_policy_gate_authorizes_api_contract_validator_under_local_safe(self) -> None:
        policy_gate = PolicyGate()
        policy = policy_gate.policy_for_run("run-policy-test")

        valid_candidate = RuleCandidate(
            rule_id="API_CONTRACT_VALIDATION",
            trigger="api surface review",
            action_type="VALIDATE_API_CONTRACT",
            collector_name=API_VALIDATOR_NAME,
            target="api.example.com",
            hypothesis_id=None,
            target_entity_id="entity-123",
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=5.0,
            policy_risk=0.0,
            policy_class="LOCAL_SAFE",
        )
        allowed, reason = policy_gate.evaluate(valid_candidate, policy)
        self.assertTrue(allowed)
        self.assertIn("LOCAL_SAFE", reason)

        # Empty target should be denied
        empty_target_candidate = RuleCandidate(
            rule_id="API_CONTRACT_VALIDATION",
            trigger="api surface review",
            action_type="VALIDATE_API_CONTRACT",
            collector_name=API_VALIDATOR_NAME,
            target="",  # Empty target
            hypothesis_id=None,
            target_entity_id=None,
            evidence_strength=20.0,
            novelty=18.0,
            expected_information_gain=18.0,
            execution_cost=5.0,
            policy_risk=0.0,
            policy_class="LOCAL_SAFE",
        )
        allowed_empty, reason_empty = policy_gate.evaluate(empty_target_candidate, policy)
        self.assertFalse(allowed_empty)
        self.assertIn("Target must be non-empty", reason_empty)


if __name__ == "__main__":
    unittest.main()
