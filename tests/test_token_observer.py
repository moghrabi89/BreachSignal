"""Unit and integration tests for TokenObserver and Conditional GraphQL Inspector (Phase 7).

Verifies safe JWT analysis, cookie hygiene checks, conditional GraphQL introspection,
and Evidence Graph normalization.
"""

from __future__ import annotations

import base64
import json
import time
import unittest
from typing import Any

from backend.adaptive.auth_context import (
    PersonaRole,
    create_bearer_context,
)
from backend.adaptive.normalizer import ObservationNormalizer
from backend.adaptive.workers.token_observer import (
    TokenObserver,
    collect_token_observation,
)


class TokenObserverTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.target = "api.example.com"
        self.base_url = "https://api.example.com"

    @staticmethod
    def _make_jwt(header: dict[str, Any], payload: dict[str, Any]) -> str:
        h_str = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
        p_str = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        sig_str = base64.urlsafe_b64encode(b"fakesignature").decode().rstrip("=")
        return f"{h_str}.{p_str}.{sig_str}"

    def test_jwt_analysis_insecure_alg_none(self) -> None:
        observer = TokenObserver(self.base_url, self.target)
        jwt_none = self._make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "user-1", "exp": time.time() + 3600})
        res = observer.analyze_jwt_token(jwt_none)

        self.assertTrue(res.is_jwt)
        self.assertTrue(res.is_insecure_alg)
        self.assertEqual(res.algorithm, "NONE")
        self.assertTrue(any(f.rule_id == "TOKEN_INSECURE_ALGORITHM_NONE" for f in res.findings))

    def test_jwt_analysis_expired_token(self) -> None:
        observer = TokenObserver(self.base_url, self.target)
        jwt_expired = self._make_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "user-1", "exp": time.time() - 3600},  # expired 1 hour ago
        )
        res = observer.analyze_jwt_token(jwt_expired)

        self.assertTrue(res.is_jwt)
        self.assertFalse(res.is_insecure_alg)
        self.assertTrue(res.is_expired)
        self.assertTrue(any(f.rule_id == "TOKEN_EXPIRED_JWT" for f in res.findings))

    def test_jwt_analysis_excessive_lifetime(self) -> None:
        observer = TokenObserver(self.base_url, self.target)
        now = time.time()
        jwt_long = self._make_jwt(
            {"alg": "RS256", "typ": "JWT"},
            {"sub": "user-1", "iat": now, "exp": now + (45 * 86400)},  # 45 days
        )
        res = observer.analyze_jwt_token(jwt_long)

        self.assertTrue(res.is_jwt)
        self.assertTrue(res.excessive_lifetime)
        self.assertTrue(any(f.rule_id == "TOKEN_EXCESSIVE_LIFETIME" for f in res.findings))

    def test_jwt_analysis_missing_expiration(self) -> None:
        observer = TokenObserver(self.base_url, self.target)
        jwt_no_exp = self._make_jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "user-1"})
        res = observer.analyze_jwt_token(jwt_no_exp)

        self.assertTrue(res.is_jwt)
        self.assertFalse(res.has_expiration)
        self.assertTrue(any(f.rule_id == "TOKEN_MISSING_EXPIRATION" for f in res.findings))

    def test_cookie_hygiene_flags_missing_httponly_and_secure(self) -> None:
        observer = TokenObserver(self.base_url, self.target)
        cookies = [
            "sessionid=xyz123; Path=/; SameSite=Lax",  # missing HttpOnly and Secure
            "pref=dark_mode; Path=/; SameSite=Lax",  # non-session cookie
            "auth_token=abc999; Path=/; Secure; HttpOnly; SameSite=Strict",  # compliant
        ]
        results = observer.analyze_cookie_headers(cookies)

        self.assertEqual(len(results), 3)

        # Check sessionid
        sess = next(c for c in results if c.cookie_name == "sessionid")
        self.assertFalse(sess.is_httponly)
        self.assertFalse(sess.is_secure)
        self.assertTrue(any(f.rule_id == "COOKIE_MISSING_HTTPONLY" for f in sess.findings))
        self.assertTrue(any(f.rule_id == "COOKIE_MISSING_SECURE" for f in sess.findings))

        # Check compliant cookie
        compliant = next(c for c in results if c.cookie_name == "auth_token")
        self.assertTrue(compliant.is_httponly)
        self.assertTrue(compliant.is_secure)
        self.assertEqual(len(compliant.findings), 0)

    async def test_conditional_graphql_introspection_check(self) -> None:
        def mock_client(url: str, **kwargs: Any) -> dict[str, Any]:
            body = kwargs.get("body", b"")
            if b"__schema" in body:
                return {
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "text": '{"data": {"__schema": {"queryType": {"name": "Query"}}}}',
                }
            return {"status": 404, "headers": {}, "text": "Not found"}

        observer = TokenObserver(self.base_url, self.target, http_client=mock_client)
        res = await observer.inspect_graphql_endpoint("/graphql")

        self.assertTrue(res.is_graphql)
        self.assertTrue(res.introspection_enabled)
        self.assertTrue(any(f.rule_id == "GRAPHQL_INTROSPECTION_ENABLED" for f in res.findings))

    async def test_collector_adapter_and_normalizer_integration(self) -> None:
        jwt_token = self._make_jwt({"alg": "none"}, {"sub": "root"})
        ctx = create_bearer_context(
            name="Admin Persona",
            token=jwt_token,
            target_domain=self.target,
            persona_role=PersonaRole.ADMINISTRATOR,
        )

        outcome = await collect_token_observation(
            self.target,
            context={
                "auth_contexts": [ctx],
                "observed_cookies": ["session=insecure123; Path=/"],
            },
        )

        self.assertEqual(outcome.name, "TokenObserver")
        self.assertEqual(outcome.status, "completed")
        self.assertGreaterEqual(len(outcome.findings), 1)

        normalizer = ObservationNormalizer()
        entities: dict[tuple[str, str], dict[str, Any]] = {}
        relationships: dict[str, dict[str, Any]] = {}
        observations: dict[str, dict[str, Any]] = {}
        evidence_links: dict[str, dict[str, Any]] = {}
        root = {"id": "root-ent"}

        normalizer._normalize_token_observation(
            self.target,
            "run-test",
            root,
            outcome,
            entities,
            relationships,
            observations,
            evidence_links,
        )

        obs_types = {str(o["observation_type"]) for o in observations.values()}
        self.assertIn("TOKEN_HYGIENE_ASSESSMENT", obs_types)
        self.assertIn("TOKEN_HYGIENE_FINDING", obs_types)

        evidence_types = {str(e["evidence_type"]) for e in evidence_links.values()}
        self.assertIn("TOKEN_ASSESSMENT", evidence_types)
        self.assertIn("SECURITY_FINDING", evidence_types)


if __name__ == "__main__":
    unittest.main()

