"""Unit tests for Phase 1 Authenticated Execution Contexts.

Verifies:
- Stable context identity generation
- Zero plaintext secret serialization and leakage in str/repr/model_dump/JSON
- Safe request-header construction with origin boundary validation
- Expiration and status semantics
- Anonymous, Bearer, API Key, and Cookie context factories
- Evidence Graph observation/entity transformations
- Constant-time fingerprint verification
"""

from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime, timedelta

from backend.adaptive.auth_context import (
    AuthContext,
    AuthContextStatus,
    AuthContextType,
    AuthCredentialReference,
    AuthSecurityError,
    PersonaRole,
    build_auth_context_entity,
    build_auth_context_evidence_link,
    build_auth_context_observation,
    create_anonymous_context,
    create_api_key_context,
    create_bearer_context,
    create_cookie_context,
    make_auth_context_id,
)


class AuthContextTests(unittest.TestCase):
    """Test suite for AuthContext, credential safety, and boundary enforcement."""

    def test_anonymous_context_creation(self) -> None:
        ctx = create_anonymous_context("example.com")
        self.assertTrue(ctx.id.startswith("auth-ctx-"))
        self.assertEqual(ctx.context_type, AuthContextType.ANONYMOUS)
        self.assertEqual(ctx.persona_role, PersonaRole.ANONYMOUS)
        self.assertEqual(ctx.target_domain, "example.com")
        self.assertTrue(ctx.is_usable())
        self.assertFalse(ctx.is_expired())

        # Headers for anonymous must be empty
        headers = ctx.build_request_headers("https://example.com/api/v1")
        self.assertEqual(headers, {})

    def test_bearer_context_headers_and_redaction(self) -> None:
        secret = "secret-jwt-token-value-1234567890"
        ctx = create_bearer_context(
            name="Persona A",
            token=secret,
            target_domain="api.example.com",
            role_hint="customer",
            persona_role=PersonaRole.STANDARD_USER,
        )

        # In-memory request header construction
        headers = ctx.build_request_headers("https://api.example.com/users/profile")
        self.assertEqual(headers, {"Authorization": f"Bearer {secret}"})

        # Subdomains of target_domain are accepted
        sub_headers = ctx.build_request_headers("https://sub.api.example.com/data")
        self.assertEqual(sub_headers, {"Authorization": f"Bearer {secret}"})

        # Secret must NEVER leak in string representations
        self.assertNotIn(secret, str(ctx))
        self.assertNotIn(secret, repr(ctx))

        # Secret must NEVER leak in model_dump or JSON
        dumped = ctx.model_dump()
        self.assertNotIn(secret, json.dumps(dumped))
        self.assertEqual(dumped["credential_preview"], f"{secret[:3]}...{secret[-3:]}")
        self.assertTrue(dumped["credential_fingerprint"].startswith("sha256:"))

    def test_credential_reference_redaction(self) -> None:
        secret = "super-secret-api-key"
        cred = AuthCredentialReference(
            credential_type=AuthContextType.API_KEY,
            secret_value=secret,
        )

        self.assertNotIn(secret, str(cred))
        self.assertNotIn(secret, repr(cred))
        dump = cred.model_dump()
        self.assertEqual(dump["secret_value"], "[REDACTED]")
        self.assertNotIn(secret, json.dumps(dump))

        # Check constant-time fingerprint match
        self.assertTrue(cred.matches_fingerprint(cred.fingerprint))
        self.assertFalse(cred.matches_fingerprint("sha256:invalid"))

    def test_api_key_context_headers(self) -> None:
        ctx = create_api_key_context(
            name="Internal Service Key",
            api_key="bs-live-key-9999",
            target_domain="app.example.com",
            header_name="X-Custom-API-Key",
        )
        headers = ctx.build_request_headers("https://app.example.com/v1/metrics")
        self.assertEqual(headers, {"X-Custom-API-Key": "bs-live-key-9999"})

    def test_cookie_context_headers(self) -> None:
        ctx = create_cookie_context(
            name="Session Persona",
            cookie_value="session-cookie-val-abc",
            target_domain="portal.example.com",
            cookie_name="auth_sess",
        )
        headers = ctx.build_request_headers("https://portal.example.com/dashboard")
        self.assertEqual(headers, {"Cookie": "auth_sess=session-cookie-val-abc"})

    def test_domain_boundary_enforcement_prevents_leakage(self) -> None:
        ctx = create_bearer_context(
            name="Restricted Persona",
            token="secret-token-123",
            target_domain="internal.corp.local",
        )

        # Cross-domain call must be strictly blocked with AuthSecurityError
        with self.assertRaises(AuthSecurityError) as cm:
            ctx.build_request_headers("https://malicious-site.com/steal")
        self.assertIn("does not match context target_domain", str(cm.exception))

        # Empty or invalid URL
        with self.assertRaises(AuthSecurityError):
            ctx.build_request_headers("not-a-url")

    def test_expiration_handling(self) -> None:
        now = datetime.now(UTC)
        past_iso = (now - timedelta(hours=1)).isoformat()
        future_iso = (now + timedelta(hours=2)).isoformat()

        expired_ctx = create_bearer_context(
            name="Expired User",
            token="expired-token",
            target_domain="example.com",
            expires_at=past_iso,
        )
        self.assertTrue(expired_ctx.is_expired())
        self.assertFalse(expired_ctx.is_usable())

        # Attempting to build headers for an expired context must fail
        with self.assertRaises(AuthSecurityError) as cm:
            expired_ctx.build_request_headers("https://example.com/test")
        self.assertIn("EXPIRED", str(cm.exception))

        valid_ctx = create_bearer_context(
            name="Valid User",
            token="valid-token",
            target_domain="example.com",
            expires_at=future_iso,
        )
        self.assertFalse(valid_ctx.is_expired())
        self.assertTrue(valid_ctx.is_usable())

    def test_revoked_status_blocks_usage(self) -> None:
        ctx = create_api_key_context(
            name="Revoked Key",
            api_key="revoked-key",
            target_domain="example.com",
        )
        # Manually revoke context
        object.__setattr__(ctx, "status", AuthContextStatus.REVOKED)
        self.assertFalse(ctx.is_usable())

        with self.assertRaises(AuthSecurityError):
            ctx.build_request_headers("https://example.com/test")

    def test_deterministic_id_generation(self) -> None:
        id1 = make_auth_context_id("example.com", "Test User", "BEARER_TOKEN")
        id2 = make_auth_context_id("EXAMPLE.COM", "  test user  ", "bearer_token")
        self.assertEqual(id1, id2)

    def test_malformed_context_inputs_raise_errors(self) -> None:
        with self.assertRaises(AuthSecurityError):
            create_bearer_context("Empty Bearer", "", "example.com")

        with self.assertRaises(AuthSecurityError):
            create_api_key_context("Empty Key", "", "example.com")

        with self.assertRaises(AuthSecurityError):
            create_cookie_context("Empty Cookie", "", "example.com")

    def test_evidence_graph_entity_and_observation_transformation(self) -> None:
        ctx = create_bearer_context(
            name="Audited Persona",
            token="confidential-auth-token-123456",
            target_domain="app.example.com",
            role_hint="moderator",
            persona_role=PersonaRole.PRIVILEGED_USER,
        )
        run_id = "run-test-123"

        # Transform to Evidence Graph Entity
        entity = build_auth_context_entity(run_id, ctx)
        self.assertEqual(entity.run_id, run_id)
        self.assertEqual(entity.entity_type, "AUTH_CONTEXT")
        self.assertEqual(entity.target, "app.example.com")
        self.assertIn("confidential", ctx._credential.get_raw_secret_for_request() if ctx._credential else "")
        # But secret must NOT be in entity attributes
        self.assertNotIn("confidential-auth-token", json.dumps(entity.attributes))

        # Transform to Evidence Graph Observation
        obs = build_auth_context_observation(run_id, ctx)
        self.assertEqual(obs.run_id, run_id)
        self.assertEqual(obs.observation_type, "AUTH_CONTEXT_OBSERVED")
        self.assertEqual(obs.collector, "AuthContextManager")
        self.assertNotIn("confidential-auth-token", json.dumps(obs.value))
        self.assertEqual(obs.value["context_id"], ctx.id)
        self.assertEqual(obs.value["role_hint"], "moderator")

        # Transform to EvidenceLink
        link = build_auth_context_evidence_link(run_id, obs, ctx, entity_id=entity.id)
        self.assertEqual(link.run_id, run_id)
        self.assertEqual(link.observation_id, obs.id)
        self.assertEqual(link.entity_id, entity.id)

    def test_restart_readback_and_reattach(self) -> None:
        ctx = create_api_key_context(
            name="Restart Persona",
            api_key="persistent-key-xyz",
            target_domain="test.local",
            header_name="X-Api-Token",
        )
        redacted = ctx.to_redacted_dict()

        # Simulate readback from persisted dictionary (no secret present)
        readback_ctx = AuthContext.from_persisted_dict(redacted)
        self.assertEqual(readback_ctx.id, ctx.id)
        self.assertEqual(readback_ctx.name, ctx.name)
        self.assertEqual(readback_ctx.target_domain, ctx.target_domain)
        self.assertEqual(readback_ctx.credential_fingerprint, ctx.credential_fingerprint)

        # Before attaching secret, it cannot build request headers
        with self.assertRaises(AuthSecurityError) as cm:
            readback_ctx.build_request_headers("https://test.local/api")
        self.assertIn("no active in-memory credential attached", str(cm.exception))

        # Reattach credential in-memory
        cred = AuthCredentialReference(
            credential_type=AuthContextType.API_KEY,
            header_name="X-Api-Token",
            secret_value="persistent-key-xyz",
        )
        readback_ctx.attach_credential(cred)

        # Now headers can be constructed
        headers = readback_ctx.build_request_headers("https://test.local/api")
        self.assertEqual(headers, {"X-Api-Token": "persistent-key-xyz"})


if __name__ == "__main__":
    unittest.main()
