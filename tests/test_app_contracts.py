"""Unit tests for Phase 1 Application Mapping Contracts."""

from __future__ import annotations

import unittest

from backend.adaptive.app_contracts import (
    AppEntityType,
    AppObservationType,
    AppRelationshipType,
    DiscoveredAuthSurfacePayload,
    DiscoveredEndpointPayload,
    DiscoveredFormPayload,
    DiscoveredOpenApiPayload,
    DiscoveredPagePayload,
    DiscoveredScriptPayload,
    FormInput,
    MappingFailurePayload,
    build_app_evidence_link,
    build_app_observation,
    build_app_relationship,
    build_application_entity,
    build_endpoint_entity,
    build_page_entity,
    make_app_entity_id,
    make_app_observation_id,
    normalize_app_url,
)


class AppContractsUrlNormalizationTests(unittest.TestCase):
    """Verify canonical URL normalization, boundary validation, and sanitization."""

    def test_url_normalization_standard(self) -> None:
        norm = normalize_app_url("https://EXAMPLE.COM/path/to//page")
        self.assertIsNotNone(norm)
        assert norm is not None
        self.assertEqual(norm.scheme, "https")
        self.assertEqual(norm.host, "example.com")
        self.assertEqual(norm.path, "/path/to/page")
        self.assertEqual(norm.sanitized_url, "https://example.com/path/to/page")
        self.assertEqual(norm.identity_url, "https://example.com/path/to/page")

    def test_fragment_removal(self) -> None:
        norm = normalize_app_url("https://example.com/docs#section-1")
        self.assertIsNotNone(norm)
        assert norm is not None
        self.assertEqual(norm.path, "/docs")
        self.assertNotIn("#", norm.sanitized_url)
        self.assertNotIn("#", norm.identity_url)

    def test_default_port_normalization(self) -> None:
        http_norm = normalize_app_url("http://example.com:80/home")
        self.assertIsNotNone(http_norm)
        assert http_norm is not None
        self.assertIsNone(http_norm.port)
        self.assertEqual(http_norm.sanitized_url, "http://example.com/home")

        https_norm = normalize_app_url("https://example.com:443/home")
        self.assertIsNotNone(https_norm)
        assert https_norm is not None
        self.assertIsNone(https_norm.port)
        self.assertEqual(https_norm.sanitized_url, "https://example.com/home")

        custom_norm = normalize_app_url("https://example.com:8443/home")
        self.assertIsNotNone(custom_norm)
        assert custom_norm is not None
        self.assertEqual(custom_norm.port, 8443)
        self.assertEqual(custom_norm.sanitized_url, "https://example.com:8443/home")

    def test_unsupported_schemes_rejected(self) -> None:
        bad_schemes = [
            "javascript:alert(1)",
            "data:text/html;base64,PHNjcmlwdD4=",
            "file:///etc/passwd",
            "ftp://ftp.example.com/resource",
            "mailto:admin@example.com",
            "tel:+1234567890",
            "gopher://gopher.example.com",
        ]
        for url in bad_schemes:
            with self.subTest(url=url):
                self.assertIsNone(normalize_app_url(url))

    def test_malformed_urls_rejected(self) -> None:
        malformed = [
            "",
            "   ",
            "://missing-scheme",
            "https://",
            "http://",
        ]
        for url in malformed:
            with self.subTest(url=url):
                self.assertIsNone(normalize_app_url(url))

    def test_relative_url_resolution(self) -> None:
        base = "https://example.com/app/index.html"
        norm1 = normalize_app_url("/api/v1/users", base_url=base)
        self.assertIsNotNone(norm1)
        assert norm1 is not None
        self.assertEqual(norm1.sanitized_url, "https://example.com/api/v1/users")

        norm2 = normalize_app_url("profile", base_url=base)
        self.assertIsNotNone(norm2)
        assert norm2 is not None
        self.assertEqual(norm2.sanitized_url, "https://example.com/app/profile")

        norm3 = normalize_app_url("../login", base_url=base)
        self.assertIsNotNone(norm3)
        assert norm3 is not None
        self.assertEqual(norm3.sanitized_url, "https://example.com/login")

    def test_sensitive_query_string_sanitization(self) -> None:
        url = "https://example.com/callback?code=SECRET123&state=xyz&token=BEARER456&api_key=XYZ789"
        norm = normalize_app_url(url)
        self.assertIsNotNone(norm)
        assert norm is not None
        self.assertIn("code=%5BREDACTED%5D", norm.sanitized_url)
        self.assertIn("token=%5BREDACTED%5D", norm.sanitized_url)
        self.assertIn("api_key=%5BREDACTED%5D", norm.sanitized_url)
        self.assertIn("state=xyz", norm.sanitized_url)
        # Transient / sensitive queries must not pollute identity_url
        self.assertEqual(norm.identity_url, "https://example.com/callback")

    def test_query_string_deterministic_sorting(self) -> None:
        url1 = "https://example.com/search?z=9&a=1&m=5"
        url2 = "https://example.com/search?a=1&m=5&z=9"
        norm1 = normalize_app_url(url1)
        norm2 = normalize_app_url(url2)
        self.assertIsNotNone(norm1)
        self.assertIsNotNone(norm2)
        assert norm1 is not None and norm2 is not None
        self.assertEqual(norm1.canonical_query, norm2.canonical_query)
        self.assertEqual(norm1.sanitized_url, norm2.sanitized_url)
        self.assertEqual(norm1.canonical_query, "a=1&m=5&z=9")

    def test_same_origin_boundary_evaluation(self) -> None:
        base = "https://example.com"
        same_origin = normalize_app_url("https://example.com/about", base_url=base)
        self.assertTrue(same_origin.is_same_origin)  # type: ignore[union-attr]

        subdomain = normalize_app_url("https://api.example.com/v1", base_url=base)
        self.assertTrue(subdomain.is_same_origin)  # type: ignore[union-attr]

        external = normalize_app_url("https://external-cdn.com/lib.js", base_url=base)
        self.assertFalse(external.is_same_origin)  # type: ignore[union-attr]


class AppContractsModelAndFactoryTests(unittest.TestCase):
    """Verify deterministic stable ID generation, entity models, and relationships."""

    def test_stable_entity_ids_deterministic(self) -> None:
        id1 = make_app_entity_id(AppEntityType.PAGE, "example.com", "https://example.com/login")
        id2 = make_app_entity_id(AppEntityType.PAGE, "example.com", "https://example.com/login")
        id3 = make_app_entity_id(AppEntityType.PAGE, "example.com", "https://example.com/register")
        self.assertEqual(id1, id2)
        self.assertNotEqual(id1, id3)
        self.assertTrue(id1.startswith("app-entity-"))

    def test_same_endpoint_different_methods(self) -> None:
        norm = normalize_app_url("https://example.com/api/users")
        assert norm is not None
        get_endpoint = build_endpoint_entity("run-1", "example.com", norm, method="GET", is_api=True)
        post_endpoint = build_endpoint_entity("run-1", "example.com", norm, method="POST", is_api=True)

        self.assertNotEqual(get_endpoint.id, post_endpoint.id)
        self.assertEqual(get_endpoint.natural_key, "GET /api/users")
        self.assertEqual(post_endpoint.natural_key, "POST /api/users")
        self.assertEqual(get_endpoint.entity_type, AppEntityType.API_ENDPOINT.value)

    def test_application_and_page_entities(self) -> None:
        app_ent = build_application_entity("run-1", "Example.COM")
        self.assertEqual(app_ent.target, "example.com")
        self.assertEqual(app_ent.entity_type, AppEntityType.APPLICATION.value)

        norm = normalize_app_url("https://example.com/dashboard?view=compact")
        assert norm is not None
        page_ent = build_page_entity("run-1", "example.com", norm)
        self.assertEqual(page_ent.entity_type, AppEntityType.PAGE.value)
        self.assertEqual(page_ent.natural_key, "https://example.com/dashboard")
        self.assertEqual(page_ent.attributes["path"], "/dashboard")

    def test_relationship_builder(self) -> None:
        app_ent = build_application_entity("run-1", "example.com")
        norm = normalize_app_url("https://example.com/home")
        assert norm is not None
        page_ent = build_page_entity("run-1", "example.com", norm)

        rel = build_app_relationship(
            "run-1", app_ent, AppRelationshipType.HAS_PAGE, page_ent
        )
        self.assertEqual(rel.source_entity_id, app_ent.id)
        self.assertEqual(rel.target_entity_id, page_ent.id)
        self.assertEqual(rel.relationship_type, AppRelationshipType.HAS_PAGE.value)
        self.assertTrue(rel.id.startswith("app-rel-"))

    def test_observation_and_evidence_link_builders(self) -> None:
        payload = DiscoveredPagePayload(
            target="example.com",
            source_url="https://example.com",
            discovered_url="https://example.com/login",
            status_code=200,
            content_type="text/html",
            title="Login Page",
            forms_count=1,
            scripts_count=2,
            confidence=0.9,
            data_origin="LIVE",
        )
        obs = build_app_observation(
            run_id="run-1",
            obs_type=AppObservationType.APPLICATION_PAGE_DISCOVERED,
            natural_key="https://example.com/login",
            payload=payload,
            confidence=0.9,
        )
        obs_id_direct = make_app_observation_id(
            AppObservationType.APPLICATION_PAGE_DISCOVERED, "run-1", "https://example.com/login"
        )
        self.assertEqual(obs.id, obs_id_direct)
        self.assertTrue(obs.id.startswith("app-obs-"))
        self.assertEqual(obs.collector, "ApplicationMapper")
        self.assertEqual(obs.observation_type, AppObservationType.APPLICATION_PAGE_DISCOVERED.value)
        self.assertEqual(obs.value["title"], "Login Page")
        self.assertEqual(obs.value["forms_count"], 1)

        endpoint_payload = DiscoveredEndpointPayload(
            target="example.com",
            source_url="https://example.com/app.js",
            discovered_url="https://example.com/api/v1/users",
            path="/api/v1/users",
            method="GET",
            is_api=True,
            content_type="application/json",
            status_code=200,
        )
        self.assertTrue(endpoint_payload.is_api)
        self.assertEqual(endpoint_payload.path, "/api/v1/users")

        link = build_app_evidence_link(
            run_id="run-1",
            observation=obs,
            evidence_type="HTTP_RESPONSE",
            artifact_ref="response://login",
        )
        self.assertTrue(link.id.startswith("app-link-"))
        self.assertEqual(link.observation_id, obs.id)
        self.assertEqual(link.evidence_type, "HTTP_RESPONSE")

    def test_form_and_auth_surface_payloads(self) -> None:
        form_payload = DiscoveredFormPayload(
            target="example.com",
            source_url="https://example.com/login",
            action_url="https://example.com/auth/login",
            method="POST",
            inputs=[
                FormInput(name="username", type="text", required=True),
                FormInput(name="password", type="password", required=True),
            ],
            has_password_field=True,
            is_auth_surface=True,
        )
        self.assertTrue(form_payload.has_password_field)
        self.assertTrue(form_payload.is_auth_surface)
        self.assertEqual(len(form_payload.inputs), 2)

        auth_payload = DiscoveredAuthSurfacePayload(
            target="example.com",
            source_url="https://example.com/login",
            auth_type="LOGIN_FORM",
            login_url="https://example.com/login",
            form_action="https://example.com/auth/login",
            indicators=["password_input", "csrf_token"],
        )
        self.assertEqual(auth_payload.auth_type, "LOGIN_FORM")

    def test_script_and_openapi_payloads(self) -> None:
        script_payload = DiscoveredScriptPayload(
            target="example.com",
            source_url="https://example.com/index.html",
            script_url="https://example.com/static/app.js",
            is_external=False,
            endpoints_referenced=["/api/v1/users", "/api/v1/auth"],
        )
        self.assertEqual(len(script_payload.endpoints_referenced), 2)

        openapi_payload = DiscoveredOpenApiPayload(
            target="example.com",
            source_url="https://example.com/docs",
            schema_url="https://example.com/openapi.json",
            spec_version="3.0.3",
            title="User Service API",
            endpoints_count=12,
        )
        self.assertEqual(openapi_payload.endpoints_count, 12)

    def test_mapping_failure_payload(self) -> None:
        failure_payload = MappingFailurePayload(
            target="example.com",
            source_url="https://example.com/admin",
            error_type="SSRF_BLOCKED",
            message="Target resolved to private IP 192.168.1.1",
            status_code=None,
        )
        self.assertEqual(failure_payload.error_type, "SSRF_BLOCKED")


if __name__ == "__main__":
    unittest.main()
