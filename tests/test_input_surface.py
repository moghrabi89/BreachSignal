"""Tests for BreachSignal Targeted Input Surface Model (Phase 2)."""

from __future__ import annotations

import unittest

from backend.adaptive.dast_contracts import InjectionFamily, InputLocation
from backend.adaptive.input_surface import (
    InputParameter,
    InputProvenance,
    InputSurface,
    InputType,
)


class TestInputSurface(unittest.TestCase):
    def test_input_parameter_creation(self) -> None:
        param = InputParameter.create(
            endpoint_url="/api/users",
            name="user_id",
            location=InputLocation.QUERY,
            input_type=InputType.INTEGER,
            provenance=InputProvenance.OPENAPI_SPEC,
            confidence=0.95,
        )
        self.assertTrue(param.parameter_id.startswith("param-"))
        self.assertEqual(param.name, "user_id")
        self.assertEqual(param.location, InputLocation.QUERY)
        self.assertEqual(param.input_type, InputType.INTEGER)
        self.assertEqual(param.provenance, InputProvenance.OPENAPI_SPEC)
        self.assertEqual(param.confidence, 0.95)

    def test_applicability_scoring(self) -> None:
        # SQLi Candidate
        sql_param = InputParameter.create(
            endpoint_url="/api/items",
            name="filter_id",
            location=InputLocation.QUERY,
            input_type=InputType.STRING,
            confidence=0.8,
        )
        sql_score = sql_param.calculate_applicability(InjectionFamily.SQLI)
        self.assertGreaterEqual(sql_score, 0.8)

        # XSS Candidate
        xss_param = InputParameter.create(
            endpoint_url="/search",
            name="q",
            location=InputLocation.QUERY,
            input_type=InputType.STRING,
            reflected_in_response=True,
            confidence=0.8,
        )
        xss_score = xss_param.calculate_applicability(InjectionFamily.XSS)
        self.assertGreaterEqual(xss_score, 0.9)

        # SSRF Candidate
        ssrf_param = InputParameter.create(
            endpoint_url="/webhook",
            name="callback_url",
            location=InputLocation.JSON_BODY,
            input_type=InputType.STRING,
            confidence=0.8,
        )
        ssrf_score = ssrf_param.calculate_applicability(InjectionFamily.SSRF)
        self.assertGreaterEqual(ssrf_score, 0.8)

        # LFI Candidate
        lfi_param = InputParameter.create(
            endpoint_url="/view",
            name="file_path",
            location=InputLocation.QUERY,
            input_type=InputType.STRING,
            confidence=0.8,
        )
        lfi_score = lfi_param.calculate_applicability(InjectionFamily.LFI_RFI)
        self.assertGreaterEqual(lfi_score, 0.8)

        # Command Injection Candidate
        cmd_param = InputParameter.create(
            endpoint_url="/tools/ping",
            name="target_host",
            location=InputLocation.FORM_BODY,
            input_type=InputType.STRING,
            confidence=0.8,
        )
        cmd_score = cmd_param.calculate_applicability(InjectionFamily.COMMAND_INJECTION)
        self.assertGreaterEqual(cmd_score, 0.8)

        # GraphQL Candidate
        gql_param = InputParameter.create(
            endpoint_url="/graphql",
            name="authorId",
            location=InputLocation.GRAPHQL_ARGUMENT,
            input_type=InputType.STRING,
            confidence=0.9,
        )
        gql_score = gql_param.calculate_applicability(InjectionFamily.GRAPHQL)
        self.assertGreaterEqual(gql_score, 0.8)
        # Non-GraphQL param has 0 score for GraphQL
        self.assertEqual(sql_param.calculate_applicability(InjectionFamily.GRAPHQL), 0.0)

    def test_input_surface_filtering(self) -> None:
        p1 = InputParameter.create("/search", "q", InputLocation.QUERY, InputType.STRING, reflected_in_response=True)
        p2 = InputParameter.create("/search", "page", InputLocation.QUERY, InputType.INTEGER)
        p3 = InputParameter.create("/search", "callback_url", InputLocation.QUERY, InputType.STRING)

        surface = InputSurface.create(
            target_domain="example.com",
            route_path="/search",
            http_method="GET",
            parameters=[p1, p2, p3],
        )
        self.assertTrue(surface.surface_id.startswith("surf-"))

        # Query candidates for XSS
        candidates_xss = surface.get_candidate_parameters_for(InjectionFamily.XSS, min_applicability=0.5)
        self.assertEqual(len(candidates_xss), 1)
        self.assertEqual(candidates_xss[0][0].name, "q")

        # Query candidates for SSRF
        candidates_ssrf = surface.get_candidate_parameters_for(InjectionFamily.SSRF, min_applicability=0.5)
        self.assertEqual(len(candidates_ssrf), 1)
        self.assertEqual(candidates_ssrf[0][0].name, "callback_url")


if __name__ == "__main__":
    unittest.main()
