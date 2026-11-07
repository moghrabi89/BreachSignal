"""Tests for BreachSignal Bounded XSS Validator (Phase 4)."""

from __future__ import annotations

import asyncio
import unittest
from typing import Any
from urllib.parse import unquote_plus

from backend.adaptive.dast_contracts import ExploitabilityVerdict, InjectionFamily, InputLocation
from backend.adaptive.input_surface import InputParameter
from backend.adaptive.workers.xss_validator import XssValidator, collect_xss_validation


class TestXssValidator(unittest.TestCase):
    def test_reflection_context_detection(self) -> None:
        validator = XssValidator()

        # HTML Body
        html_body = "<div>Search result for: test_canary</div>"
        self.assertEqual(validator.analyze_reflection_context(html_body, "test_canary"), "HTML_BODY")

        # Tag Attribute
        attr_body = '<input type="text" name="q" value="test_canary">'
        self.assertEqual(validator.analyze_reflection_context(attr_body, "test_canary"), "ATTRIBUTE")

        # Inside Script Tag
        script_body = '<script>var term = "test_canary";</script>'
        self.assertEqual(validator.analyze_reflection_context(script_body, "test_canary"), "JAVASCRIPT")

        # Not reflected
        absent_body = "<div>No query parameter</div>"
        self.assertEqual(validator.analyze_reflection_context(absent_body, "test_canary"), "NONE")

    def test_unescaped_xss_confirmed(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            # Both control and probe reflect raw without sanitization
            if "bs_safe_xss_ctrl" in decoded:
                return 200, {"Content-Type": "text/html"}, "<div>Welcome bs_safe_xss_ctrl_8123</div>", 15.0
            if "bs_xss_proof_984" in decoded:
                return 200, {"Content-Type": "text/html"}, "<div>Welcome bs'bs_xss_proof_984\"></div>", 15.0
            return 200, {"Content-Type": "text/html"}, "<div>Welcome</div>", 15.0

        validator = XssValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/greet", "name", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/greet", param)

        self.assertEqual(evidence.family, InjectionFamily.XSS)
        self.assertEqual(evidence.verdict, ExploitabilityVerdict.CONFIRMED)
        self.assertGreaterEqual(evidence.confidence, 0.85)
        self.assertEqual(evidence.stop_reason, "STOP_ON_PROOF_UNESCAPED_DELIMITERS")

    def test_properly_escaped_reflection_rejected(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            if "bs_safe_xss_ctrl" in decoded:
                return 200, {"Content-Type": "text/html"}, "<div>Search results for: bs_safe_xss_ctrl_8123</div>", 15.0
            if "bs_xss_proof_984" in decoded:
                # Target properly encodes quotes and brackets as HTML entities
                return 200, {"Content-Type": "text/html"}, "<div>Search results for: bs&#39;bs_xss_proof_984&quot;&gt;</div>", 15.0
            return 200, {"Content-Type": "text/html"}, "<div>Search</div>", 15.0

        validator = XssValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/search", "q", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/search", param)

        self.assertEqual(evidence.family, InjectionFamily.XSS)
        self.assertEqual(evidence.verdict, ExploitabilityVerdict.REJECTED)
        self.assertEqual(evidence.stop_reason, "SAFE_ESCAPED_REFLECTION")

    def test_not_reflected_rejected(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            return 200, {"Content-Type": "text/html"}, "<div>Generic home page</div>", 10.0

        validator = XssValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/home", "unused", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/home", param)

        self.assertEqual(evidence.verdict, ExploitabilityVerdict.REJECTED)
        self.assertEqual(evidence.stop_reason, "NOT_REFLECTED")

    def test_json_api_reflection_rejected(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            return 200, {"Content-Type": "application/json"}, f'{{"query": "{decoded}"}}', 10.0

        validator = XssValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/api/search", "q", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/api/search", param)

        self.assertEqual(evidence.verdict, ExploitabilityVerdict.REJECTED)
        self.assertEqual(evidence.stop_reason, "NON_HTML_RESPONSE")

    def test_collector_orchestration(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            return 200, {"Content-Type": "text/html"}, "<div>Clean</div>", 10.0

        param = InputParameter.create("https://app.test/profile", "bio", InputLocation.QUERY)
        outcome = asyncio.run(
            collect_xss_validation(
                target="https://app.test/profile",
                parameters=[param],
                request_executor=mock_executor,
            )
        )
        self.assertEqual(outcome.status, "ok")
        self.assertEqual(outcome.name, "XssValidator")
        self.assertEqual(outcome.details["parameters_evaluated"], 1)


if __name__ == "__main__":
    unittest.main()
