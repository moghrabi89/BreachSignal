"""Tests for BreachSignal SSTI, SSRF, and LFI/RFI Validators (Phase 5)."""

from __future__ import annotations

import asyncio
import unittest
from typing import Any
from urllib.parse import unquote_plus

from backend.adaptive.dast_contracts import ExploitabilityVerdict, InjectionFamily, InputLocation
from backend.adaptive.input_surface import InputParameter
from backend.adaptive.workers.ssti_ssrf_lfi_validators import (
    LfiValidator,
    RfiValidator,
    SsrfValidator,
    SstiValidator,
    collect_lfi_validation,
    collect_rfi_validation,
    collect_ssrf_validation,
    collect_ssti_validation,
)


class TestSstiSsrfLfiValidators(unittest.TestCase):
    # -----------------------------------------------------------------------
    # SSTI Tests
    # -----------------------------------------------------------------------
    def test_ssti_evaluation_confirmed(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            if "bs_safe_ssti_ctrl" in decoded:
                return 200, {}, "<div>Hello safe user</div>", 10.0
            if "{{7*7}}" in decoded:
                # Evaluated to 49 by Jinja/Twig
                return 200, {}, "<div>Hello 49</div>", 12.0
            return 200, {}, "<div>Hello</div>", 10.0

        validator = SstiValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/template", "name", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/template", param)

        self.assertEqual(evidence.family, InjectionFamily.SSTI)
        self.assertEqual(evidence.verdict, ExploitabilityVerdict.CONFIRMED)
        self.assertGreaterEqual(evidence.confidence, 0.85)
        self.assertEqual(evidence.stop_reason, "STOP_ON_PROOF_SSTI_EVALUATED")

    def test_ssti_literal_reflection_rejected(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            if "{{7*7}}" in decoded:
                # Literally reflects {{7*7}} without evaluation
                return 200, {}, "<div>Result: {{7*7}}</div>", 10.0
            return 200, {}, "<div>Result: </div>", 10.0

        validator = SstiValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/template", "name", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/template", param)

        self.assertEqual(evidence.verdict, ExploitabilityVerdict.REJECTED)
        self.assertEqual(evidence.stop_reason, "LITERAL_REFLECTION_NOT_EVALUATED")

    # -----------------------------------------------------------------------
    # SSRF Tests
    # -----------------------------------------------------------------------
    def test_ssrf_relayed_content_confirmed(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            if "example.com" in decoded:
                return 200, {}, "<div>External fetch OK</div>", 15.0
            if "127.0.0.1" in decoded:
                # Backend fetches and relays loopback response containing the canary
                return 200, {}, "<div>Fetched internal service: canary_ssrf_token_7712</div>", 15.0
            return 200, {}, "<div>Idle</div>", 10.0

        validator = SsrfValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/webhook", "target_url", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/webhook", param)

        self.assertEqual(evidence.family, InjectionFamily.SSRF)
        self.assertEqual(evidence.verdict, ExploitabilityVerdict.CONFIRMED)
        self.assertEqual(evidence.stop_reason, "STOP_ON_PROOF_SSRF_RELAY")

    def test_ssrf_loopback_blocked_rejected(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            if "127.0.0.1" in decoded:
                # Target firewall or application blocks private IPs
                return 403, {}, "Forbidden: private IP addresses blocked", 10.0
            return 200, {}, "OK", 10.0

        validator = SsrfValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/proxy", "url", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/proxy", param)

        self.assertEqual(evidence.verdict, ExploitabilityVerdict.REJECTED)
        self.assertEqual(evidence.stop_reason, "LOOPBACK_BLOCKED")

    # -----------------------------------------------------------------------
    # LFI Tests
    # -----------------------------------------------------------------------
    def test_lfi_seeded_fixture_confirmed(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            if "non_existent_doc" in decoded:
                return 404, {}, "File not found", 10.0
            if "seeded_canary.txt" in decoded:
                # Traversal leaks the seeded canary file content
                return 200, {}, "Content: bs_fixture_canary_content_5521", 12.0
            return 200, {}, "Default", 10.0

        validator = LfiValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/view", "doc", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/view", param)

        self.assertEqual(evidence.family, InjectionFamily.LFI_RFI)
        self.assertEqual(evidence.verdict, ExploitabilityVerdict.CONFIRMED)
        self.assertEqual(evidence.stop_reason, "STOP_ON_PROOF_LFI_RETRIEVED")

    def test_lfi_resilient_rejected(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            return 404, {}, "Not found", 10.0

        validator = LfiValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/files", "path", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/files", param)

        self.assertEqual(evidence.verdict, ExploitabilityVerdict.REJECTED)
        self.assertEqual(evidence.stop_reason, "NO_FILE_LEAK")

    def test_rfi_controlled_remote_content_confirmed(self) -> None:
        marker = "bs_rfi_remote_marker_9917"

        def mock_executor(
            url: str, method: str = "GET", headers: Any = None
        ) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            if "breachsignal-rfi-control.invalid" in decoded:
                return 404, {}, "not included", 5.0
            if "canary.example/rfi.txt" in decoded:
                return 200, {}, f"rendered remote include: {marker}", 7.0
            return 200, {}, "normal", 5.0

        validator = RfiValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/include", "file", InputLocation.QUERY)
        evidence = validator.validate_parameter(
            "https://app.test/include",
            param,
            rfi_probe_url="https://canary.example/rfi.txt",
            rfi_canary_marker=marker,
        )
        self.assertEqual(evidence.verdict, ExploitabilityVerdict.CONFIRMED)
        self.assertEqual(evidence.stop_reason, "STOP_ON_PROOF_RFI_REMOTE_CONTENT_INCLUDED")

    # -----------------------------------------------------------------------
    # Collector Orchestration Tests
    # -----------------------------------------------------------------------
    def test_collector_orchestrations(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            return 200, {}, "Clean", 10.0

        param = InputParameter.create("https://app.test/api", "val", InputLocation.QUERY)

        outcome_ssti = asyncio.run(collect_ssti_validation("https://app.test/api", parameters=[param], request_executor=mock_executor))
        self.assertEqual(outcome_ssti.status, "ok")
        self.assertEqual(outcome_ssti.name, "SstiValidator")

        outcome_ssrf = asyncio.run(collect_ssrf_validation("https://app.test/api", parameters=[param], request_executor=mock_executor))
        self.assertEqual(outcome_ssrf.status, "ok")
        self.assertEqual(outcome_ssrf.name, "SsrfValidator")

        outcome_lfi = asyncio.run(collect_lfi_validation("https://app.test/api", parameters=[param], request_executor=mock_executor))
        self.assertEqual(outcome_lfi.status, "ok")
        self.assertEqual(outcome_lfi.name, "LfiValidator")

        outcome_rfi = asyncio.run(
            collect_rfi_validation(
                "https://app.test/api",
                parameters=[param],
                request_executor=mock_executor,
                rfi_probe_url="https://canary.example/rfi.txt",
                rfi_canary_marker="marker-not-present",
            )
        )
        self.assertEqual(outcome_rfi.status, "ok")
        self.assertEqual(outcome_rfi.name, "RfiValidator")


if __name__ == "__main__":
    unittest.main()

