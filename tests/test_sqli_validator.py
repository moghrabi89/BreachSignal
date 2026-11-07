"""Tests for BreachSignal Bounded SQL Injection Validator (Phase 3)."""

from __future__ import annotations

import asyncio
import unittest
from typing import Any
from urllib.parse import unquote_plus

from backend.adaptive.dast_contracts import ExploitabilityVerdict, InjectionFamily, InputLocation
from backend.adaptive.input_surface import InputParameter
from backend.adaptive.workers.sqli_validator import SqlInjectionValidator, collect_sqli_validation


class TestSqlInjectionValidator(unittest.TestCase):
    def test_sql_error_signal_detection(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            if "bs_safe_ctrl" in url:
                return 200, {}, "<html>Clean baseline</html>", 15.0
            if "%27" in url or "'" in url:
                return 500, {}, "Database Error: sqlite3.OperationalError: unrecognized token: ''''", 20.0
            return 200, {}, "Normal response", 15.0

        validator = SqlInjectionValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/search", "id", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/search", param)

        self.assertEqual(evidence.family, InjectionFamily.SQLI)
        self.assertEqual(evidence.verdict, ExploitabilityVerdict.SQL_ERROR_SIGNAL)
        self.assertGreaterEqual(evidence.confidence, 0.8)
        self.assertEqual(evidence.stop_reason, "STOP_ON_PROOF_SQL_ERROR")
        self.assertTrue(evidence.negative_control_passed)

    def test_boolean_differential_detection(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            if "bs_safe_ctrl" in decoded:
                return 200, {}, "<html>User record found: Alice</html>", 15.0
            if "' OR '1'='1" in decoded:
                # TRUE probe returns full records
                return 200, {}, "<html>User record found: Alice, Bob, Charlie, Dave, Eve</html>", 18.0
            if "' AND '1'='2" in decoded:
                # FALSE probe returns empty result
                return 200, {}, "<html>No records found</html>", 18.0
            # Error probe returns normal status without error
            return 200, {}, "<html>User record found: Alice</html>", 15.0

        validator = SqlInjectionValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/users", "name", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/users", param)

        self.assertEqual(evidence.verdict, ExploitabilityVerdict.CONTROL_DIFFERENTIAL_OBSERVED)
        self.assertGreaterEqual(evidence.confidence, 0.85)
        self.assertEqual(evidence.stop_reason, "STOP_ON_PROOF_BOOLEAN_DIFFERENTIAL")

    def test_negative_control_resilience(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            return 200, {}, "<html>Safe parameterized response for all inputs</html>", 12.0

        validator = SqlInjectionValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/items", "item_id", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/items", param)

        self.assertEqual(evidence.verdict, ExploitabilityVerdict.REJECTED)
        self.assertEqual(evidence.stop_reason, "EXHAUSTED_BUDGET_CLEAN")
        self.assertTrue(evidence.negative_control_passed)

    def test_unstable_baseline_rejection(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            return 500, {}, "Fatal: PG::SyntaxError: unexpected token in broken baseline", 10.0

        validator = SqlInjectionValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/broken", "q", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/broken", param)

        self.assertEqual(evidence.verdict, ExploitabilityVerdict.REJECTED)
        self.assertFalse(evidence.negative_control_passed)
        self.assertEqual(evidence.stop_reason, "BASELINE_UNSTABLE")

    def test_collector_orchestration(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            return 200, {}, "Safe response", 10.0

        param = InputParameter.create("https://app.test/api", "filter", InputLocation.QUERY)
        outcome = asyncio.run(
            collect_sqli_validation(
                target="https://app.test/api",
                parameters=[param],
                request_executor=mock_executor,
            )
        )
        self.assertEqual(outcome.status, "ok")
        self.assertEqual(outcome.name, "SqlInjectionValidator")
        self.assertEqual(outcome.details["parameters_evaluated"], 1)


if __name__ == "__main__":
    unittest.main()
