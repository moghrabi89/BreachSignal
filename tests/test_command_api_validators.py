"""Tests for BreachSignal Command Injection, API, and GraphQL Validators (Phase 6)."""

from __future__ import annotations

import asyncio
import unittest
from typing import Any
from urllib.parse import unquote_plus

from backend.adaptive.dast_contracts import ExploitabilityVerdict, InjectionFamily, InputLocation
from backend.adaptive.input_surface import InputParameter, InputType
from backend.adaptive.workers.command_api_validators import (
    ApiInputValidator,
    CommandInjectionValidator,
    GraphqlInputValidator,
    collect_api_input_validation,
    collect_command_injection_validation,
    collect_graphql_input_validation,
)


class TestCommandApiValidators(unittest.TestCase):
    # -----------------------------------------------------------------------
    # Command Injection Tests
    # -----------------------------------------------------------------------
    def test_command_injection_confirmed(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            if "127.0.0.1" in decoded:
                return 200, {}, "PING 127.0.0.1: 64 bytes from 127.0.0.1", 10.0
            if "bs_cmd_marker_4412" in decoded:
                # Shell executed: outputs isolated token
                return 200, {}, "PING done.\nbs_cmd_marker_4412\n", 12.0
            return 200, {}, "PING done", 10.0

        validator = CommandInjectionValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/ping", "host", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/ping", param)

        self.assertEqual(evidence.family, InjectionFamily.COMMAND_INJECTION)
        self.assertEqual(evidence.verdict, ExploitabilityVerdict.CONFIRMED)
        self.assertGreaterEqual(evidence.confidence, 0.9)
        self.assertEqual(evidence.stop_reason, "STOP_ON_PROOF_CMD_EXECUTED")

    def test_command_injection_literal_reflection_rejected(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            decoded = unquote_plus(url)
            if ";echo bs_cmd_marker_4412;" in decoded:
                # Target just reflects the entire input string back
                return 200, {}, "Invalid host: ;echo bs_cmd_marker_4412;", 10.0
            return 200, {}, "Invalid host", 10.0

        validator = CommandInjectionValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/ping", "host", InputLocation.QUERY)
        evidence = validator.validate_parameter("https://app.test/ping", param)

        self.assertEqual(evidence.verdict, ExploitabilityVerdict.REJECTED)
        self.assertEqual(evidence.stop_reason, "LITERAL_REFLECTION_NOT_EXECUTED")

    # -----------------------------------------------------------------------
    # API Schema Tests
    # -----------------------------------------------------------------------
    def test_api_schema_unhandled_500_confirmed(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            # Unhandled type error crash
            return 500, {}, "Internal Server Error: Traceback (most recent call last): ValueError: invalid literal for int()", 15.0

        validator = ApiInputValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/api/items", "count", InputLocation.QUERY, input_type=InputType.INTEGER)
        evidence = validator.validate_parameter("https://app.test/api/items", param)

        self.assertEqual(evidence.family, InjectionFamily.API_SCHEMA)
        self.assertEqual(evidence.verdict, ExploitabilityVerdict.CONFIRMED)
        self.assertEqual(evidence.stop_reason, "UNHANDLED_SCHEMA_EXCEPTION")

    def test_api_schema_graceful_422_rejected(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None) -> tuple[int, dict[str, str], str, float]:
            return 422, {}, '{"detail": [{"loc": ["query", "count"], "msg": "value is not a valid integer"}]}', 10.0

        validator = ApiInputValidator(request_executor=mock_executor)
        param = InputParameter.create("https://app.test/api/items", "count", InputLocation.QUERY, input_type=InputType.INTEGER)
        evidence = validator.validate_parameter("https://app.test/api/items", param)

        self.assertEqual(evidence.verdict, ExploitabilityVerdict.REJECTED)
        self.assertEqual(evidence.stop_reason, "PROPERLY_VALIDATED_422")

    # -----------------------------------------------------------------------
    # GraphQL Tests
    # -----------------------------------------------------------------------
    def test_graphql_sql_error_confirmed(self) -> None:
        def mock_executor(url: str, method: str = "POST", headers: Any = None, data: Any = None) -> tuple[int, dict[str, str], str, float]:
            return 200, {}, '{"errors": [{"message": "OperationalError: unrecognized token in query"}]}', 15.0

        validator = GraphqlInputValidator(request_executor=mock_executor)
        evidence = validator.validate_argument("https://app.test/graphql", "getUser", "id")

        self.assertEqual(evidence.family, InjectionFamily.GRAPHQL)
        self.assertEqual(evidence.verdict, ExploitabilityVerdict.CONFIRMED)
        self.assertEqual(evidence.stop_reason, "GRAPHQL_SQL_ERROR")

    # -----------------------------------------------------------------------
    # Collector Orchestration Tests
    # -----------------------------------------------------------------------
    def test_collector_orchestrations(self) -> None:
        def mock_executor(url: str, method: str = "GET", headers: Any = None, data: Any = None) -> tuple[int, dict[str, str], str, float]:
            return 200, {}, "OK", 10.0

        param = InputParameter.create("https://app.test/api", "val", InputLocation.QUERY)

        outcome_cmd = asyncio.run(collect_command_injection_validation("https://app.test/api", parameters=[param], request_executor=mock_executor))
        self.assertEqual(outcome_cmd.name, "CommandInjectionValidator")

        outcome_api = asyncio.run(collect_api_input_validation("https://app.test/api", parameters=[param], request_executor=mock_executor))
        self.assertEqual(outcome_api.name, "ApiInputValidator")

        outcome_gql = asyncio.run(collect_graphql_input_validation("https://app.test/graphql", request_executor=mock_executor))
        self.assertEqual(outcome_gql.name, "GraphqlInputValidator")


if __name__ == "__main__":
    unittest.main()

