"""Immutable execution-semantics contracts for adaptive mutation-capable workers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

MUTATION_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

@dataclass(frozen=True)
class ExecutionSemantics:
    methods: tuple[str, ...]
    mutation_capable: bool

ADVANCED_EXECUTION_SEMANTICS: dict[str, ExecutionSemantics] = {
    "sequence_prereq_validator": ExecutionSemantics(("POST",), True),
    "replay_idempotency_validator": ExecutionSemantics(("POST",), True),
    "limit_boundary_validator": ExecutionSemantics(("POST",), True),
    "approval_state_validator": ExecutionSemantics(("POST",), True),
    "controlled_exploitability_prover": ExecutionSemantics(("GET", "POST", "DELETE"), True),
    "targeted_retest_executor": ExecutionSemantics(("GET", "POST"), True),
}
ADVANCED_POLICY_PROFILES = frozenset({
    "AUTHORIZED_VALIDATION", "AUTHENTICATED_APP_VALIDATION", "DAST_INJECTION_VALIDATION",
    "BUSINESS_LOGIC_VALIDATION", "CONTROLLED_EXPLOITABILITY", "CONTINUOUS_RETEST",
})

def normalize_methods(methods: Any) -> tuple[str, ...]:
    values = [methods] if isinstance(methods, str) else list(methods or ())
    return tuple(dict.fromkeys(str(value).upper().strip() for value in values if value))

def execution_semantics_for_collector(collector_name: str) -> ExecutionSemantics | None:
    return ADVANCED_EXECUTION_SEMANTICS.get(str(collector_name))

def validate_declared_execution_semantics(collector_name: str, operation_methods: Any, is_mutation: bool) -> tuple[bool, str]:
    expected = execution_semantics_for_collector(collector_name)
    if expected is None:
        return True, "No advanced execution-semantics contract required."
    declared, required = set(normalize_methods(operation_methods)), set(expected.methods)
    if declared != required:
        return False, f"Declared operation methods do not match worker contract: declared={sorted(declared)} required={sorted(required)}."
    if bool(is_mutation) != expected.mutation_capable:
        return False, "Declared mutation capability does not match the worker contract."
    return True, "Declared execution semantics match the worker contract."

def validate_authorized_dispatch(collector_name: str, context: dict[str, Any] | None) -> tuple[bool, str]:
    expected = execution_semantics_for_collector(collector_name)
    if expected is None:
        return True, "Collector has no advanced mutation contract."
    ctx = context or {}
    valid, reason = validate_declared_execution_semantics(collector_name, ctx.get("operation_methods"), bool(ctx.get("is_mutation", False)))
    if not valid:
        return False, reason
    if expected.mutation_capable:
        if not bool(ctx.get("mutation_authorized", False)):
            return False, "Mutation-capable worker lacks explicit mutation authorization."
        if not str(ctx.get("execution_grant_id") or "").strip():
            return False, "Mutation-capable worker lacks an authoritative execution grant."
    return True, "Dispatch semantics and authoritative mutation grant verified."
