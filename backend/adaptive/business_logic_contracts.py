"""Typed contracts for BreachSignal Business Logic Intelligence & Validation v1.

Program A defines durable data contracts, business rule models, invariant definitions,
validation requests/observations, and verdict models.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import Field

from backend.adaptive.contracts import (
    AdaptiveContract,
    stable_adaptive_id,
    utc_now_iso,
)


class BusinessRuleType(StrEnum):
    """Taxonomy of business rule and workflow invariant types."""

    SEQUENCE = "SEQUENCE"
    PREREQUISITE = "PREREQUISITE"
    ROLE = "ROLE"
    STATE = "STATE"
    LIMIT = "LIMIT"
    SINGLE_USE = "SINGLE_USE"
    IDEMPOTENCY = "IDEMPOTENCY"
    APPROVAL = "APPROVAL"
    VALUE_BOUNDARY = "VALUE_BOUNDARY"
    OBJECT_DEPENDENCY = "OBJECT_DEPENDENCY"


class InvariantStatus(StrEnum):
    """Confidence classification of derived or declared invariants."""

    OBSERVED = "OBSERVED"
    DECLARED = "DECLARED"
    INFERRED = "INFERRED"
    UNVERIFIED = "UNVERIFIED"


class BusinessLogicVerdict(StrEnum):
    """Outcome of business rule validation."""

    CONFIRMED_VIOLATION = "CONFIRMED_VIOLATION"
    ENFORCED = "ENFORCED"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"


class BusinessObject(AdaptiveContract):
    """Represents a business domain entity manipulated by workflows."""

    id: str
    name: str
    entity_type: str
    current_state: str | None = None
    owner_persona: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)


class BusinessOperation(AdaptiveContract):
    """An operation or action executable on a business object or endpoint."""

    name: str
    endpoint: str
    method: str = "POST"
    required_role: str | None = None
    required_state: str | None = None
    parameters: list[str] = Field(default_factory=list)


class WorkflowInvariant(AdaptiveContract):
    """An invariant or business constraint expected to hold across operations."""

    id: str
    rule_type: BusinessRuleType
    status: InvariantStatus = InvariantStatus.UNVERIFIED
    description: str
    workflow_id: str | None = None
    target_operation: str
    prerequisite_operation: str | None = None
    allowed_roles: list[str] = Field(default_factory=list)
    valid_states: list[str] = Field(default_factory=list)
    min_value: float | None = None
    max_value: float | None = None
    is_single_use: bool = False
    is_idempotent: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def create(
        cls,
        rule_type: BusinessRuleType,
        target_operation: str,
        description: str,
        workflow_id: str | None = None,
        status: InvariantStatus = InvariantStatus.UNVERIFIED,
        **kwargs: Any,
    ) -> WorkflowInvariant:
        inv_id = stable_adaptive_id(
            "inv",
            rule_type.value,
            target_operation,
            workflow_id or "global",
            kwargs.get("prerequisite_operation") or "",
        )
        return cls(
            id=inv_id,
            rule_type=rule_type,
            status=status,
            description=description,
            workflow_id=workflow_id,
            target_operation=target_operation,
            **kwargs,
        )


class BusinessLogicHypothesis(AdaptiveContract):
    """Hypothesis proposing a potential business logic flaw or bypassed invariant."""

    id: str
    run_id: str
    invariant_id: str
    rule_type: BusinessRuleType
    target_operation: str
    status: str = "PROPOSED"
    confidence: float = 0.8
    rationale: str = ""
    created_at: str = Field(default_factory=utc_now_iso)

    @classmethod
    def create(
        cls,
        run_id: str,
        invariant: WorkflowInvariant,
        rationale: str,
        confidence: float = 0.8,
    ) -> BusinessLogicHypothesis:
        hypo_id = stable_adaptive_id(
            "blhypo",
            run_id,
            invariant.id,
            invariant.rule_type.value,
        )
        return cls(
            id=hypo_id,
            run_id=run_id,
            invariant_id=invariant.id,
            rule_type=invariant.rule_type,
            target_operation=invariant.target_operation,
            status="PROPOSED",
            confidence=confidence,
            rationale=rationale,
        )


class BusinessLogicEvidence(AdaptiveContract):
    """Cryptographic and factual proof of business logic behavior."""

    observation_id: str
    invariant_id: str
    rule_type: BusinessRuleType
    verdict: BusinessLogicVerdict
    persona: str
    operation: str
    endpoint: str
    method: str
    request_payload: dict[str, Any] | None = None
    response_status: int = 0
    response_snippet: str | None = None
    negative_control_verified: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


class BusinessLogicObservation(AdaptiveContract):
    """Structured observation produced by business logic validation workers."""

    id: str
    run_id: str
    collector_name: str
    invariant_id: str
    rule_type: BusinessRuleType
    persona: str
    operation: str
    expected_behavior: str
    observed_behavior: str
    status_code: int
    verdict: BusinessLogicVerdict
    is_violation: bool
    evidence_ids: list[str] = Field(default_factory=list)
    contradiction_detail: str | None = None
    impact_estimate: str = "LOW"
    timestamp: str = Field(default_factory=utc_now_iso)
    details: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def create(
        cls,
        run_id: str,
        collector_name: str,
        invariant: WorkflowInvariant,
        persona: str,
        operation: str,
        expected_behavior: str,
        observed_behavior: str,
        status_code: int,
        verdict: BusinessLogicVerdict,
        contradiction_detail: str | None = None,
        impact_estimate: str = "LOW",
        details: dict[str, Any] | None = None,
    ) -> BusinessLogicObservation:
        obs_id = stable_adaptive_id(
            "blobs",
            run_id,
            collector_name,
            invariant.id,
            persona,
            operation,
            verdict.value,
        )
        is_violation = verdict == BusinessLogicVerdict.CONFIRMED_VIOLATION
        return cls(
            id=obs_id,
            run_id=run_id,
            collector_name=collector_name,
            invariant_id=invariant.id,
            rule_type=invariant.rule_type,
            persona=persona,
            operation=operation,
            expected_behavior=expected_behavior,
            observed_behavior=observed_behavior,
            status_code=status_code,
            verdict=verdict,
            is_violation=is_violation,
            contradiction_detail=contradiction_detail,
            impact_estimate=impact_estimate,
            details=details or {},
        )
