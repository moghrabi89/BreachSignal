"""Typed contracts for BreachSignal Adaptive Intelligence v1.

Phase 1 defines durable data contracts only. Nothing in this module schedules
collectors, confirms hypotheses, or executes planner actions.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

_ADAPTIVE_NAMESPACE = uuid.UUID("0c16855b-b9a4-5c7f-9af5-2db46e18ed56")
_ID_KIND_RE = re.compile(r"[^a-z0-9_-]+")


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def stable_adaptive_id(kind: str, *parts: str) -> str:
    """Return a deterministic namespaced identifier for canonical adaptive state."""
    cleaned_kind = _ID_KIND_RE.sub("-", kind.strip().lower()).strip("-")
    if not cleaned_kind:
        raise ValueError("Adaptive ID kind is required")
    if not parts:
        raise ValueError("Adaptive ID requires at least one identity component")
    canonical = json.dumps(
        [cleaned_kind, *[str(part).strip() for part in parts]],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return f"{cleaned_kind}-{uuid.uuid5(_ADAPTIVE_NAMESPACE, canonical).hex}"


class AdaptiveRunStatus(StrEnum):
    CREATED = "CREATED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    SATURATED = "SATURATED"


class HypothesisStatus(StrEnum):
    OPEN = "OPEN"
    SUPPORTED = "SUPPORTED"
    WEAKENED = "WEAKENED"
    CONTRADICTED = "CONTRADICTED"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    SATURATED = "SATURATED"


class HypothesisType(StrEnum):
    NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW = "NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW"
    TECHNOLOGY_EXPOSURE_REQUIRES_CONTEXT = "TECHNOLOGY_EXPOSURE_REQUIRES_CONTEXT"
    DNS_HYGIENE_GAP = "DNS_HYGIENE_GAP"
    EXTERNAL_SCAN_SIGNAL_REQUIRES_CORRELATION = "EXTERNAL_SCAN_SIGNAL_REQUIRES_CORRELATION"
    SURFACE_CHANGE_REQUIRES_RETEST = "SURFACE_CHANGE_REQUIRES_RETEST"
    APPLICATION_SURFACE_UNKNOWN = "APPLICATION_SURFACE_UNKNOWN"
    APPLICATION_MAPPING_STALE = "APPLICATION_MAPPING_STALE"
    UNDOCUMENTED_API_SURFACE_REQUIRES_REVIEW = "UNDOCUMENTED_API_SURFACE_REQUIRES_REVIEW"
    API_CONTRACT_UNVERIFIED = "API_CONTRACT_UNVERIFIED"
    OBJECT_AUTHORIZATION_REQUIRES_VALIDATION = "OBJECT_AUTHORIZATION_REQUIRES_VALIDATION"
    FUNCTION_AUTHORIZATION_REQUIRES_VALIDATION = "FUNCTION_AUTHORIZATION_REQUIRES_VALIDATION"
    AUTH_CONTEXT_MISMATCH = "AUTH_CONTEXT_MISMATCH"
    ROLE_BOUNDARY_REQUIRES_VALIDATION = "ROLE_BOUNDARY_REQUIRES_VALIDATION"
    API_AUTH_DECLARATION_MISMATCH = "API_AUTH_DECLARATION_MISMATCH"
    ROLE_VISIBILITY_REQUIRES_VALIDATION = "ROLE_VISIBILITY_REQUIRES_VALIDATION"
    SESSION_BOUNDARY_REQUIRES_VALIDATION = "SESSION_BOUNDARY_REQUIRES_VALIDATION"
    WORKFLOW_TRANSITION_REQUIRES_VALIDATION = "WORKFLOW_TRANSITION_REQUIRES_VALIDATION"
    CSRF_BOUNDARY_REQUIRES_VALIDATION = "CSRF_BOUNDARY_REQUIRES_VALIDATION"
    STATE_DEPENDENT_AUTHORIZATION_REQUIRES_VALIDATION = "STATE_DEPENDENT_AUTHORIZATION_REQUIRES_VALIDATION"
    AUTHENTICATED_SURFACE_CHANGED = "AUTHENTICATED_SURFACE_CHANGED"
    SQL_INJECTION_SUSPECTED = "SQL_INJECTION_SUSPECTED"
    XSS_SUSPECTED = "XSS_SUSPECTED"
    SSTI_SUSPECTED = "SSTI_SUSPECTED"
    SSRF_SUSPECTED = "SSRF_SUSPECTED"
    FILE_INCLUSION_SUSPECTED = "FILE_INCLUSION_SUSPECTED"
    COMMAND_INJECTION_SUSPECTED = "COMMAND_INJECTION_SUSPECTED"
    API_INPUT_VALIDATION_SUSPECTED = "API_INPUT_VALIDATION_SUSPECTED"
    GRAPHQL_INPUT_SUSPECTED = "GRAPHQL_INPUT_SUSPECTED"
    INJECTION_FINDING_RETEST_REQUIRED = "INJECTION_FINDING_RETEST_REQUIRED"
    SEQUENCE_INVARIANT_SUSPECTED = "SEQUENCE_INVARIANT_SUSPECTED"
    PREREQUISITE_SUSPECTED = "PREREQUISITE_SUSPECTED"
    REPLAY_SUSPECTED = "REPLAY_SUSPECTED"
    IDEMPOTENCY_SUSPECTED = "IDEMPOTENCY_SUSPECTED"
    LIMIT_INVARIANT_SUSPECTED = "LIMIT_INVARIANT_SUSPECTED"
    ROLE_INVARIANT_SUSPECTED = "ROLE_INVARIANT_SUSPECTED"
    STATE_INVARIANT_SUSPECTED = "STATE_INVARIANT_SUSPECTED"
    APPROVAL_CHAIN_SUSPECTED = "APPROVAL_CHAIN_SUSPECTED"
    BUSINESS_LOGIC_RETEST_REQUIRED = "BUSINESS_LOGIC_RETEST_REQUIRED"
    EXPLOITABILITY_SUSPECTED = "EXPLOITABILITY_SUSPECTED"
    ATTACK_PATH_EXPLOITABLE = "ATTACK_PATH_EXPLOITABLE"
    RETEST_PENDING_REQUIRES_VALIDATION = "RETEST_PENDING_REQUIRES_VALIDATION"
    REMEDIATION_CLAIM_UNVERIFIED = "REMEDIATION_CLAIM_UNVERIFIED"


class PlannerDecisionType(StrEnum):
    SELECTED = "SELECTED"
    DEFERRED = "DEFERRED"
    SKIPPED = "SKIPPED"
    BLOCKED = "BLOCKED"

    # Legacy aliases retained for compatibility with the dormant Phase 1
    # contract names. Phase 4 emits only the four canonical values above.
    EXECUTE = "EXECUTE"
    SKIP = "SKIP"
    DEFER = "DEFER"
    DENY = "DENY"


class AdaptiveContract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AdaptiveRun(AdaptiveContract):
    id: str
    target: str
    status: AdaptiveRunStatus = AdaptiveRunStatus.CREATED
    trigger: Literal["MANUAL", "SCHEDULED", "RETEST"] = "MANUAL"
    previous_run_id: str | None = None
    started_at: str | None = None
    completed_at: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    provenance: dict[str, Any] = Field(default_factory=dict)


class Entity(AdaptiveContract):
    id: str
    run_id: str
    target: str
    entity_type: str = Field(min_length=1, max_length=80)
    natural_key: str = Field(min_length=1, max_length=1000)
    label: str = Field(default="", max_length=500)
    attributes: dict[str, Any] = Field(default_factory=dict)
    provenance: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class Relationship(AdaptiveContract):
    id: str
    run_id: str
    source_entity_id: str
    target_entity_id: str
    relationship_type: str = Field(min_length=1, max_length=80)
    attributes: dict[str, Any] = Field(default_factory=dict)
    provenance: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class Observation(AdaptiveContract):
    id: str
    run_id: str
    entity_id: str | None = None
    collector: str = Field(min_length=1, max_length=120)
    observation_type: str = Field(min_length=1, max_length=120)
    natural_key: str = Field(min_length=1, max_length=1000)
    value: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    provenance: dict[str, Any] = Field(default_factory=dict)
    observed_at: str = Field(default_factory=utc_now_iso)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class EvidenceLink(AdaptiveContract):
    id: str
    run_id: str
    observation_id: str
    entity_id: str | None = None
    evidence_type: str = Field(min_length=1, max_length=80)
    artifact_ref: str = Field(default="", max_length=2000)
    provenance: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)


class Hypothesis(AdaptiveContract):
    id: str
    run_id: str
    target: str
    hypothesis_type: str = Field(min_length=1, max_length=120)
    natural_key: str = Field(min_length=1, max_length=1000)
    statement: str = Field(min_length=1, max_length=4000)
    status: HypothesisStatus = HypothesisStatus.OPEN
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    rationale: str = Field(default="", max_length=4000)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class PlannerCandidate(AdaptiveContract):
    id: str
    run_id: str
    candidate_key: str
    action_type: str
    collector_name: str
    hypothesis_id: str | None = None
    target_entity_id: str | None = None
    priority: float = 0.0
    rationale: str = ""
    policy_class: str = "LOCAL_SAFE"
    status: str = "CANDIDATE"
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class PlannerDecision(AdaptiveContract):
    id: str
    run_id: str
    candidate_id: str
    decision: PlannerDecisionType
    policy_id: str | None = None
    reason: str = ""
    score: float = 0.0
    decided_at: str = Field(default_factory=utc_now_iso)


class ExecutionPolicy(AdaptiveContract):
    id: str
    run_id: str
    name: str = "default"
    profile: Literal["LOCAL_SAFE"] = "LOCAL_SAFE"
    allowed_collectors: list[str] = Field(default_factory=list)
    max_concurrency: int = Field(default=1, ge=1, le=32)
    external_submission_allowed: bool = False
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class PlannerTrace(AdaptiveContract):
    id: str
    run_id: str
    event_type: str
    sequence_no: int = Field(ge=0)
    decision_id: str | None = None
    input_state: dict[str, Any] = Field(default_factory=dict)
    output_state: dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""
    created_at: str = Field(default_factory=utc_now_iso)


class AdaptiveExecutionContext(AdaptiveContract):
    """Typed execution context for dispatching adaptive actions to workers."""

    run_id: str
    target: str
    action_type: str
    collector_name: str
    policy_class: str = "LOCAL_SAFE"
    hypothesis_id: str | None = None
    target_entity_id: str | None = None
    endpoint_path: str = ""
    http_method: str = "GET"
    operation_methods: tuple[str, ...] = Field(default_factory=tuple)
    is_mutation: bool = False
    execution_grant_id: str | None = None
    mutation_authorized: bool = False
    auth_context_id: str | None = None
    resource_type: str | None = None
    input_parameter_ids: tuple[str, ...] = Field(default_factory=tuple)
    object_identity_ids: tuple[str, ...] = Field(default_factory=tuple)
    invariant_ids: tuple[str, ...] = Field(default_factory=tuple)
    lifecycle_record_ids: tuple[str, ...] = Field(default_factory=tuple)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def to_dispatch_context(self) -> dict[str, Any]:
        """Convert into standard context dictionary for worker execution."""
        return {
            "run_id": self.run_id,
            "target": self.target,
            "action_type": self.action_type,
            "collector_name": self.collector_name,
            "policy_class": self.policy_class,
            "hypothesis_id": self.hypothesis_id,
            "target_entity_id": self.target_entity_id,
            "endpoint_path": self.endpoint_path,
            "http_method": self.http_method,
            "operation_methods": list(self.operation_methods),
            "is_mutation": self.is_mutation,
            "execution_grant_id": self.execution_grant_id,
            "mutation_authorized": self.mutation_authorized,
            "auth_context_id": self.auth_context_id,
            "resource_type": self.resource_type,
            "input_parameter_ids": list(self.input_parameter_ids),
            "object_identity_ids": list(self.object_identity_ids),
            "invariant_ids": list(self.invariant_ids),
            "lifecycle_record_ids": list(self.lifecycle_record_ids),
            **self.metadata,
        }

