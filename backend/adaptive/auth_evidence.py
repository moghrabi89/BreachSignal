"""Authorization Evidence & Observation Contracts for BreachSignal API & Authorization Validation v1.

Phase 3 defines typed observation models, observation types, and deterministic builders
for authorization evidence in the Evidence Graph.

Invariants:
- Different response != Authorization Bypass
- HTTP 200 != Unauthorized Access
- HTTP 403 != Entire Resource Class Protected
- Object identifier difference != BOLA
- Role difference != BFLA
- Hypothesis != Finding
- Zero raw secrets in observation values or logs
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import Field

from backend.adaptive.contracts import (
    AdaptiveContract,
    EvidenceLink,
    Observation,
    stable_adaptive_id,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class AuthObservationType(StrEnum):
    AUTH_CONTEXT_OBSERVED = "AUTH_CONTEXT_OBSERVED"
    AUTHORIZATION_EXPECTATION = "AUTHORIZATION_EXPECTATION"
    OBJECT_REFERENCE_OBSERVED = "OBJECT_REFERENCE_OBSERVED"
    ROLE_HINT_OBSERVED = "ROLE_HINT_OBSERVED"
    AUTH_RESPONSE_OBSERVED = "AUTH_RESPONSE_OBSERVED"
    AUTHORIZATION_DIFFERENTIAL = "AUTHORIZATION_DIFFERENTIAL"
    AUTHORIZATION_VALIDATION_FAILURE = "AUTHORIZATION_VALIDATION_FAILURE"
    AUTHORIZATION_MATRIX_COMPILED = "AUTHORIZATION_MATRIX_COMPILED"


# ---------------------------------------------------------------------------
# Structured Observation Payloads (Strict Pydantic Contracts)
# ---------------------------------------------------------------------------


class ObjectReferenceObservedPayload(AdaptiveContract):
    """Observation payload when an application object identifier is discovered."""

    object_id: str
    resource_type: str
    canonical_uri: str
    target_domain: str
    owner_persona_id: str | None = None
    discovery_source: str = "OPENAPI_SCHEMA"
    timestamp: str = Field(default_factory=utc_now_iso)


class RoleHintObservedPayload(AdaptiveContract):
    """Observation payload when a role boundary or permission requirement is detected."""

    endpoint_path: str
    role_hint: str
    target_domain: str
    source: str = "APPLICATION_MAPPING"
    timestamp: str = Field(default_factory=utc_now_iso)


class AuthResponseObservedPayload(AdaptiveContract):
    """Observation payload recording the bounded execution response of an authenticated probe."""

    endpoint_path: str
    http_method: str
    status_code: int
    persona_id: str
    persona_role: str
    data_disclosed: bool = False
    response_fingerprint: str = ""
    duration_ms: float = 0.0
    provenance: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=utc_now_iso)


class AuthorizationDifferentialPayload(AdaptiveContract):
    """Observation payload comparing baseline vs comparative access behavior."""

    endpoint_path: str
    http_method: str
    object_id: str | None = None
    baseline_persona_id: str
    comparative_persona_id: str
    baseline_status_code: int
    comparative_status_code: int
    data_exposure_detected: bool = False
    evidence_summary: str = ""
    confidence: float = 0.8
    timestamp: str = Field(default_factory=utc_now_iso)


class AuthorizationValidationFailurePayload(AdaptiveContract):
    """Observation payload when an authorization probe encounters a safe failure/timeout/block."""

    endpoint_path: str
    http_method: str
    error_type: str
    message: str
    timestamp: str = Field(default_factory=utc_now_iso)


# ---------------------------------------------------------------------------
# Observation Factory Functions
# ---------------------------------------------------------------------------


def build_object_reference_observation(
    run_id: str,
    target_domain: str,
    resource_type: str,
    object_id: str,
    *,
    canonical_uri: str = "",
    owner_persona_id: str | None = None,
    discovery_source: str = "OPENAPI_SCHEMA",
) -> Observation:
    """Build an Evidence Graph Observation for a discovered object reference."""
    clean_domain = target_domain.strip().lower()
    clean_type = resource_type.strip().lower()
    clean_id = object_id.strip()

    payload = ObjectReferenceObservedPayload(
        object_id=clean_id,
        resource_type=clean_type,
        canonical_uri=canonical_uri,
        target_domain=clean_domain,
        owner_persona_id=owner_persona_id,
        discovery_source=discovery_source,
    )
    obs_id = stable_adaptive_id("auth-obj-obs", run_id, clean_domain, clean_type, clean_id)
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector="AuthContextManager",
        observation_type=AuthObservationType.OBJECT_REFERENCE_OBSERVED.value,
        natural_key=f"object_ref:{clean_type}:{clean_id}",
        value=payload.model_dump(),
        confidence=0.9,
        provenance={"system": "AuthEvidenceBuilder", "timestamp": utc_now_iso()},
    )


def build_role_hint_observation(
    run_id: str,
    target_domain: str,
    endpoint_path: str,
    role_hint: str,
    *,
    source: str = "APPLICATION_MAPPING",
) -> Observation:
    """Build an Evidence Graph Observation for a role requirement on an endpoint."""
    clean_domain = target_domain.strip().lower()
    clean_path = endpoint_path.strip().lower()
    clean_hint = role_hint.strip().lower()

    payload = RoleHintObservedPayload(
        endpoint_path=clean_path,
        role_hint=clean_hint,
        target_domain=clean_domain,
        source=source,
    )
    obs_id = stable_adaptive_id("auth-role-obs", run_id, clean_domain, clean_path, clean_hint)
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector="AuthContextManager",
        observation_type=AuthObservationType.ROLE_HINT_OBSERVED.value,
        natural_key=f"role_hint:{clean_path}:{clean_hint}",
        value=payload.model_dump(),
        confidence=0.85,
        provenance={"system": "AuthEvidenceBuilder", "timestamp": utc_now_iso()},
    )


def build_auth_response_observation(
    run_id: str,
    endpoint_path: str,
    http_method: str,
    status_code: int,
    persona_id: str,
    persona_role: str,
    *,
    data_disclosed: bool = False,
    response_fingerprint: str = "",
    duration_ms: float = 0.0,
    collector: str = "AuthorizationValidator",
) -> Observation:
    """Build an Observation recording an HTTP response observed under an authenticated persona."""
    clean_path = endpoint_path.strip().lower()
    clean_method = http_method.strip().upper()

    payload = AuthResponseObservedPayload(
        endpoint_path=clean_path,
        http_method=clean_method,
        status_code=status_code,
        persona_id=persona_id,
        persona_role=persona_role,
        data_disclosed=data_disclosed,
        response_fingerprint=response_fingerprint,
        duration_ms=duration_ms,
    )
    obs_id = stable_adaptive_id(
        "auth-resp-obs", run_id, persona_id, clean_method, clean_path
    )
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector=collector,
        observation_type=AuthObservationType.AUTH_RESPONSE_OBSERVED.value,
        natural_key=f"auth_resp:{persona_id}:{clean_method}:{clean_path}",
        value=payload.model_dump(),
        confidence=1.0,
        provenance={"system": collector, "timestamp": utc_now_iso()},
    )


def build_auth_differential_observation(
    run_id: str,
    endpoint_path: str,
    http_method: str,
    baseline_persona_id: str,
    comparative_persona_id: str,
    baseline_status_code: int,
    comparative_status_code: int,
    *,
    object_id: str | None = None,
    data_exposure_detected: bool = False,
    evidence_summary: str = "",
    confidence: float = 0.8,
    collector: str = "AuthorizationValidator",
) -> Observation:
    """Build an Observation recording a differential authorization comparison."""
    clean_path = endpoint_path.strip().lower()
    clean_method = http_method.strip().upper()

    payload = AuthorizationDifferentialPayload(
        endpoint_path=clean_path,
        http_method=clean_method,
        object_id=object_id,
        baseline_persona_id=baseline_persona_id,
        comparative_persona_id=comparative_persona_id,
        baseline_status_code=baseline_status_code,
        comparative_status_code=comparative_status_code,
        data_exposure_detected=data_exposure_detected,
        evidence_summary=evidence_summary,
        confidence=confidence,
    )
    obs_id = stable_adaptive_id(
        "auth-diff-obs",
        run_id,
        clean_method,
        clean_path,
        baseline_persona_id,
        comparative_persona_id,
        object_id or "root",
    )
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector=collector,
        observation_type=AuthObservationType.AUTHORIZATION_DIFFERENTIAL.value,
        natural_key=f"auth_diff:{clean_method}:{clean_path}:{baseline_persona_id}:{comparative_persona_id}",
        value=payload.model_dump(),
        confidence=confidence,
        provenance={"system": collector, "timestamp": utc_now_iso()},
    )


def build_auth_evidence_link(
    run_id: str,
    observation: Observation,
    evidence_type: str,
    *,
    entity_id: str | None = None,
    artifact_ref: str = "",
) -> EvidenceLink:
    """Create an EvidenceLink linking an authorization observation to an entity/artifact."""
    link_id = stable_adaptive_id(
        "auth-ev-link",
        run_id,
        observation.id,
        evidence_type,
        artifact_ref or "none",
    )
    return EvidenceLink(
        id=link_id,
        run_id=run_id,
        observation_id=observation.id,
        entity_id=entity_id,
        evidence_type=evidence_type,
        artifact_ref=artifact_ref,
        provenance={"system": "AuthEvidenceBuilder", "timestamp": utc_now_iso()},
    )
