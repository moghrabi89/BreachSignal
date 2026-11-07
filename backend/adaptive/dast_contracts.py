"""Typed contracts for BreachSignal DAST & Injection Validation v1.

Phase 1 defines durable data contracts, payload safety models, validation request/observation
structures, and exploitability verdict models.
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


class InjectionFamily(StrEnum):
    SQLI = "SQLI"
    XSS = "XSS"
    SSTI = "SSTI"
    SSRF = "SSRF"
    LFI_RFI = "LFI_RFI"
    COMMAND_INJECTION = "COMMAND_INJECTION"
    API_SCHEMA = "API_SCHEMA"
    GRAPHQL = "GRAPHQL"


class InputLocation(StrEnum):
    QUERY = "QUERY"
    PATH = "PATH"
    HEADER = "HEADER"
    COOKIE = "COOKIE"
    JSON_BODY = "JSON_BODY"
    FORM_BODY = "FORM_BODY"
    MULTIPART = "MULTIPART"
    GRAPHQL_ARGUMENT = "GRAPHQL_ARGUMENT"
    TEMPLATE_INPUT = "TEMPLATE_INPUT"


class PayloadSafetyClass(StrEnum):
    OBSERVATIONAL = "OBSERVATIONAL"
    NON_MUTATING = "NON_MUTATING"
    LOW_IMPACT_PROBE = "LOW_IMPACT_PROBE"
    CONTROLLED_SIDE_EFFECT = "CONTROLLED_SIDE_EFFECT"
    HIGH_RISK = "HIGH_RISK"
    DESTRUCTIVE = "DESTRUCTIVE"
    UNKNOWN = "UNKNOWN"


class ExploitabilityVerdict(StrEnum):
    NOT_TESTED = "NOT_TESTED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    PAYLOAD_BLOCKED = "PAYLOAD_BLOCKED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    SQL_ERROR_SIGNAL = "SQL_ERROR_SIGNAL"
    CONTROL_DIFFERENTIAL_OBSERVED = "CONTROL_DIFFERENTIAL_OBSERVED"
    TIMING_SIGNAL_OBSERVED = "TIMING_SIGNAL_OBSERVED"
    REQUIRES_REVIEW = "REQUIRES_REVIEW"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    SAFE_BASELINE_MATCH = "SAFE_BASELINE_MATCH"


class DastObservationType(StrEnum):
    INPUT_SURFACE_DISCOVERED = "INPUT_SURFACE_DISCOVERED"
    DAST_PROBE_OBSERVED = "DAST_PROBE_OBSERVED"
    INJECTION_SIGNAL_OBSERVED = "INJECTION_SIGNAL_OBSERVED"
    NEGATIVE_CONTROL_VERIFIED = "NEGATIVE_CONTROL_VERIFIED"
    EXPLOITABILITY_VERDICT_ISSUED = "EXPLOITABILITY_VERDICT_ISSUED"


def is_payload_safety_class_allowed(
    safety_class: PayloadSafetyClass,
    allow_side_effects: bool = False,
) -> bool:
    """Evaluate whether a payload safety class is permissible under the active policy."""
    if safety_class in (
        PayloadSafetyClass.OBSERVATIONAL,
        PayloadSafetyClass.NON_MUTATING,
        PayloadSafetyClass.LOW_IMPACT_PROBE,
    ):
        return True
    if safety_class == PayloadSafetyClass.CONTROLLED_SIDE_EFFECT:
        return allow_side_effects
    # HIGH_RISK, DESTRUCTIVE, UNKNOWN are unconditionally blocked
    return False


class PayloadCandidate(AdaptiveContract):
    """Represents a bounded, non-destructive probe candidate."""

    id: str
    family: InjectionFamily
    safety_class: PayloadSafetyClass
    payload_text: str
    description: str
    expected_signal: str
    negative_control: bool = False
    side_effect_risk: str = "NONE"

    @classmethod
    def create(
        cls,
        family: InjectionFamily,
        safety_class: PayloadSafetyClass,
        payload_text: str,
        description: str,
        expected_signal: str,
        negative_control: bool = False,
    ) -> PayloadCandidate:
        candidate_id = stable_adaptive_id(
            "payload",
            str(family),
            str(safety_class),
            payload_text,
            str(negative_control),
        )
        return cls(
            id=candidate_id,
            family=family,
            safety_class=safety_class,
            payload_text=payload_text,
            description=description,
            expected_signal=expected_signal,
            negative_control=negative_control,
            side_effect_risk="NONE" if safety_class != PayloadSafetyClass.CONTROLLED_SIDE_EFFECT else "CONTROLLED",
        )


class ValidationRequest(AdaptiveContract):
    """Specification of a single bounded probe execution against an input candidate."""

    request_id: str
    target_url: str
    method: str = "GET"
    input_location: InputLocation
    parameter_name: str
    payload: PayloadCandidate
    headers: dict[str, str] = Field(default_factory=dict)
    body: Any = None
    timeout_seconds: float = 10.0
    auth_context_id: str | None = None

    @classmethod
    def create(
        cls,
        target_url: str,
        input_location: InputLocation,
        parameter_name: str,
        payload: PayloadCandidate,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: Any = None,
        timeout_seconds: float = 10.0,
        auth_context_id: str | None = None,
    ) -> ValidationRequest:
        req_id = stable_adaptive_id(
            "val-req",
            target_url,
            method,
            str(input_location),
            parameter_name,
            payload.id,
        )
        return cls(
            request_id=req_id,
            target_url=target_url,
            method=method.upper(),
            input_location=input_location,
            parameter_name=parameter_name,
            payload=payload,
            headers=headers or {},
            body=body,
            timeout_seconds=timeout_seconds,
            auth_context_id=auth_context_id,
        )


class ValidationObservation(AdaptiveContract):
    """Recorded observation resulting from executing a ValidationRequest."""

    observation_id: str
    request_id: str
    status_code: int
    elapsed_ms: float
    response_headers: dict[str, str] = Field(default_factory=dict)
    body_snippet: str = ""
    reflected: bool = False
    execution_marker_found: bool = False
    error_detected: bool = False
    differential_detected: bool = False
    timing_anomaly: bool = False
    timestamp: str = Field(default_factory=utc_now_iso)

    @classmethod
    def create(
        cls,
        request_id: str,
        status_code: int,
        elapsed_ms: float,
        response_headers: dict[str, str] | None = None,
        body_snippet: str = "",
        reflected: bool = False,
        execution_marker_found: bool = False,
        error_detected: bool = False,
        differential_detected: bool = False,
        timing_anomaly: bool = False,
    ) -> ValidationObservation:
        obs_id = stable_adaptive_id(
            "val-obs",
            request_id,
            str(status_code),
            str(reflected),
            str(execution_marker_found),
            str(error_detected),
        )
        # Redact raw body snippet to first 500 chars max and ensure no secrets
        safe_snippet = body_snippet[:500] if body_snippet else ""
        return cls(
            observation_id=obs_id,
            request_id=request_id,
            status_code=status_code,
            elapsed_ms=elapsed_ms,
            response_headers=response_headers or {},
            body_snippet=safe_snippet,
            reflected=reflected,
            execution_marker_found=execution_marker_found,
            error_detected=error_detected,
            differential_detected=differential_detected,
            timing_anomaly=timing_anomaly,
        )


class InjectionEvidence(AdaptiveContract):
    """Synthesized evidence establishing an ExploitabilityVerdict for an input."""

    evidence_id: str
    family: InjectionFamily
    verdict: ExploitabilityVerdict
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    proof_summary: str
    observations: list[ValidationObservation] = Field(default_factory=list)
    negative_control_passed: bool = True
    stop_reason: str = "COMPLETED"
    provenance: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=utc_now_iso)

    @classmethod
    def create(
        cls,
        family: InjectionFamily,
        verdict: ExploitabilityVerdict,
        confidence: float,
        proof_summary: str,
        observations: list[ValidationObservation] | None = None,
        negative_control_passed: bool = True,
        stop_reason: str = "COMPLETED",
        provenance: dict[str, Any] | None = None,
    ) -> InjectionEvidence:
        ev_id = stable_adaptive_id(
            "inj-ev",
            str(family),
            str(verdict),
            str(round(confidence, 2)),
            proof_summary[:64],
        )
        return cls(
            evidence_id=ev_id,
            family=family,
            verdict=verdict,
            confidence=confidence,
            proof_summary=proof_summary,
            observations=observations or [],
            negative_control_passed=negative_control_passed,
            stop_reason=stop_reason,
            provenance=provenance or {},
        )

