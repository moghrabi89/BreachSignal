"""Evidence Graph and Hypothesis Contracts for Authenticated Application Validation v1.

Phase 4 defines typed observation types, payload contracts, and Evidence Graph
builders for authenticated application mapping, workflows, sessions, and CSRF boundaries.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import Field

from backend.adaptive.contracts import (
    AdaptiveContract,
    Observation,
    stable_adaptive_id,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class AuthenticatedAppObservationType(StrEnum):
    AUTHENTICATED_ROUTE_OBSERVED = "AUTHENTICATED_ROUTE_OBSERVED"
    AUTHENTICATED_PAGE_OBSERVED = "AUTHENTICATED_PAGE_OBSERVED"
    ROLE_VISIBLE_RESOURCE = "ROLE_VISIBLE_RESOURCE"
    SESSION_BOUND_RESOURCE = "SESSION_BOUND_RESOURCE"
    WORKFLOW_STATE_OBSERVED = "WORKFLOW_STATE_OBSERVED"
    WORKFLOW_TRANSITION_OBSERVED = "WORKFLOW_TRANSITION_OBSERVED"
    MUTATION_CAPABLE_ACTION_OBSERVED = "MUTATION_CAPABLE_ACTION_OBSERVED"
    CSRF_CONTROL_OBSERVED = "CSRF_CONTROL_OBSERVED"
    SESSION_BOUNDARY_OBSERVED = "SESSION_BOUNDARY_OBSERVED"
    AUTHENTICATED_DIFFERENTIAL = "AUTHENTICATED_DIFFERENTIAL"


# ---------------------------------------------------------------------------
# Typed Payloads
# ---------------------------------------------------------------------------


class AuthenticatedRoutePayload(AdaptiveContract):
    target_domain: str
    route_path: str
    http_method: str = "GET"
    persona_role: str
    status_code: int = 200
    session_bound: bool = True
    timestamp: str = Field(default_factory=utc_now_iso)


class WorkflowStatePayload(AdaptiveContract):
    target_domain: str
    workflow_id: str
    state_id: str
    name: str
    route: str
    persona_role: str
    is_terminal: bool = False
    attributes: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=utc_now_iso)


class WorkflowTransitionPayload(AdaptiveContract):
    workflow_id: str
    transition_id: str
    source_state_id: str
    destination_state_id: str
    trigger: str
    observed_route: str
    persona_role: str
    mutation_classification: str = "READ_ONLY"
    policy_requirement: str = "SAFE"
    verification_status: str = "OBSERVED"
    expectation: str = "ALLOW"
    timestamp: str = Field(default_factory=utc_now_iso)


class MutationActionPayload(AdaptiveContract):
    target_domain: str
    action_url: str
    http_method: str
    form_inputs: list[dict[str, Any]] = Field(default_factory=list)
    mutation_class: str = "MUTATION_CAPABLE"
    policy_requirement: str = "ACTION_REQUIRES_POLICY"
    is_submitted: bool = False
    timestamp: str = Field(default_factory=utc_now_iso)


class SessionBoundaryPayload(AdaptiveContract):
    target_domain: str
    persona_id: str
    session_status: str
    cookie_flags: dict[str, bool] = Field(default_factory=dict)
    same_site_mode: str = "Lax"
    token_expiry: str | None = None
    is_isolated: bool = True
    timestamp: str = Field(default_factory=utc_now_iso)


class CsrfControlPayload(AdaptiveContract):
    target_domain: str
    page_url: str
    form_action: str
    has_csrf_token: bool
    token_name: str | None = None
    header_name: str | None = None
    same_site_cookie_present: bool = True
    protection_tier: str = "PRESENT"
    timestamp: str = Field(default_factory=utc_now_iso)


class AuthenticatedDifferentialPayload(AdaptiveContract):
    target_domain: str
    route_or_resource: str
    persona_a: str
    persona_b: str
    role_a: str
    role_b: str
    status_code_a: int
    status_code_b: int
    content_fingerprint_a: str
    content_fingerprint_b: str
    differential_type: str = "VISIBILITY_DIFFERENTIAL"
    is_violation: bool = False
    rationale: str = ""
    timestamp: str = Field(default_factory=utc_now_iso)


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def build_authenticated_route_observation(
    run_id: str,
    target_domain: str,
    route_path: str,
    persona_role: str,
    status_code: int = 200,
) -> Observation:
    clean_target = target_domain.strip().lower()
    clean_route = route_path.strip().lower()
    payload = AuthenticatedRoutePayload(
        target_domain=clean_target,
        route_path=clean_route,
        persona_role=persona_role,
        status_code=status_code,
    )
    obs_id = stable_adaptive_id("auth-route-obs", run_id, clean_target, clean_route, persona_role)
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector="AuthenticatedApplicationMapper",
        observation_type=AuthenticatedAppObservationType.AUTHENTICATED_ROUTE_OBSERVED.value,
        natural_key=f"auth_route:{clean_target}:{clean_route}:{persona_role}",
        value=payload.model_dump(),
        confidence=1.0,
        provenance={"system": "AuthenticatedApplicationMapper", "timestamp": utc_now_iso()},
    )


def build_workflow_state_observation(
    run_id: str,
    target_domain: str,
    workflow_id: str,
    state_id: str,
    name: str,
    route: str,
    persona_role: str,
    is_terminal: bool = False,
    attributes: dict[str, Any] | None = None,
) -> Observation:
    clean_target = target_domain.strip().lower()
    payload = WorkflowStatePayload(
        target_domain=clean_target,
        workflow_id=workflow_id,
        state_id=state_id,
        name=name,
        route=route,
        persona_role=persona_role,
        is_terminal=is_terminal,
        attributes=attributes or {},
    )
    obs_id = stable_adaptive_id("wf-state-obs", run_id, workflow_id, state_id)
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector="WorkflowEngine",
        observation_type=AuthenticatedAppObservationType.WORKFLOW_STATE_OBSERVED.value,
        natural_key=f"wf_state:{workflow_id}:{state_id}",
        value=payload.model_dump(),
        confidence=1.0,
        provenance={"system": "WorkflowEngine", "timestamp": utc_now_iso()},
    )


def build_workflow_transition_observation(
    run_id: str,
    workflow_id: str,
    transition_id: str,
    source_state_id: str,
    destination_state_id: str,
    trigger: str,
    observed_route: str,
    persona_role: str,
    *,
    mutation_classification: str = "READ_ONLY",
    policy_requirement: str = "SAFE",
    verification_status: str = "OBSERVED",
    expectation: str = "ALLOW",
) -> Observation:
    payload = WorkflowTransitionPayload(
        workflow_id=workflow_id,
        transition_id=transition_id,
        source_state_id=source_state_id,
        destination_state_id=destination_state_id,
        trigger=trigger,
        observed_route=observed_route,
        persona_role=persona_role,
        mutation_classification=mutation_classification,
        policy_requirement=policy_requirement,
        verification_status=verification_status,
        expectation=expectation,
    )
    obs_id = stable_adaptive_id("wf-trans-obs", run_id, workflow_id, transition_id)
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector="WorkflowEngine",
        observation_type=AuthenticatedAppObservationType.WORKFLOW_TRANSITION_OBSERVED.value,
        natural_key=f"wf_trans:{workflow_id}:{transition_id}",
        value=payload.model_dump(),
        confidence=1.0,
        provenance={"system": "WorkflowEngine", "timestamp": utc_now_iso()},
    )


def build_mutation_action_observation(
    run_id: str,
    target_domain: str,
    action_url: str,
    http_method: str,
    form_inputs: list[dict[str, Any]] | None = None,
) -> Observation:
    clean_target = target_domain.strip().lower()
    payload = MutationActionPayload(
        target_domain=clean_target,
        action_url=action_url,
        http_method=http_method.upper(),
        form_inputs=form_inputs or [],
        mutation_class="MUTATION_CAPABLE",
        policy_requirement="ACTION_REQUIRES_POLICY",
        is_submitted=False,
    )
    obs_id = stable_adaptive_id("mut-action-obs", run_id, clean_target, http_method.upper(), action_url)
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector="AuthenticatedApplicationMapper",
        observation_type=AuthenticatedAppObservationType.MUTATION_CAPABLE_ACTION_OBSERVED.value,
        natural_key=f"mutation_action:{clean_target}:{http_method.upper()}:{action_url}",
        value=payload.model_dump(),
        confidence=1.0,
        provenance={"system": "AuthenticatedApplicationMapper", "timestamp": utc_now_iso()},
    )


def build_session_boundary_observation(
    run_id: str,
    target_domain: str,
    persona_id: str,
    session_status: str,
    cookie_flags: dict[str, bool] | None = None,
    same_site_mode: str = "Lax",
    token_expiry: str | None = None,
) -> Observation:
    clean_target = target_domain.strip().lower()
    payload = SessionBoundaryPayload(
        target_domain=clean_target,
        persona_id=persona_id,
        session_status=session_status,
        cookie_flags=cookie_flags or {},
        same_site_mode=same_site_mode,
        token_expiry=token_expiry,
    )
    obs_id = stable_adaptive_id("sess-bnd-obs", run_id, clean_target, persona_id)
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector="SessionBoundaryValidator",
        observation_type=AuthenticatedAppObservationType.SESSION_BOUNDARY_OBSERVED.value,
        natural_key=f"session_boundary:{clean_target}:{persona_id}",
        value=payload.model_dump(),
        confidence=1.0,
        provenance={"system": "SessionBoundaryValidator", "timestamp": utc_now_iso()},
    )


def build_csrf_control_observation(
    run_id: str,
    target_domain: str,
    page_url: str,
    form_action: str,
    has_csrf_token: bool,
    token_name: str | None = None,
    header_name: str | None = None,
    same_site_cookie_present: bool = True,
) -> Observation:
    clean_target = target_domain.strip().lower()
    protection_tier = "PROTECTED" if has_csrf_token or same_site_cookie_present else "UNPROTECTED"
    payload = CsrfControlPayload(
        target_domain=clean_target,
        page_url=page_url,
        form_action=form_action,
        has_csrf_token=has_csrf_token,
        token_name=token_name,
        header_name=header_name,
        same_site_cookie_present=same_site_cookie_present,
        protection_tier=protection_tier,
    )
    obs_id = stable_adaptive_id("csrf-ctrl-obs", run_id, clean_target, page_url, form_action)
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector="CsrfBoundaryValidator",
        observation_type=AuthenticatedAppObservationType.CSRF_CONTROL_OBSERVED.value,
        natural_key=f"csrf_control:{clean_target}:{page_url}:{form_action}",
        value=payload.model_dump(),
        confidence=0.9,
        provenance={"system": "CsrfBoundaryValidator", "timestamp": utc_now_iso()},
    )


def build_authenticated_differential_observation(
    run_id: str,
    target_domain: str,
    route_or_resource: str,
    persona_a: str,
    persona_b: str,
    role_a: str,
    role_b: str,
    status_code_a: int,
    status_code_b: int,
    content_fingerprint_a: str,
    content_fingerprint_b: str,
    *,
    is_violation: bool = False,
    rationale: str = "",
) -> Observation:
    clean_target = target_domain.strip().lower()
    diff_type = "UNEXPECTED_VISIBILITY" if is_violation else "EXPECTED_DIFFERENTIAL"
    payload = AuthenticatedDifferentialPayload(
        target_domain=clean_target,
        route_or_resource=route_or_resource,
        persona_a=persona_a,
        persona_b=persona_b,
        role_a=role_a,
        role_b=role_b,
        status_code_a=status_code_a,
        status_code_b=status_code_b,
        content_fingerprint_a=content_fingerprint_a,
        content_fingerprint_b=content_fingerprint_b,
        differential_type=diff_type,
        is_violation=is_violation,
        rationale=rationale,
    )
    obs_id = stable_adaptive_id("auth-diff-obs", run_id, clean_target, route_or_resource, role_a, role_b)
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector="AuthenticatedDifferentialValidator",
        observation_type=AuthenticatedAppObservationType.AUTHENTICATED_DIFFERENTIAL.value,
        natural_key=f"auth_diff:{clean_target}:{route_or_resource}:{role_a}:{role_b}",
        value=payload.model_dump(),
        confidence=1.0 if is_violation else 0.85,
        provenance={"system": "AuthenticatedDifferentialValidator", "timestamp": utc_now_iso()},
    )
