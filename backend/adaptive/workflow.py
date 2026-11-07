"""Workflow and State-Transition Intelligence Model for BreachSignal v1.4.0.

Phase 3 models authenticated application workflows, states, transitions,
and expectation vs observation semantics.

Invariants:
- Transitions must be backed by evidence; never infer transitions purely from button labels
- Visible buttons do not prove execution permission
- Hidden controls do not prove backend authorization enforcement
- Clear separation between observed, inferred, unverified, and blocked transitions
- Native serialization compatible with SQLite Schema v8 (observations and entities)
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

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class TransitionVerificationStatus(StrEnum):
    OBSERVED = "OBSERVED"
    INFERRED = "INFERRED"
    UNVERIFIED = "UNVERIFIED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    FAILED = "FAILED"


class TransitionTrigger(StrEnum):
    LINK_CLICK = "LINK_CLICK"
    FORM_SUBMISSION = "FORM_SUBMISSION"
    REDIRECT = "REDIRECT"
    API_INVOCATION = "API_INVOCATION"
    SESSION_TIMEOUT = "SESSION_TIMEOUT"
    MANUAL = "MANUAL"


class TransitionExpectation(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    CONDITIONAL = "CONDITIONAL"


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


class ApplicationState(AdaptiveContract):
    """Represents a discrete observed or mapped state of an application."""

    state_id: str
    name: str
    target_domain: str
    route: str
    persona_role: str = "ANONYMOUS"
    is_terminal: bool = False
    attributes: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)


class WorkflowNode(AdaptiveContract):
    """Node in an application workflow graph."""

    node_id: str
    state: ApplicationState
    step_index: int = 0


class WorkflowTransition(AdaptiveContract):
    """Directed state transition in an application workflow."""

    transition_id: str
    source_state_id: str
    destination_state_id: str
    trigger: TransitionTrigger
    http_method: str = "GET"
    observed_route: str
    persona_id: str
    persona_role: str
    request_class: str = "SAFE_NAVIGATION"
    mutation_classification: str = "READ_ONLY"
    policy_requirement: str = "SAFE"
    status: TransitionVerificationStatus = TransitionVerificationStatus.UNVERIFIED
    expectation: TransitionExpectation = TransitionExpectation.ALLOW
    evidence_ids: list[str] = Field(default_factory=list)
    rationale: str = ""
    timestamp: str = Field(default_factory=utc_now_iso)


class TransitionObservation(AdaptiveContract):
    """Forensic observation of a transition execution attempt."""

    observation_id: str
    transition_id: str
    status_code: int
    is_allowed: bool
    verification_status: TransitionVerificationStatus
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=utc_now_iso)


class Workflow(AdaptiveContract):
    """Graph of states and transitions representing an authenticated business workflow."""

    workflow_id: str
    name: str
    target_domain: str
    initial_state_id: str
    nodes: dict[str, WorkflowNode] = Field(default_factory=dict)
    transitions: list[WorkflowTransition] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)

    def add_node(self, state: ApplicationState, step_index: int = 0) -> WorkflowNode:
        node_id = stable_adaptive_id("wf-node", self.workflow_id, state.state_id)
        node = WorkflowNode(node_id=node_id, state=state, step_index=step_index)
        self.nodes[state.state_id] = node
        return node

    def add_transition(
        self,
        *,
        source_state_id: str,
        destination_state_id: str,
        trigger: TransitionTrigger,
        observed_route: str,
        persona_id: str,
        persona_role: str,
        http_method: str = "GET",
        request_class: str = "SAFE_NAVIGATION",
        mutation_classification: str = "READ_ONLY",
        policy_requirement: str = "SAFE",
        status: TransitionVerificationStatus = TransitionVerificationStatus.UNVERIFIED,
        expectation: TransitionExpectation = TransitionExpectation.ALLOW,
        rationale: str = "",
    ) -> WorkflowTransition:
        trans_id = stable_adaptive_id(
            "wf-trans",
            self.workflow_id,
            source_state_id,
            destination_state_id,
            persona_role,
            observed_route,
        )
        trans = WorkflowTransition(
            transition_id=trans_id,
            source_state_id=source_state_id,
            destination_state_id=destination_state_id,
            trigger=trigger,
            http_method=http_method,
            observed_route=observed_route,
            persona_id=persona_id,
            persona_role=persona_role,
            request_class=request_class,
            mutation_classification=mutation_classification,
            policy_requirement=policy_requirement,
            status=status,
            expectation=expectation,
            rationale=rationale,
        )
        self.transitions.append(trans)
        return trans

    def get_transitions_from(self, state_id: str) -> list[WorkflowTransition]:
        return [t for t in self.transitions if t.source_state_id == state_id]

    def has_transition(self, source_state_id: str, destination_state_id: str, persona_role: str) -> bool:
        return any(
            t.source_state_id == source_state_id
            and t.destination_state_id == destination_state_id
            and t.persona_role == persona_role
            for t in self.transitions
        )


# ---------------------------------------------------------------------------
# Helper Builders
# ---------------------------------------------------------------------------


def make_application_state(
    target_domain: str,
    name: str,
    route: str,
    persona_role: str = "ANONYMOUS",
    is_terminal: bool = False,
    attributes: dict[str, Any] | None = None,
) -> ApplicationState:
    clean_target = target_domain.strip().lower()
    clean_name = name.strip()
    state_id = stable_adaptive_id("app-state", clean_target, clean_name, route)
    return ApplicationState(
        state_id=state_id,
        name=clean_name,
        target_domain=clean_target,
        route=route,
        persona_role=persona_role,
        is_terminal=is_terminal,
        attributes=attributes or {},
    )


def create_workflow(
    workflow_id: str,
    name: str,
    target_domain: str,
    initial_state: ApplicationState,
) -> Workflow:
    clean_target = target_domain.strip().lower()
    wf = Workflow(
        workflow_id=workflow_id,
        name=name,
        target_domain=clean_target,
        initial_state_id=initial_state.state_id,
    )
    wf.add_node(initial_state, step_index=0)
    return wf

