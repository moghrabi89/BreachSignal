"""Authorization Matrix & Object Identity Model for BreachSignal API & Authorization Validation v1.

Phase 2 models authorization expectations, object identities, and access relationships
without executing active network probes.

Design & Safety Rules:
-----------------------
- Pure Analytical Representation: Matrices and expectations can be constructed from
  application mapping topology, OpenAPI specifications, and registered test personas
  prior to any active test.
- Trivalent Expectation Semantics: An expectation is either EXPECTED_ALLOW, EXPECTED_DENY,
  or UNKNOWN. Never assume an expectation without concrete evidence or an explicit policy rule.
- No Blind ID Enumeration: Object references are extracted strictly from known evidence
  (OpenAPI parameters/examples, discovered application endpoints, or authorized test fixtures).
- Separation of Concerns: Subject personas represent application roles/identities, NOT
  BreachSignal platform tenants.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from backend.adaptive.auth_context import (
    AuthContext,
    PersonaRole,
    create_anonymous_context,
    create_cookie_context,
)
from backend.adaptive.contracts import (
    AdaptiveContract,
    Entity,
    Observation,
    stable_adaptive_id,
    utc_now_iso,
)
from backend.collectors.base import CollectorOutcome

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class AuthorizationExpectation(StrEnum):
    EXPECTED_ALLOW = "EXPECTED_ALLOW"
    EXPECTED_DENY = "EXPECTED_DENY"
    UNKNOWN = "UNKNOWN"


class AuthorizationObservationStatus(StrEnum):
    UNOBSERVED = "UNOBSERVED"
    ALLOW_OBSERVED = "ALLOW_OBSERVED"
    DENY_OBSERVED = "DENY_OBSERVED"
    ERROR_OBSERVED = "ERROR_OBSERVED"
    REDIRECT_OBSERVED = "REDIRECT_OBSERVED"
    PARTIAL_OBSERVED = "PARTIAL_OBSERVED"


class MatrixEntryStatus(StrEnum):
    NOT_EVALUATED = "NOT_EVALUATED"
    EXPECTED_ALIGNMENT = "EXPECTED_ALIGNMENT"
    POTENTIAL_VIOLATION = "POTENTIAL_VIOLATION"
    ANOMALY = "ANOMALY"
    REQUIRES_REVIEW = "REQUIRES_REVIEW"


# ---------------------------------------------------------------------------
# Object Identity Model (Known Resource Instances)
# ---------------------------------------------------------------------------


class ObjectIdentity(AdaptiveContract):
    """Stable, non-blind representation of an application object instance."""

    id: str
    resource_type: str = Field(..., min_length=1, max_length=80)
    object_id: str = Field(..., min_length=1, max_length=120)
    target_domain: str = Field(..., min_length=1, max_length=255)
    owner_persona_id: str | None = None
    owner_role_hint: str | None = None
    canonical_uri: str = Field(default="", max_length=2000)
    discovery_source: str = Field(default="MANUAL_FIXTURE", max_length=80)
    attributes: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)


def make_object_identity_id(target_domain: str, resource_type: str, object_id: str) -> str:
    """Produce deterministic namespaced ID for an object instance."""
    return stable_adaptive_id(
        "obj-id",
        target_domain.strip().lower(),
        resource_type.strip().lower(),
        object_id.strip(),
    )


def create_object_identity(
    target_domain: str,
    resource_type: str,
    object_id: str,
    *,
    owner_persona_id: str | None = None,
    owner_role_hint: str | None = None,
    canonical_uri: str = "",
    discovery_source: str = "MANUAL_FIXTURE",
    attributes: dict[str, Any] | None = None,
) -> ObjectIdentity:
    """Create a validated ObjectIdentity instance."""
    clean_domain = target_domain.strip().lower()
    clean_type = resource_type.strip().lower()
    clean_id = object_id.strip()
    return ObjectIdentity(
        id=make_object_identity_id(clean_domain, clean_type, clean_id),
        resource_type=clean_type,
        object_id=clean_id,
        target_domain=clean_domain,
        owner_persona_id=owner_persona_id,
        owner_role_hint=owner_role_hint,
        canonical_uri=canonical_uri,
        discovery_source=discovery_source,
        attributes=attributes or {},
    )


# ---------------------------------------------------------------------------
# Subject, Resource, and Operation Models
# ---------------------------------------------------------------------------


class AuthorizationSubject(BaseModel):
    """Subject persona attempting an operation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    persona_id: str
    persona_name: str
    persona_role: PersonaRole
    role_hint: str
    is_owner: bool = False


class AuthorizationResource(BaseModel):
    """Resource being accessed (Endpoint, Route, or Object Instance)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    endpoint_path: str
    target_domain: str
    is_api: bool = True
    path_template: str = ""
    object_identity: ObjectIdentity | None = None
    required_role_hint: str | None = None


class AuthorizationOperation(BaseModel):
    """Operation performed on a resource."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    http_method: str = "GET"
    action_family: str = "READ"
    is_mutation: bool = False


class AuthorizationObservation(BaseModel):
    """Observed result from an execution (or empty prior to testing)."""

    model_config = ConfigDict(extra="forbid")

    status: AuthorizationObservationStatus = AuthorizationObservationStatus.UNOBSERVED
    http_status_code: int | None = None
    response_content_type: str = ""
    evidence_link_id: str | None = None
    observation_id: str | None = None
    observed_at: str | None = None
    notes: str = ""


# ---------------------------------------------------------------------------
# Authorization Matrix Entry & Container
# ---------------------------------------------------------------------------


class AuthorizationMatrixEntry(AdaptiveContract):
    """Structured representation of one cell in the authorization matrix."""

    id: str
    matrix_id: str
    subject: AuthorizationSubject
    resource: AuthorizationResource
    operation: AuthorizationOperation
    expectation: AuthorizationExpectation
    observation: AuthorizationObservation = Field(default_factory=AuthorizationObservation)
    status: MatrixEntryStatus = MatrixEntryStatus.NOT_EVALUATED
    rationale: str = ""
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)

    def evaluate_alignment(self) -> MatrixEntryStatus:
        """Derive the alignment status between expectation and observation."""
        obs = self.observation.status
        if obs == AuthorizationObservationStatus.UNOBSERVED:
            return MatrixEntryStatus.NOT_EVALUATED

        exp = self.expectation
        if exp == AuthorizationExpectation.UNKNOWN:
            return MatrixEntryStatus.REQUIRES_REVIEW

        if exp == AuthorizationExpectation.EXPECTED_ALLOW:
            if obs == AuthorizationObservationStatus.ALLOW_OBSERVED:
                return MatrixEntryStatus.EXPECTED_ALIGNMENT
            if obs == AuthorizationObservationStatus.DENY_OBSERVED:
                return MatrixEntryStatus.ANOMALY
            return MatrixEntryStatus.REQUIRES_REVIEW

        if exp == AuthorizationExpectation.EXPECTED_DENY:
            if obs == AuthorizationObservationStatus.DENY_OBSERVED:
                return MatrixEntryStatus.EXPECTED_ALIGNMENT
            if obs == AuthorizationObservationStatus.ALLOW_OBSERVED:
                return MatrixEntryStatus.POTENTIAL_VIOLATION
            return MatrixEntryStatus.REQUIRES_REVIEW

        return MatrixEntryStatus.REQUIRES_REVIEW


class AuthorizationMatrix(AdaptiveContract):
    """Structured container holding all authorization matrix entries for an assessment."""

    id: str
    run_id: str
    target: str
    entries: list[AuthorizationMatrixEntry] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)

    def add_entry(self, entry: AuthorizationMatrixEntry) -> None:
        self.entries.append(entry)

    def find_by_subject(self, persona_id: str) -> list[AuthorizationMatrixEntry]:
        return [e for e in self.entries if e.subject.persona_id == persona_id]

    def find_by_path(self, path: str) -> list[AuthorizationMatrixEntry]:
        clean = path.strip().lower()
        return [e for e in self.entries if e.resource.endpoint_path.lower() == clean]

    def find_by_object(self, object_id: str) -> list[AuthorizationMatrixEntry]:
        return [
            e
            for e in self.entries
            if e.resource.object_identity and e.resource.object_identity.object_id == object_id
        ]

    def get_summary(self) -> dict[str, Any]:
        """Produce an aggregated summary of matrix dimensions and statuses."""
        subjects = {e.subject.persona_name for e in self.entries}
        endpoints = {e.resource.endpoint_path for e in self.entries}
        objects = {
            e.resource.object_identity.object_id
            for e in self.entries
            if e.resource.object_identity
        }
        status_counts: dict[str, int] = {}
        for e in self.entries:
            key = e.status.value
            status_counts[key] = status_counts.get(key, 0) + 1

        expectation_counts: dict[str, int] = {}
        for e in self.entries:
            key = e.expectation.value
            expectation_counts[key] = expectation_counts.get(key, 0) + 1

        return {
            "matrix_id": self.id,
            "run_id": self.run_id,
            "target": self.target,
            "total_entries": len(self.entries),
            "subjects_count": len(subjects),
            "endpoints_count": len(endpoints),
            "objects_count": len(objects),
            "statuses": status_counts,
            "expectations": expectation_counts,
        }

    def to_evidence_observation(self, run_id: str) -> Observation:
        """Create an Evidence Graph Observation representing the matrix summary."""
        summary = self.get_summary()
        obs_id = stable_adaptive_id("auth-mat-obs", run_id, self.id)
        return Observation(
            id=obs_id,
            run_id=run_id,
            collector="AuthorizationMatrixManager",
            observation_type="AUTHORIZATION_MATRIX_COMPILED",
            natural_key=f"auth_matrix:{self.id}",
            value=summary,
            confidence=1.0,
            provenance={"system": "AuthorizationMatrixManager", "timestamp": utc_now_iso()},
        )

    def to_entity(self, run_id: str) -> Entity:
        """Create an Evidence Graph Entity representing this Authorization Matrix."""
        ent_id = stable_adaptive_id("auth-mat-entity", run_id, self.id)
        summary = self.get_summary()
        return Entity(
            id=ent_id,
            run_id=run_id,
            target=self.target,
            entity_type="AUTHORIZATION_MATRIX",
            natural_key=f"matrix:{self.id}",
            label=f"Authorization Matrix [{self.target}] ({len(self.entries)} cells)",
            attributes=summary,
            provenance={"system": "AuthorizationMatrixManager", "timestamp": utc_now_iso()},
        )


# ---------------------------------------------------------------------------
# Matrix Builder Functions
# ---------------------------------------------------------------------------


def make_matrix_entry_id(
    matrix_id: str,
    persona_id: str,
    http_method: str,
    endpoint_path: str,
    object_id: str | None = None,
) -> str:
    """Generate deterministic ID for a single matrix cell."""
    return stable_adaptive_id(
        "auth-cell",
        matrix_id,
        persona_id,
        http_method.strip().upper(),
        endpoint_path.strip().lower(),
        (object_id or "root").strip(),
    )


def resolve_authorization_expectation(
    persona: AuthContext,
    resource_path: str,
    http_method: str,
    object_identity: ObjectIdentity | None = None,
    *,
    requires_auth: bool = True,
    endpoint_role_hint: str | None = None,
) -> tuple[AuthorizationExpectation, str]:
    """Deterministically deduce authorization expectation based on evidence rules.

    Strict Invariant:
    If evidence is insufficient to prove expected allow/deny, return UNKNOWN.
    """
    # Rule 1: Anonymous Subject
    if persona.context_type == persona.context_type.ANONYMOUS:
        if requires_auth:
            return (
                AuthorizationExpectation.EXPECTED_DENY,
                "Authentication required by endpoint; anonymous access expected to be denied.",
            )
        return (
            AuthorizationExpectation.EXPECTED_ALLOW,
            "Public endpoint declared without authentication requirement.",
        )

    # Rule 2: Object-Level Authorization (BOLA/IDOR context)
    if object_identity is not None:
        # If the persona is the recorded owner of this object
        if object_identity.owner_persona_id and object_identity.owner_persona_id == persona.id:
            return (
                AuthorizationExpectation.EXPECTED_ALLOW,
                f"Persona '{persona.name}' is the recorded owner of object '{object_identity.object_id}'.",
            )

        # If persona is an administrator, elevated access is expected
        if persona.persona_role == PersonaRole.ADMINISTRATOR:
            return (
                AuthorizationExpectation.EXPECTED_ALLOW,
                f"Administrator persona '{persona.name}' expected to possess administrative access.",
            )

        # Persona is accessing another user's object
        if object_identity.owner_persona_id and object_identity.owner_persona_id != persona.id:
            return (
                AuthorizationExpectation.EXPECTED_DENY,
                f"Object '{object_identity.object_id}' belongs to a different persona; access expected to be denied.",
            )

    # Rule 3: Function-Level Authorization (BFLA / Role Boundary context)
    if endpoint_role_hint:
        clean_hint = endpoint_role_hint.strip().lower()
        persona_hint = persona.role_hint.strip().lower()

        if "admin" in clean_hint:
            if persona.persona_role == PersonaRole.ADMINISTRATOR or "admin" in persona_hint:
                return (
                    AuthorizationExpectation.EXPECTED_ALLOW,
                    "Endpoint requires admin role; persona holds administrator credentials.",
                )
            return (
                AuthorizationExpectation.EXPECTED_DENY,
                f"Endpoint requires admin role; persona '{persona.name}' has role '{persona.role_hint}'.",
            )

    # When no explicit ownership, role requirement, or OpenAPI policy is specified
    return (
        AuthorizationExpectation.UNKNOWN,
        "Insufficient explicit permission evidence to infer authorization expectation.",
    )


def build_authorization_matrix(
    run_id: str,
    target: str,
    personas: list[AuthContext],
    endpoints: list[dict[str, Any]],
    known_objects: list[ObjectIdentity] | None = None,
) -> AuthorizationMatrix:
    """Construct an AuthorizationMatrix from discovered application endpoints, personas, and known objects."""
    clean_target = target.strip().lower()
    mat_id = stable_adaptive_id("auth-mat", run_id, clean_target)
    matrix = AuthorizationMatrix(
        id=mat_id,
        run_id=run_id,
        target=clean_target,
    )

    objects_by_type: dict[str, list[ObjectIdentity]] = {}
    if known_objects:
        for obj in known_objects:
            objects_by_type.setdefault(obj.resource_type.lower(), []).append(obj)

    for ep in endpoints:
        path = str(ep.get("path") or "/")
        method = str(ep.get("method") or "GET").strip().upper()
        is_api = bool(ep.get("is_api", True))
        requires_auth = bool(ep.get("requires_auth_hint", True))
        role_hint = ep.get("role_hint") or ep.get("required_role")

        # Determine if endpoint references a parameterized resource type
        relevant_objects: list[ObjectIdentity | None] = [None]
        for rtype, objs in objects_by_type.items():
            if f"{{{rtype}" in path.lower() or f":{rtype}" in path.lower() or f"/{rtype}/" in path.lower():
                relevant_objects = list(objs)  # type: ignore[assignment]
                break

        for maybe_obj in relevant_objects:
            resolved_path = path
            if maybe_obj is not None:
                # Replace parameter placeholder if present, or format canonical URI
                resolved_path = maybe_obj.canonical_uri or path.replace(f"{{{maybe_obj.resource_type}_id}}", maybe_obj.object_id).replace(f"{{{maybe_obj.resource_type}}}", maybe_obj.object_id)

            for persona in personas:
                is_owner = bool(maybe_obj and maybe_obj.owner_persona_id == persona.id)
                expectation, rationale = resolve_authorization_expectation(
                    persona=persona,
                    resource_path=resolved_path,
                    http_method=method,
                    object_identity=maybe_obj,
                    requires_auth=requires_auth,
                    endpoint_role_hint=str(role_hint) if role_hint else None,
                )

                subj = AuthorizationSubject(
                    persona_id=persona.id,
                    persona_name=persona.name,
                    persona_role=persona.persona_role,
                    role_hint=persona.role_hint,
                    is_owner=is_owner,
                )

                res = AuthorizationResource(
                    endpoint_path=resolved_path,
                    target_domain=clean_target,
                    is_api=is_api,
                    path_template=path if maybe_obj else "",
                    object_identity=maybe_obj,
                    required_role_hint=str(role_hint) if role_hint else None,
                )

                is_mutation = method in {"POST", "PUT", "PATCH", "DELETE"}
                action_fam = "WRITE" if is_mutation else "READ"
                op = AuthorizationOperation(
                    http_method=method,
                    action_family=action_fam,
                    is_mutation=is_mutation,
                )

                entry_id = make_matrix_entry_id(
                    matrix_id=mat_id,
                    persona_id=persona.id,
                    http_method=method,
                    endpoint_path=resolved_path,
                    object_id=maybe_obj.object_id if maybe_obj else None,
                )

                entry = AuthorizationMatrixEntry(
                    id=entry_id,
                    matrix_id=mat_id,
                    subject=subj,
                    resource=res,
                    operation=op,
                    expectation=expectation,
                    rationale=rationale,
                )
                matrix.add_entry(entry)

    return matrix


async def collect_authorization_matrix(
    target: str,
    settings: Any = None,
    *,
    context: dict[str, Any] | None = None,
    **kwargs: Any,
) -> CollectorOutcome:
    """Async collector entrypoint for compiling an AuthorizationMatrix."""
    clean_target = target.strip().lower()
    ctx = context or {}
    run_id = str(ctx.get("run_id") or "run_default")
    personas: list[AuthContext] = ctx.get("personas") or ctx.get("auth_contexts") or []
    endpoints: list[dict[str, Any]] = ctx.get("endpoints") or []
    known_objects: list[ObjectIdentity] | None = ctx.get("known_objects") or ctx.get("object_identities")

    if not personas:
        personas = [
            create_anonymous_context(target_domain=clean_target),
            create_cookie_context(
                name="Standard User",
                cookie_value="test-standard-session-proof",
                target_domain=clean_target,
                persona_role=PersonaRole.STANDARD_USER,
                cookie_name="session_token",
            ),
            create_cookie_context(
                name="Admin Test Persona",
                cookie_value="test-admin-session-proof",
                target_domain=clean_target,
                persona_role=PersonaRole.ADMINISTRATOR,
                cookie_name="session_token",
            ),
        ]

    if not endpoints:
        endpoints = [
            {"path": "/portal/dashboard", "method": "GET", "requires_auth_hint": True, "role_hint": "STANDARD_USER"},
            {"path": "/portal/transfer", "method": "POST", "requires_auth_hint": True, "role_hint": "STANDARD_USER"},
            {"path": "/portal/admin", "method": "GET", "requires_auth_hint": True, "role_hint": "ADMINISTRATOR"},
        ]

    matrix = build_authorization_matrix(
        run_id=run_id,
        target=clean_target,
        personas=personas,
        endpoints=endpoints,
        known_objects=known_objects,
    )
    obs = matrix.to_evidence_observation(run_id)
    ent = matrix.to_entity(run_id)

    return CollectorOutcome(
        name="AuthorizationMatrixManager",
        layer=8,
        status="completed",
        data_origin="LIVE",
        details={
            "matrix": matrix.model_dump(),
            "summary": matrix.get_summary(),
            "observations": [obs.model_dump()],
            "entities": [ent.model_dump()],
        },
    )

