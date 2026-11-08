"""Authenticated FastAPI surface for CCI Phase 1 source registry."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.auth import ROLE_ADMIN, audit_actor, require_role
from backend.cci.contracts import (
    CapabilityAliasCreate,
    CapabilityCreate,
    CapabilityPage,
    CapabilityResolution,
    CciCapability,
    CciSourceSummary,
    ReferenceSource,
    ReferenceSourceCreate,
    ReferenceSourcePage,
    SourceAccessClass,
    SourceFreshnessState,
    SourceHealthState,
    SourcePolicyDecision,
)
from backend.cci.ontology import (
    CapabilityConflictError,
    CapabilityNotFoundError,
    CapabilityOntologyService,
    CapabilityParentError,
)
from backend.cci.registry import SourceConflictError, SourcePolicyBlockedError, SourceRegistryService
from backend.database import Database


def build_cci_router(db: Database) -> APIRouter:
    router = APIRouter(prefix="/cci", tags=["cci"])
    registry = SourceRegistryService(db)

    @router.get("/summary", response_model=CciSourceSummary)
    async def cci_summary() -> CciSourceSummary:
        return registry.summary()

    @router.get("/sources", response_model=ReferenceSourcePage)
    async def list_cci_sources(
        access_class: SourceAccessClass | None = Query(default=None),
        health_state: SourceHealthState | None = Query(default=None),
        freshness_state: SourceFreshnessState | None = Query(default=None),
        policy_decision: SourcePolicyDecision | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> ReferenceSourcePage:
        return registry.list_sources(
            access_class=access_class,
            health_state=health_state,
            freshness_state=freshness_state,
            policy_decision=policy_decision,
            limit=limit,
            offset=offset,
        )

    @router.post(
        "/sources",
        response_model=ReferenceSource,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def create_cci_source(payload: ReferenceSourceCreate) -> ReferenceSource:
        actor = audit_actor()
        try:
            source = registry.register_source(payload, actor=actor)
        except SourceConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except SourcePolicyBlockedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        db.add_audit_log(
            event_type="CCI_SOURCE_REGISTERED",
            target_id=source.id,
            action_details=(
                f"access_class={source.access_class.value}; "
                f"policy={source.policy_decision.value}; "
                f"health={source.health_state.value}; freshness={source.freshness_state.value}"
            ),
            analyst_id=actor,
        )
        return source

    @router.get("/sources/{source_id}", response_model=ReferenceSource)
    async def get_cci_source(source_id: str) -> ReferenceSource:
        source = registry.get_source(source_id)
        if source is None:
            raise HTTPException(status_code=404, detail="CCI source not found")
        return source


    ontology = CapabilityOntologyService(db)

    @router.get("/capabilities", response_model=CapabilityPage)
    async def list_cci_capabilities(
        ovp_class_id: str | None = Query(
            default=None,
            pattern=r"^OVP-(0[1-9]|1[0-7])$",
        ),
        parent_id: str | None = Query(default=None, max_length=64),
        roots_only: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> CapabilityPage:
        return ontology.list(
            ovp_class_id=ovp_class_id,
            parent_id=parent_id,
            roots_only=roots_only,
            limit=limit,
            offset=offset,
        )

    @router.get("/capabilities/resolve", response_model=CapabilityResolution)
    async def resolve_cci_capability(
        label: str = Query(min_length=1, max_length=200),
    ) -> CapabilityResolution:
        try:
            resolution = ontology.resolve(label)
        except CapabilityConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if resolution is None:
            raise HTTPException(status_code=404, detail="CCI capability not found")
        return resolution

    @router.post(
        "/capabilities",
        response_model=CciCapability,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def create_cci_capability(payload: CapabilityCreate) -> CciCapability:
        actor = audit_actor()
        try:
            capability = ontology.create(payload, actor=actor)
        except CapabilityParentError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except CapabilityConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_CAPABILITY_REGISTERED",
            target_id=capability.id,
            action_details=(
                f"ovp_class_id={capability.ovp_class_id}; "
                f"parent_id={capability.parent_id}; version={capability.version}"
            ),
            analyst_id=actor,
        )
        return capability

    @router.post(
        "/capabilities/{capability_id}/aliases",
        response_model=CciCapability,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def add_cci_capability_alias(
        capability_id: str,
        payload: CapabilityAliasCreate,
    ) -> CciCapability:
        actor = audit_actor()
        try:
            capability = ontology.add_alias(capability_id, payload, actor=actor)
        except CapabilityNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except CapabilityConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_CAPABILITY_ALIAS_REGISTERED",
            target_id=capability.id,
            action_details=f"alias={payload.alias}",
            analyst_id=actor,
        )
        return capability

    @router.get("/capabilities/{capability_id}", response_model=CciCapability)
    async def get_cci_capability(capability_id: str) -> CciCapability:
        capability = ontology.get(capability_id)
        if capability is None:
            raise HTTPException(status_code=404, detail="CCI capability not found")
        return capability

    return router
