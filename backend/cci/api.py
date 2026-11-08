"""Authenticated FastAPI surface for CCI Phase 1 source registry."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend.auth import ROLE_ADMIN, audit_actor, require_role
from backend.cci.benchmarks import (
    BenchmarkConflictError,
    BenchmarkPolicyError,
    BenchmarkReferenceError,
    BenchmarkRegistryService,
)
from backend.cci.contracts import (
    BenchmarkDefinition,
    BenchmarkDefinitionCreate,
    BenchmarkDefinitionPage,
    BenchmarkRun,
    BenchmarkRunPage,
    BenchmarkRunRequest,
    BenchmarkSummary,
    CapabilityAliasCreate,
    CapabilityCreate,
    CapabilityMapping,
    CapabilityMappingCreate,
    CapabilityMappingPage,
    CapabilityMappingSummary,
    CapabilityPage,
    CapabilityResolution,
    CciCapability,
    CciClaim,
    CciContradiction,
    CciEvidence,
    CciSourceSummary,
    ClaimClassification,
    ComparativeScore,
    ComparativeScorePage,
    ComparativeScoreRequest,
    ComparativeScoreSummary,
    ComparisonDimension,
    ComparisonVerdict,
    ContradictionResolutionRequest,
    EvidenceGraphReadModel,
    EvidenceImportRequest,
    EvidenceImportResult,
    EvidencePage,
    FreshnessSweepResult,
    MaterialDeltaPage,
    MaterialDeltaSummary,
    ReferenceSource,
    ReferenceSourceCreate,
    ReferenceSourcePage,
    RoadmapCandidate,
    RoadmapCandidateDecisionRequest,
    RoadmapCandidatePage,
    RoadmapCandidateStatus,
    RoadmapCandidateSummary,
    RoadmapDecisionResult,
    RoadmapGenerationRequest,
    RoadmapGenerationResult,
    RoadmapPolicyState,
    ScoreState,
    SourceAccessClass,
    SourceFreshnessState,
    SourceHealthObservationRequest,
    SourceHealthObservationResult,
    SourceHealthState,
    SourcePolicyDecision,
)
from backend.cci.evidence import (
    EvidenceConflictError,
    EvidenceIntakeService,
    EvidencePolicyError,
    EvidenceReferenceError,
    EvidenceResolutionError,
)
from backend.cci.freshness import FreshnessDeltaService, FreshnessReferenceError
from backend.cci.mapper import (
    CapabilityMappingService,
    MappingConflictError,
    MappingPolicyError,
    MappingReferenceError,
)
from backend.cci.ontology import (
    CapabilityConflictError,
    CapabilityNotFoundError,
    CapabilityOntologyService,
    CapabilityParentError,
)
from backend.cci.registry import (
    SourceConflictError,
    SourcePolicyBlockedError,
    SourceRegistryService,
)
from backend.cci.roadmap import (
    RoadmapCandidateService,
    RoadmapConflictError,
    RoadmapPolicyError,
    RoadmapReferenceError,
)
from backend.cci.scoring import (
    ComparativeScoringService,
    ScoreConflictError,
    ScoreReferenceError,
)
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


    evidence_service = EvidenceIntakeService(db)

    @router.get("/evidence", response_model=EvidencePage)
    async def list_cci_evidence(
        source_id: str | None = Query(default=None, max_length=64),
        capability_id: str | None = Query(default=None, max_length=64),
        classification: ClaimClassification | None = Query(default=None),
        freshness_state: SourceFreshnessState | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> EvidencePage:
        return evidence_service.list_evidence(
            source_id=source_id,
            capability_id=capability_id,
            classification=classification,
            freshness_state=freshness_state,
            limit=limit,
            offset=offset,
        )

    @router.post(
        "/evidence",
        response_model=EvidenceImportResult,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def import_cci_evidence(payload: EvidenceImportRequest) -> EvidenceImportResult:
        actor = audit_actor()
        try:
            result = evidence_service.import_evidence(payload, actor=actor)
        except EvidenceReferenceError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except EvidenceConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except EvidencePolicyError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_EVIDENCE_IMPORTED",
            target_id=result.evidence.id,
            action_details=(
                f"claim_id={result.claim.id}; "
                f"classification={result.claim.classification.value}; "
                f"confidence={result.evidence.confidence:.4f}; "
                f"freshness={result.evidence.freshness_state.value}; "
                f"redactions={result.evidence.redaction_count}"
            ),
            analyst_id=actor,
        )
        return result

    @router.get("/evidence/graph", response_model=EvidenceGraphReadModel)
    async def cci_evidence_graph(
        capability_id: str | None = Query(default=None, max_length=64),
        source_id: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=200, ge=1, le=200),
    ) -> EvidenceGraphReadModel:
        return evidence_service.graph(
            capability_id=capability_id,
            source_id=source_id,
            limit=limit,
        )

    @router.get("/evidence/{evidence_id}", response_model=CciEvidence)
    async def get_cci_evidence(evidence_id: str) -> CciEvidence:
        evidence = evidence_service.get_evidence(evidence_id)
        if evidence is None:
            raise HTTPException(status_code=404, detail="CCI evidence not found")
        return evidence

    @router.get("/claims/{claim_id}", response_model=CciClaim)
    async def get_cci_claim(claim_id: str) -> CciClaim:
        claim = evidence_service.get_claim(claim_id)
        if claim is None:
            raise HTTPException(status_code=404, detail="CCI claim not found")
        return claim

    @router.post(
        "/contradictions/{contradiction_id}/resolve",
        response_model=CciContradiction,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def resolve_cci_contradiction(
        contradiction_id: str,
        payload: ContradictionResolutionRequest,
    ) -> CciContradiction:
        actor = audit_actor()
        try:
            contradiction = evidence_service.resolve_contradiction(
                contradiction_id,
                payload,
                actor=actor,
            )
        except EvidenceReferenceError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except EvidenceResolutionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_CONTRADICTION_RESOLVED",
            target_id=contradiction.id,
            action_details=(
                f"claim_id={contradiction.claim_id}; "
                f"resolution_evidence_id={contradiction.resolved_by_evidence_id}"
            ),
            analyst_id=actor,
        )
        return contradiction


    mapping_service = CapabilityMappingService(db)

    @router.get("/mappings/summary", response_model=CapabilityMappingSummary)
    async def cci_mapping_summary() -> CapabilityMappingSummary:
        return mapping_service.summary()

    @router.get("/mappings", response_model=CapabilityMappingPage)
    async def list_cci_mappings(
        verdict: ComparisonVerdict | None = Query(default=None),
        reference_capability_id: str | None = Query(default=None, max_length=64),
        active_only: bool = Query(default=True),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> CapabilityMappingPage:
        return mapping_service.list(
            verdict=verdict,
            reference_capability_id=reference_capability_id,
            active_only=active_only,
            limit=limit,
            offset=offset,
        )

    @router.post(
        "/mappings",
        response_model=CapabilityMapping,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def create_cci_mapping(payload: CapabilityMappingCreate) -> CapabilityMapping:
        actor = audit_actor()
        try:
            mapping = mapping_service.create(payload, actor=actor)
        except MappingReferenceError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except MappingConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except MappingPolicyError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_CAPABILITY_MAPPING_CREATED",
            target_id=mapping.id,
            action_details=(
                f"reference={mapping.reference_capability.id}; "
                f"verdict={mapping.verdict.value}; "
                f"confidence={mapping.confidence:.4f}; "
                f"freshness={mapping.freshness_state.value}; "
                f"contradiction={int(mapping.material_contradiction_open)}"
            ),
            analyst_id=actor,
        )
        return mapping

    @router.get("/mappings/{mapping_id}", response_model=CapabilityMapping)
    async def get_cci_mapping(mapping_id: str) -> CapabilityMapping:
        mapping = mapping_service.get(mapping_id)
        if mapping is None:
            raise HTTPException(status_code=404, detail="CCI mapping not found")
        return mapping


    benchmark_service = BenchmarkRegistryService(db)

    @router.get("/benchmarks/summary", response_model=BenchmarkSummary)
    async def cci_benchmark_summary() -> BenchmarkSummary:
        return benchmark_service.summary()

    @router.get("/benchmarks/runs", response_model=BenchmarkRunPage)
    async def list_cci_benchmark_runs(
        benchmark_id: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> BenchmarkRunPage:
        return benchmark_service.list_runs(
            benchmark_id=benchmark_id, limit=limit, offset=offset
        )

    @router.get("/benchmarks/runs/{run_id}", response_model=BenchmarkRun)
    async def get_cci_benchmark_run(run_id: str) -> BenchmarkRun:
        run = benchmark_service.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="CCI benchmark run not found")
        return run

    @router.get("/benchmarks", response_model=BenchmarkDefinitionPage)
    async def list_cci_benchmarks(
        dimension: ComparisonDimension | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> BenchmarkDefinitionPage:
        return benchmark_service.list(
            dimension=dimension.value if dimension else None,
            limit=limit, offset=offset,
        )

    @router.post(
        "/benchmarks",
        response_model=BenchmarkDefinition,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def create_cci_benchmark(
        payload: BenchmarkDefinitionCreate,
    ) -> BenchmarkDefinition:
        actor = audit_actor()
        try:
            benchmark = benchmark_service.register(payload, actor=actor)
        except BenchmarkReferenceError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except BenchmarkConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except BenchmarkPolicyError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_BENCHMARK_REGISTERED",
            target_id=benchmark.id,
            action_details=(
                f"fixture={benchmark.fixture_id}@{benchmark.fixture_version}; "
                f"dimension={benchmark.dimension.value}; "
                f"expected={benchmark.expected_outcome.value}"
            ),
            analyst_id=actor,
        )
        return benchmark

    @router.get("/benchmarks/{benchmark_id}", response_model=BenchmarkDefinition)
    async def get_cci_benchmark(benchmark_id: str) -> BenchmarkDefinition:
        benchmark = benchmark_service.get(benchmark_id)
        if benchmark is None:
            raise HTTPException(status_code=404, detail="CCI benchmark not found")
        return benchmark

    @router.post(
        "/benchmarks/{benchmark_id}/runs",
        response_model=BenchmarkRun,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def run_cci_benchmark(
        benchmark_id: str,
        payload: BenchmarkRunRequest,
    ) -> BenchmarkRun:
        actor = audit_actor()
        try:
            run = benchmark_service.run(benchmark_id, payload, actor=actor)
        except BenchmarkReferenceError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except BenchmarkConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except BenchmarkPolicyError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_BENCHMARK_RUN_COMPLETED",
            target_id=run.id,
            action_details=(
                f"benchmark={run.benchmark_id}; status={run.status.value}; "
                f"outcome={run.result.outcome.value}; "
                f"reproducible={int(run.reproducible)}"
            ),
            analyst_id=actor,
        )
        return run


    scoring_service = ComparativeScoringService(db)

    @router.get("/scores/summary", response_model=ComparativeScoreSummary)
    async def cci_score_summary() -> ComparativeScoreSummary:
        return scoring_service.summary()

    @router.get("/scores", response_model=ComparativeScorePage)
    async def list_cci_scores(
        score_state: ScoreState | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> ComparativeScorePage:
        return scoring_service.list(
            score_state=score_state,
            limit=limit,
            offset=offset,
        )

    @router.post(
        "/scores",
        response_model=ComparativeScore,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def create_cci_score(
        payload: ComparativeScoreRequest,
    ) -> ComparativeScore:
        actor = audit_actor()
        try:
            score = scoring_service.create(payload, actor=actor)
        except ScoreReferenceError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ScoreConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_COMPARATIVE_SCORE_CREATED",
            target_id=score.id,
            action_details=(
                f"mapping={score.mapping_id}; state={score.score_state.value}; "
                f"coverage={score.coverage_ratio:.4f}; "
                f"aggregate={score.aggregate_score}; "
                f"regression={score.snapshot.regression_state.value}"
            ),
            analyst_id=actor,
        )
        return score

    @router.get("/scores/{score_id}", response_model=ComparativeScore)
    async def get_cci_score(score_id: str) -> ComparativeScore:
        score = scoring_service.get(score_id)
        if score is None:
            raise HTTPException(status_code=404, detail="CCI score not found")
        return score


    freshness_service = FreshnessDeltaService(db)

    @router.get("/deltas/summary", response_model=MaterialDeltaSummary)
    async def cci_delta_summary() -> MaterialDeltaSummary:
        return freshness_service.summary()

    @router.get("/deltas", response_model=MaterialDeltaPage)
    async def list_cci_deltas(
        material_only: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> MaterialDeltaPage:
        return freshness_service.list(
            material_only=material_only,
            limit=limit,
            offset=offset,
        )

    @router.post(
        "/freshness/sources/{source_id}/observe",
        response_model=SourceHealthObservationResult,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def observe_cci_source_health(
        source_id: str,
        payload: SourceHealthObservationRequest,
    ) -> SourceHealthObservationResult:
        actor = audit_actor()
        try:
            result = freshness_service.observe_source(
                source_id,
                payload,
                actor=actor,
            )
        except FreshnessReferenceError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_SOURCE_HEALTH_OBSERVED",
            target_id=source_id,
            action_details=(
                f"health={result.source.health_state.value}; "
                f"freshness={result.source.freshness_state.value}; "
                f"material_change={int(result.material_change)}"
            ),
            analyst_id=actor,
        )
        return result

    @router.post(
        "/freshness/sweep",
        response_model=FreshnessSweepResult,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def run_cci_freshness_sweep() -> FreshnessSweepResult:
        actor = audit_actor()
        result = freshness_service.sweep(actor=actor)
        db.add_audit_log(
            event_type="CCI_FRESHNESS_SWEEP_COMPLETED",
            target_id="cci-phase7-freshness",
            action_details=(
                f"source_updates={result.source_updates}; "
                f"evidence_updates={result.evidence_updates}; "
                f"material_deltas={result.created_material_deltas}; "
                f"saturation={result.saturation_state.value}"
            ),
            analyst_id=actor,
        )
        return result


    roadmap_service = RoadmapCandidateService(db)

    @router.get("/roadmap-candidates/summary", response_model=RoadmapCandidateSummary)
    async def cci_roadmap_summary() -> RoadmapCandidateSummary:
        return roadmap_service.summary()

    @router.get("/roadmap-candidates", response_model=RoadmapCandidatePage)
    async def list_cci_roadmap_candidates(
        candidate_status: RoadmapCandidateStatus | None = Query(
            default=None, alias="status"
        ),
        policy_state: RoadmapPolicyState | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> RoadmapCandidatePage:
        return roadmap_service.list(
            status=candidate_status,
            policy_state=policy_state,
            limit=limit,
            offset=offset,
        )

    @router.get("/roadmap-candidates/{candidate_id}", response_model=RoadmapCandidate)
    async def get_cci_roadmap_candidate(candidate_id: str) -> RoadmapCandidate:
        candidate = roadmap_service.get(candidate_id)
        if candidate is None:
            raise HTTPException(status_code=404, detail="CCI roadmap candidate not found")
        return candidate

    @router.post(
        "/roadmap-candidates/generate",
        response_model=RoadmapGenerationResult,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def generate_cci_roadmap_candidates(
        payload: RoadmapGenerationRequest,
    ) -> RoadmapGenerationResult:
        actor = audit_actor()
        try:
            result = roadmap_service.generate(payload, actor=actor)
        except RoadmapReferenceError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RoadmapPolicyError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_ROADMAP_GENERATION_COMPLETED",
            target_id="cci-phase8-roadmap",
            action_details=(
                f"generated={result.generated}; deduplicated={result.deduplicated}; "
                f"stale_closed={result.stale_closed}; implementation_authorized=0"
            ),
            analyst_id=actor,
        )
        return result

    @router.post(
        "/roadmap-candidates/{candidate_id}/decision",
        response_model=RoadmapDecisionResult,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def decide_cci_roadmap_candidate(
        candidate_id: str,
        payload: RoadmapCandidateDecisionRequest,
    ) -> RoadmapDecisionResult:
        actor = audit_actor()
        try:
            result = roadmap_service.decide(candidate_id, payload, actor=actor)
        except RoadmapReferenceError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RoadmapConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except RoadmapPolicyError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        db.add_audit_log(
            event_type="CCI_ROADMAP_CANDIDATE_DECISION",
            target_id=candidate_id,
            action_details=(
                f"decision={result.decision.decision.value}; "
                f"status={result.candidate.status.value}; "
                "implementation_authorized=0"
            ),
            analyst_id=actor,
        )
        return result

    return router
