"""Strict contracts for BreachSignal CCI reference/source registry."""

from __future__ import annotations

import math
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class SourceType(StrEnum):
    DOCUMENTATION = "DOCUMENTATION"
    REPOSITORY = "REPOSITORY"
    STANDARD = "STANDARD"
    RESEARCH = "RESEARCH"
    USER_SUPPLIED = "USER_SUPPLIED"
    AUTHORIZED_ENVIRONMENT = "AUTHORIZED_ENVIRONMENT"
    OTHER = "OTHER"


class SourceAccessClass(StrEnum):
    PUBLIC_PRIMARY = "PUBLIC_PRIMARY"
    OPEN_SOURCE_LICENSED = "OPEN_SOURCE_LICENSED"
    PUBLIC_STANDARD_RESEARCH = "PUBLIC_STANDARD_RESEARCH"
    PUBLIC_SECONDARY = "PUBLIC_SECONDARY"
    USER_SUPPLIED_LICENSED = "USER_SUPPLIED_LICENSED"
    AUTHORIZED_OBSERVED_ENV = "AUTHORIZED_OBSERVED_ENV"
    RESTRICTED_PROHIBITED = "RESTRICTED_PROHIBITED"


class SourcePolicyDecision(StrEnum):
    ALLOW = "ALLOW"
    ALLOW_WITH_RESTRICTIONS = "ALLOW_WITH_RESTRICTIONS"
    BLOCK = "BLOCK"


class SourceHealthState(StrEnum):
    UNKNOWN = "UNKNOWN"
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    UNAVAILABLE = "UNAVAILABLE"
    BLOCKED = "BLOCKED"


class SourceFreshnessState(StrEnum):
    UNKNOWN = "UNKNOWN"
    CURRENT = "CURRENT"
    STALE = "STALE"
    EXPIRED = "EXPIRED"


class ReferenceSourceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=200)
    source_type: SourceType
    access_class: SourceAccessClass
    canonical_reference: str = Field(min_length=5, max_length=2048)
    license_identifier: str = Field(default="", max_length=200)
    provenance: str = Field(min_length=3, max_length=2000)
    notes: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def validate_license_requirements(self) -> ReferenceSourceCreate:
        if self.access_class in {
            SourceAccessClass.OPEN_SOURCE_LICENSED,
            SourceAccessClass.USER_SUPPLIED_LICENSED,
        } and not self.license_identifier:
            raise ValueError(
                "license_identifier is required for licensed open-source or user-supplied sources"
            )
        return self


class ReferenceSource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    natural_key: str
    name: str
    source_type: SourceType
    access_class: SourceAccessClass
    canonical_reference: str
    license_identifier: str
    provenance: str
    health_state: SourceHealthState
    freshness_state: SourceFreshnessState
    policy_decision: SourcePolicyDecision
    policy_reason: str
    last_successful_read_at: datetime | None = None
    last_checked_at: datetime | None = None
    fresh_until: datetime | None = None
    notes: str
    created_by: str
    created_at: datetime
    updated_at: datetime


class ReferenceSourcePage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ReferenceSource]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CciSourceSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_sources: int = Field(ge=0)
    by_access_class: dict[str, int]
    by_health_state: dict[str, int]
    by_freshness_state: dict[str, int]
    by_policy_decision: dict[str, int]
    schema_version: int = Field(ge=1)



class CapabilityCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    canonical_name: str = Field(min_length=2, max_length=200)
    version: str = Field(
        default="1.0",
        min_length=1,
        max_length=64,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._+\-]*$",
    )
    behavior_scope: str = Field(min_length=3, max_length=1000)
    parent_id: str = Field(min_length=6, max_length=64)
    ovp_class_id: str = Field(pattern=r"^OVP-(0[1-9]|1[0-7])$")
    aliases: list[str] = Field(default_factory=list, max_length=25)
    description: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def validate_alias_inputs(self) -> CapabilityCreate:
        if any(not alias.strip() for alias in self.aliases):
            raise ValueError("aliases must not contain empty values")
        if any(len(alias) > 200 for alias in self.aliases):
            raise ValueError("aliases must not exceed 200 characters")
        return self


class CapabilityAliasCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    alias: str = Field(min_length=1, max_length=200)


class CciCapability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    natural_key: str
    canonical_name: str
    normalized_name: str
    version: str
    behavior_scope: str
    parent_id: str | None = None
    ovp_class_id: str
    immutable_ovp_root: bool
    description: str
    created_by: str
    created_at: datetime
    updated_at: datetime
    aliases: list[str]


class CapabilityPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[CciCapability]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CapabilityResolution(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    normalized_query: str
    matched_by: str = Field(pattern=r"^(CANONICAL|ALIAS)$")
    capability: CciCapability



class ClaimClassification(StrEnum):
    OBSERVED_FACT = "OBSERVED_FACT"
    DOCUMENTATION_CLAIM = "DOCUMENTATION_CLAIM"
    MARKETING_CLAIM = "MARKETING_CLAIM"
    INFERRED_BEHAVIOR = "INFERRED_BEHAVIOR"
    REPRODUCED_BEHAVIOR = "REPRODUCED_BEHAVIOR"
    CONTRADICTED = "CONTRADICTED"
    UNKNOWN_UNVERIFIED = "UNKNOWN_UNVERIFIED"


class ConfidenceBand(StrEnum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    VERY_HIGH = "VERY_HIGH"


class EvidenceContentFormat(StrEnum):
    TEXT = "TEXT"
    JSON = "JSON"


class EvidenceExtractionMethod(StrEnum):
    MANUAL_IMPORT = "MANUAL_IMPORT"
    STRUCTURED_IMPORT = "STRUCTURED_IMPORT"
    AUTHORIZED_OBSERVATION = "AUTHORIZED_OBSERVATION"
    REPRODUCED_FIXTURE = "REPRODUCED_FIXTURE"


class EvidenceSensitivity(StrEnum):
    PUBLIC = "PUBLIC"
    REDACTED = "REDACTED"
    RESTRICTED = "RESTRICTED"


class ContradictionState(StrEnum):
    NONE = "NONE"
    OPEN = "OPEN"
    RESOLVED = "RESOLVED"


class EvidenceImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    source_id: str = Field(min_length=1, max_length=64)
    capability_id: str = Field(min_length=1, max_length=64)
    statement: str = Field(min_length=3, max_length=4000)
    classification: ClaimClassification
    content: str = Field(min_length=1, max_length=32768)
    content_format: EvidenceContentFormat = EvidenceContentFormat.TEXT
    extraction_method: EvidenceExtractionMethod = EvidenceExtractionMethod.MANUAL_IMPORT
    effective_at: datetime | None = None
    supersedes_claim_id: str | None = Field(default=None, max_length=64)
    contradicts_claim_ids: list[str] = Field(default_factory=list, max_length=25)
    contradiction_rationale: str = Field(default="", max_length=2000)
    sensitivity: EvidenceSensitivity = EvidenceSensitivity.PUBLIC

    @model_validator(mode="after")
    def validate_evidence_import(self) -> EvidenceImportRequest:
        if self.effective_at is not None and self.effective_at.tzinfo is None:
            raise ValueError("effective_at must include a timezone")
        if len(set(self.contradicts_claim_ids)) != len(self.contradicts_claim_ids):
            raise ValueError("contradicts_claim_ids must be unique")
        if any(not claim_id or len(claim_id) > 64 for claim_id in self.contradicts_claim_ids):
            raise ValueError("contradicts_claim_ids entries must be 1..64 characters")
        if self.classification == ClaimClassification.CONTRADICTED and not self.contradicts_claim_ids:
            raise ValueError("CONTRADICTED evidence requires at least one contradiction target")
        if self.contradicts_claim_ids and not self.contradiction_rationale:
            raise ValueError("contradiction_rationale is required when contradiction targets exist")
        if self.supersedes_claim_id and self.supersedes_claim_id in self.contradicts_claim_ids:
            raise ValueError("a claim cannot both supersede and contradict the same prior claim")
        if self.sensitivity == EvidenceSensitivity.RESTRICTED:
            raise ValueError("RESTRICTED content is not accepted by the CCI evidence intake API")
        return self


class ContradictionResolutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    resolution_evidence_id: str = Field(min_length=1, max_length=64)
    rationale: str = Field(min_length=3, max_length=2000)


class CciClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    natural_key: str
    capability_id: str
    statement: str
    normalized_statement: str
    classification: ClaimClassification
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_band: ConfidenceBand
    freshness_state: SourceFreshnessState
    contradiction_state: ContradictionState
    supersedes_claim_id: str | None = None
    supporting_evidence_count: int = Field(ge=0)
    open_contradiction_count: int = Field(ge=0)
    created_by: str
    created_at: datetime
    updated_at: datetime


class CciEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    claim_id: str
    source_id: str
    capability_id: str
    statement: str
    classification: ClaimClassification
    source_reference: str
    source_access_class: SourceAccessClass
    source_type: SourceType
    extraction_method: EvidenceExtractionMethod
    content_format: EvidenceContentFormat
    safe_excerpt: str
    redaction_count: int = Field(ge=0)
    sensitivity: EvidenceSensitivity
    content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    provenance_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_band: ConfidenceBand
    freshness_state: SourceFreshnessState
    effective_at: datetime | None = None
    captured_at: datetime
    claim_confidence: float = Field(ge=0.0, le=1.0)
    claim_confidence_band: ConfidenceBand
    claim_freshness_state: SourceFreshnessState
    contradiction_state: ContradictionState
    supporting_evidence_count: int = Field(ge=0)
    open_contradiction_count: int = Field(ge=0)
    supersedes_claim_id: str | None = None
    created_by: str
    created_at: datetime


class CciContradiction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    claim_id: str
    contradicting_claim_id: str
    evidence_id: str
    state: ContradictionState
    rationale: str
    resolution_rationale: str = ""
    resolved_by_evidence_id: str | None = None
    created_by: str
    created_at: datetime
    resolved_by: str | None = None
    resolved_at: datetime | None = None


class EvidenceImportResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim: CciClaim
    evidence: CciEvidence
    contradictions: list[CciContradiction]


class EvidencePage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[CciEvidence]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class EvidenceGraphNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    node_type: str = Field(pattern=r"^(SOURCE|EVIDENCE|CLAIM|CAPABILITY)$")
    label: str
    state: str = ""


class EvidenceGraphEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: str
    target_id: str
    relationship: str = Field(
        pattern=r"^(PROVIDES|SUPPORTS|ABOUT|CONTRADICTS|SUPERSEDES)$"
    )


class EvidenceGraphReadModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nodes: list[EvidenceGraphNode]
    edges: list[EvidenceGraphEdge]



class ComparisonVerdict(StrEnum):
    PARITY = "PARITY"
    PARTIAL = "PARTIAL"
    GAP = "GAP"
    SUPERIOR = "SUPERIOR"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNVERIFIED = "UNVERIFIED"


class ComparisonDimension(StrEnum):
    TRIGGER = "TRIGGER"
    INPUTS = "INPUTS"
    STATE_MEMORY = "STATE_MEMORY"
    DECISION_LOGIC = "DECISION_LOGIC"
    EXECUTION_MECHANISM = "EXECUTION_MECHANISM"
    EVIDENCE_OUTPUT = "EVIDENCE_OUTPUT"
    SAFETY_GOVERNANCE = "SAFETY_GOVERNANCE"
    STOP_CONDITION = "STOP_CONDITION"
    RETEST_BEHAVIOR = "RETEST_BEHAVIOR"
    OPERATOR_VISIBILITY = "OPERATOR_VISIBILITY"
    PERFORMANCE_RESOURCES = "PERFORMANCE_RESOURCES"


class DimensionComparisonState(StrEnum):
    EQUIVALENT = "EQUIVALENT"
    PARTIAL = "PARTIAL"
    ABSENT_VERIFIED = "ABSENT_VERIFIED"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    BREACHSIGNAL_SUPERIOR = "BREACHSIGNAL_SUPERIOR"


class MappingDimensionInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    dimension: ComparisonDimension
    state: DimensionComparisonState
    material: bool = True
    reference_evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    breachsignal_evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    contradicting_evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    explanation: str = Field(min_length=3, max_length=2000)

    @model_validator(mode="after")
    def validate_evidence_ids(self) -> MappingDimensionInput:
        groups = (
            self.reference_evidence_ids,
            self.breachsignal_evidence_ids,
            self.contradicting_evidence_ids,
        )
        for values in groups:
            if len(values) != len(set(values)):
                raise ValueError("evidence ID lists must not contain duplicates")
            if any(not value or len(value) > 64 for value in values):
                raise ValueError("evidence IDs must be 1..64 characters")
        support = set(self.reference_evidence_ids) | set(self.breachsignal_evidence_ids)
        if support & set(self.contradicting_evidence_ids):
            raise ValueError("supporting and contradicting evidence IDs must be disjoint")
        return self


class CapabilityMappingCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reference_capability_id: str = Field(min_length=1, max_length=64)
    breachsignal_capability_ids: list[str] = Field(min_length=1, max_length=8)
    dimensions: list[MappingDimensionInput] = Field(min_length=1, max_length=11)
    benchmark_run_ids: list[str] = Field(default_factory=list, max_length=20)
    supersedes_mapping_id: str | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def validate_mapping_shape(self) -> CapabilityMappingCreate:
        if len(self.breachsignal_capability_ids) != len(set(self.breachsignal_capability_ids)):
            raise ValueError("breachsignal_capability_ids must be unique")
        if any(not value or len(value) > 64 for value in self.breachsignal_capability_ids):
            raise ValueError("breachsignal capability IDs must be 1..64 characters")
        dimensions = [item.dimension for item in self.dimensions]
        if len(dimensions) != len(set(dimensions)):
            raise ValueError("comparison dimensions must be unique")
        if len(self.benchmark_run_ids) != len(set(self.benchmark_run_ids)):
            raise ValueError("benchmark_run_ids must be unique")
        if any(not value or len(value) > 64 for value in self.benchmark_run_ids):
            raise ValueError("benchmark run IDs must be 1..64 characters")
        return self


class MappingCapabilityRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    canonical_name: str
    ovp_class_id: str


class MappingDimensionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dimension: ComparisonDimension
    state: DimensionComparisonState
    material: bool
    reference_evidence_ids: list[str]
    breachsignal_evidence_ids: list[str]
    contradicting_evidence_ids: list[str]
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_band: ConfidenceBand
    freshness_state: SourceFreshnessState
    material_contradiction_open: bool
    explanation: str


class MappingEnrichmentAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=80)
    priority: int = Field(ge=0, le=100)
    action: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=3, max_length=1000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=50)
    execution_authorized: bool = False
    policy_class: str = "ANALYSIS_ONLY"


class CapabilityMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    natural_key: str
    reference_capability: MappingCapabilityRef
    breachsignal_capabilities: list[MappingCapabilityRef]
    verdict: ComparisonVerdict
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_band: ConfidenceBand
    freshness_state: SourceFreshnessState
    material_contradiction_open: bool
    supporting_evidence_ids: list[str]
    contradicting_evidence_ids: list[str]
    benchmark_ids: list[str]
    dimensions: list[MappingDimensionResult]
    dimension_explanation: str
    enrichment_plan: list[MappingEnrichmentAction]
    supersedes_mapping_id: str | None = None
    created_by: str
    created_at: datetime


class CapabilityMappingPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[CapabilityMapping]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CapabilityMappingSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_mappings: int = Field(ge=0)
    active_mappings: int = Field(ge=0)
    by_verdict: dict[str, int]
    schema_version: int = Field(ge=1)

class BenchmarkDirection(StrEnum):
    HIGHER_IS_BETTER = "HIGHER_IS_BETTER"
    LOWER_IS_BETTER = "LOWER_IS_BETTER"


class BenchmarkOutcome(StrEnum):
    REFERENCE_SUPERIOR = "REFERENCE_SUPERIOR"
    EQUIVALENT = "EQUIVALENT"
    BREACHSIGNAL_SUPERIOR = "BREACHSIGNAL_SUPERIOR"


class BenchmarkRunStatus(StrEnum):
    COMPLETED = "COMPLETED"
    EXPECTATION_MISMATCH = "EXPECTATION_MISMATCH"


class BenchmarkFixture(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    fixture_id: str = Field(
        min_length=3, max_length=80,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$",
    )
    fixture_version: int = Field(ge=1, le=1_000_000)
    reference_samples: list[float] = Field(min_length=1, max_length=64)
    breachsignal_samples: list[float] = Field(min_length=1, max_length=64)
    unit: str = Field(default="", max_length=64)

    @model_validator(mode="after")
    def validate_fixture(self) -> BenchmarkFixture:
        if len(self.reference_samples) != len(self.breachsignal_samples):
            raise ValueError(
                "reference_samples and breachsignal_samples must have equal length"
            )
        values = self.reference_samples + self.breachsignal_samples
        if any(not math.isfinite(float(value)) for value in values):
            raise ValueError("benchmark samples must be finite")
        if any(abs(float(value)) > 1_000_000_000_000.0 for value in values):
            raise ValueError("benchmark samples exceed the bounded numeric range")
        return self


class BenchmarkDefinitionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=3, max_length=200)
    reference_capability_id: str = Field(min_length=1, max_length=64)
    breachsignal_capability_id: str = Field(min_length=1, max_length=64)
    dimension: ComparisonDimension
    direction: BenchmarkDirection
    tolerance: float = Field(default=0.0, ge=0.0, le=1_000_000_000.0)
    expected_outcome: BenchmarkOutcome
    fixture: BenchmarkFixture
    scope_note: str = Field(min_length=3, max_length=1000)


class BenchmarkDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    natural_key: str
    name: str
    reference_capability_id: str
    breachsignal_capability_id: str
    dimension: ComparisonDimension
    direction: BenchmarkDirection
    tolerance: float = Field(ge=0.0)
    expected_outcome: BenchmarkOutcome
    fixture_id: str
    fixture_version: int = Field(ge=1)
    fixture_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    sample_count: int = Field(ge=1)
    unit: str
    config_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    scope_note: str
    created_by: str
    created_at: datetime


class BenchmarkDefinitionPage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[BenchmarkDefinition]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class BenchmarkRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    idempotency_key: str = Field(
        min_length=8, max_length=120,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    )


class BenchmarkResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    outcome: BenchmarkOutcome
    reference_value: float
    breachsignal_value: float
    delta: float
    tolerance: float = Field(ge=0.0)
    expected_outcome: BenchmarkOutcome
    expected_outcome_match: bool
    result_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class BenchmarkRun(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    benchmark_id: str
    idempotency_key: str
    status: BenchmarkRunStatus
    config_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    result_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    reproduced_against_run_id: str | None = None
    reproducible: bool
    result: BenchmarkResult
    created_by: str
    created_at: datetime
    completed_at: datetime


class BenchmarkRunPage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[BenchmarkRun]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class BenchmarkSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    total_definitions: int = Field(ge=0)
    total_runs: int = Field(ge=0)
    reproducible_runs: int = Field(ge=0)
    expectation_mismatches: int = Field(ge=0)
    by_outcome: dict[str, int]
    schema_version: int = Field(ge=1)

class ScoreState(StrEnum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    BLOCKED_UNVERIFIED = "BLOCKED_UNVERIFIED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ScoreDimensionStatus(StrEnum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ScoreRegressionState(StrEnum):
    BASELINE = "BASELINE"
    UNCHANGED = "UNCHANGED"
    IMPROVED = "IMPROVED"
    REGRESSED = "REGRESSED"
    MIXED = "MIXED"
    INCOMPARABLE = "INCOMPARABLE"


class ComparativeScoreRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    mapping_id: str = Field(min_length=1, max_length=64)


class ScoreDimensionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dimension: ComparisonDimension
    mapping_state: DimensionComparisonState
    status: ScoreDimensionStatus
    critical: bool
    weight: float = Field(gt=0.0, le=100.0)
    score: float | None = Field(default=None, ge=0.0, le=100.0)
    weighted_contribution: float | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    freshness_state: SourceFreshnessState
    material_contradiction_open: bool
    evidence_ids: list[str]
    benchmark_run_ids: list[str]
    explanation: str


class ScoreSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    score_id: str
    subject_key: str
    sequence_no: int = Field(ge=1)
    previous_snapshot_id: str | None = None
    regression_state: ScoreRegressionState
    changed_dimensions: list[ComparisonDimension]
    aggregate_score: float | None = Field(default=None, ge=0.0, le=100.0)
    coverage_ratio: float = Field(ge=0.0, le=1.0)
    score_state: ScoreState
    created_at: datetime


class ComparativeScore(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    natural_key: str
    mapping_id: str
    subject_key: str
    profile_version: str
    score_state: ScoreState
    aggregate_score: float | None = Field(default=None, ge=0.0, le=100.0)
    coverage_ratio: float = Field(ge=0.0, le=1.0)
    critical_blockers: list[ComparisonDimension]
    dimensions: list[ScoreDimensionResult]
    score_explanation: str
    snapshot: ScoreSnapshot
    created_by: str
    created_at: datetime


class ComparativeScorePage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ComparativeScore]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class ComparativeScoreSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_scores: int = Field(ge=0)
    blocked_critical_scores: int = Field(ge=0)
    by_state: dict[str, int]
    by_regression: dict[str, int]
    profile_version: str
    schema_version: int = Field(ge=1)

class MaterialDeltaType(StrEnum):
    SOURCE_HEALTH = "SOURCE_HEALTH"
    SOURCE_FRESHNESS = "SOURCE_FRESHNESS"
    EVIDENCE_FRESHNESS = "EVIDENCE_FRESHNESS"
    MAPPING_CHANGE = "MAPPING_CHANGE"
    SCORE_CHANGE = "SCORE_CHANGE"
    SATURATION = "SATURATION"


class FreshnessSaturationState(StrEnum):
    ACTIVE = "ACTIVE"
    SATURATED = "SATURATED"


class SourceHealthObservationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    health_state: SourceHealthState
    successful_read: bool = False

    @model_validator(mode="after")
    def validate_observation(self) -> SourceHealthObservationRequest:
        if self.health_state in {
            SourceHealthState.UNKNOWN,
            SourceHealthState.BLOCKED,
        }:
            raise ValueError(
                "health_state observation must be HEALTHY, DEGRADED, or UNAVAILABLE"
            )
        if self.health_state == SourceHealthState.HEALTHY and not self.successful_read:
            raise ValueError("HEALTHY observation requires successful_read=true")
        if self.health_state == SourceHealthState.UNAVAILABLE and self.successful_read:
            raise ValueError("UNAVAILABLE observation cannot be a successful read")
        return self


class MaterialDelta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    natural_key: str
    delta_type: MaterialDeltaType
    material: bool
    source_id: str | None = None
    evidence_id: str | None = None
    mapping_id: str | None = None
    score_id: str | None = None
    snapshot_id: str | None = None
    before_state: dict[str, object]
    after_state: dict[str, object]
    reason: str
    revalidation_rule_id: str | None = None
    revalidation_due_at: datetime | None = None
    saturation_state: FreshnessSaturationState
    created_by: str
    created_at: datetime


class MaterialDeltaPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[MaterialDelta]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class MaterialDeltaSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_deltas: int = Field(ge=0)
    material_deltas: int = Field(ge=0)
    scheduled_revalidations: int = Field(ge=0)
    saturation_markers: int = Field(ge=0)
    by_type: dict[str, int]
    schema_version: int = Field(ge=1)


class SourceHealthObservationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: ReferenceSource
    material_change: bool
    delta: MaterialDelta | None = None


class FreshnessSweepResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    swept_at: datetime
    source_updates: int = Field(ge=0)
    evidence_updates: int = Field(ge=0)
    claim_updates: int = Field(ge=0)
    created_material_deltas: int = Field(ge=0)
    deduplicated_deltas: int = Field(ge=0)
    scheduled_revalidations: int = Field(ge=0)
    no_yield_pivots: int = Field(ge=0, le=3)
    saturation_state: FreshnessSaturationState
    deltas: list[MaterialDelta]
    schema_version: int = Field(ge=1)




class RoadmapPolicyState(StrEnum):
    PASS = "PASS"
    BLOCKED = "BLOCKED"


class RoadmapReproducibilityState(StrEnum):
    REPRODUCED_BENCHMARK = "REPRODUCED_BENCHMARK"
    REPRODUCED_EVIDENCE = "REPRODUCED_EVIDENCE"
    SINGLE_RUN = "SINGLE_RUN"
    NOT_TESTED = "NOT_TESTED"


class RoadmapCandidateStatus(StrEnum):
    PENDING_REVIEW = "PENDING_REVIEW"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    APPROVED_FOR_ROADMAP = "APPROVED_FOR_ROADMAP"
    REJECTED = "REJECTED"
    DEFERRED = "DEFERRED"
    CLOSED_STALE = "CLOSED_STALE"


class CandidateDecisionType(StrEnum):
    APPROVE_ROADMAP = "APPROVE_ROADMAP"
    REJECT = "REJECT"
    DEFER = "DEFER"
    CLOSE_STALE = "CLOSE_STALE"


class RoadmapGenerationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    mapping_id: str | None = Field(default=None, max_length=64)
    limit: int = Field(default=100, ge=1, le=100)


class RoadmapCandidateDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    decision: CandidateDecisionType
    rationale: str = Field(min_length=3, max_length=2000)


class RoadmapCandidateDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    candidate_id: str
    sequence_no: int = Field(ge=1)
    decision: CandidateDecisionType
    resulting_status: RoadmapCandidateStatus
    rationale: str
    implementation_authorized: bool = False
    decided_by: str
    decided_at: datetime


class RoadmapCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    natural_key: str
    subject_key: str
    reference_capability_id: str
    breachsignal_capability_ids: list[str]
    mapping_id: str
    score_id: str | None = None
    material_delta_ids: list[str]
    evidence_ids: list[str]
    benchmark_run_ids: list[str]
    verdict: ComparisonVerdict
    impact_score: float = Field(ge=0.0, le=100.0)
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_band: ConfidenceBand
    reproducibility_state: RoadmapReproducibilityState
    estimated_cost_score: float = Field(ge=0.0, le=100.0)
    risk_score: float = Field(ge=0.0, le=100.0)
    priority_score: float = Field(ge=0.0, le=100.0)
    policy_state: RoadmapPolicyState
    policy_reasons: list[str]
    planner_rule_id: str
    planner_trace: dict[str, object]
    status: RoadmapCandidateStatus
    implementation_authorized: bool = False
    created_by: str
    created_at: datetime
    updated_at: datetime
    decisions: list[RoadmapCandidateDecision] = Field(default_factory=list)


class RoadmapCandidatePage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[RoadmapCandidate]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class RoadmapCandidateSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_candidates: int = Field(ge=0)
    approved_for_roadmap: int = Field(ge=0)
    policy_blocked: int = Field(ge=0)
    implementation_authorized_count: int = Field(ge=0)
    by_status: dict[str, int]
    by_policy_state: dict[str, int]
    schema_version: int = Field(ge=1)


class RoadmapGenerationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated: int = Field(ge=0)
    deduplicated: int = Field(ge=0)
    stale_closed: int = Field(ge=0)
    candidates: list[RoadmapCandidate]
    schema_version: int = Field(ge=1)


class RoadmapDecisionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate: RoadmapCandidate
    decision: RoadmapCandidateDecision
