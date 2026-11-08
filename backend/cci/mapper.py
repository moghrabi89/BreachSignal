"""CCI Phase 4 deterministic capability mapping and gap analysis."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

from backend.adaptive.planner import RuleRegistry
from backend.cci.benchmarks import BenchmarkRegistryService
from backend.cci.contracts import (
    BenchmarkOutcome,
    BenchmarkRunStatus,
    CapabilityMapping,
    CapabilityMappingCreate,
    CapabilityMappingPage,
    CapabilityMappingSummary,
    ComparisonVerdict,
    ConfidenceBand,
    DimensionComparisonState,
    MappingCapabilityRef,
    MappingDimensionResult,
    MappingEnrichmentAction,
    SourceAccessClass,
    SourceFreshnessState,
)
from backend.cci.evidence import redact_cci_text
from backend.database import SCHEMA_VERSION, Database


class MappingConflictError(ValueError):
    pass


class MappingReferenceError(ValueError):
    pass


class MappingPolicyError(ValueError):
    pass


_FRESHNESS_ORDER = {
    SourceFreshnessState.CURRENT: 0,
    SourceFreshnessState.STALE: 1,
    SourceFreshnessState.UNKNOWN: 2,
    SourceFreshnessState.EXPIRED: 3,
}

_STRONG_CLASSES = {"OBSERVED_FACT", "REPRODUCED_BEHAVIOR"}


def _band(value: float) -> ConfidenceBand:
    if value < 0.40:
        return ConfidenceBand.LOW
    if value < 0.70:
        return ConfidenceBand.MODERATE
    if value < 0.85:
        return ConfidenceBand.HIGH
    return ConfidenceBand.VERY_HIGH


def _freshness(rows: list[dict[str, Any]]) -> SourceFreshnessState:
    if not rows:
        return SourceFreshnessState.UNKNOWN
    states = [SourceFreshnessState(str(row["freshness_state"])) for row in rows]
    return max(states, key=lambda item: _FRESHNESS_ORDER[item])


def _max_confidence(rows: list[dict[str, Any]]) -> float:
    return max((float(row["confidence"]) for row in rows), default=0.0)


def _strong_current(rows: list[dict[str, Any]]) -> bool:
    return any(
        str(row["classification"]) in _STRONG_CLASSES
        and str(row["freshness_state"]) == SourceFreshnessState.CURRENT.value
        and float(row["confidence"]) >= 0.75
        and str(row["source_access_class"]) == SourceAccessClass.AUTHORIZED_OBSERVED_ENV.value
        and str(row["contradiction_state"]) != "OPEN"
        for row in rows
    )


class CapabilityMappingService:
    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    @staticmethod
    def _capability_ref(row: dict[str, Any]) -> MappingCapabilityRef:
        return MappingCapabilityRef(
            id=str(row["id"]),
            canonical_name=str(row["canonical_name"]),
            ovp_class_id=str(row["ovp_class_id"]),
        )

    def _hydrate(self, row: dict[str, Any]) -> CapabilityMapping:
        reference = self.db.get_cci_capability(str(row["reference_capability_id"]))
        if reference is None:
            raise MappingReferenceError("Persisted reference capability no longer exists.")
        breachsignal_ids = json.loads(str(row["breachsignal_capability_ids_json"]))
        breachsignal = []
        for capability_id in breachsignal_ids:
            capability = self.db.get_cci_capability(str(capability_id))
            if capability is None:
                raise MappingReferenceError(
                    f"Persisted BreachSignal capability no longer exists: {capability_id}"
                )
            breachsignal.append(self._capability_ref(capability))
        return CapabilityMapping(
            id=str(row["id"]),
            natural_key=str(row["natural_key"]),
            reference_capability=self._capability_ref(reference),
            breachsignal_capabilities=breachsignal,
            verdict=ComparisonVerdict(str(row["verdict"])),
            confidence=float(row["confidence"]),
            confidence_band=ConfidenceBand(str(row["confidence_band"])),
            freshness_state=SourceFreshnessState(str(row["freshness_state"])),
            material_contradiction_open=bool(row["material_contradiction_open"]),
            supporting_evidence_ids=list(
                json.loads(str(row["supporting_evidence_ids_json"]))
            ),
            contradicting_evidence_ids=list(
                json.loads(str(row["contradicting_evidence_ids_json"]))
            ),
            benchmark_ids=list(json.loads(str(row["benchmark_ids_json"]))),
            dimensions=[
                MappingDimensionResult.model_validate(item)
                for item in json.loads(str(row["dimensions_json"]))
            ],
            dimension_explanation=str(row["dimension_explanation"]),
            enrichment_plan=[
                MappingEnrichmentAction.model_validate(item)
                for item in json.loads(str(row["enrichment_plan_json"]))
            ],
            supersedes_mapping_id=(
                str(row["supersedes_mapping_id"])
                if row["supersedes_mapping_id"] is not None
                else None
            ),
            created_by=str(row["created_by"]),
            created_at=datetime.fromisoformat(str(row["created_at"])),
        )

    def _evidence(
        self,
        ids: list[str],
        *,
        allowed_capabilities: set[str],
        label: str,
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for evidence_id in ids:
            row = self.db.get_cci_evidence_with_claim(evidence_id)
            if row is None:
                raise MappingReferenceError(f"{label} evidence does not exist: {evidence_id}")
            if str(row["capability_id"]) not in allowed_capabilities:
                raise MappingPolicyError(
                    f"{label} evidence {evidence_id} belongs to an unrelated capability."
                )
            rows.append(row)
        return rows

    @staticmethod
    def _dimension_confidence(
        state: DimensionComparisonState,
        reference_rows: list[dict[str, Any]],
        breachsignal_rows: list[dict[str, Any]],
    ) -> float:
        reference = _max_confidence(reference_rows)
        breachsignal = _max_confidence(breachsignal_rows)
        if state == DimensionComparisonState.NOT_APPLICABLE:
            return max(reference, breachsignal)
        if state == DimensionComparisonState.UNKNOWN:
            return min(max(reference, breachsignal), 0.39)
        return min(reference, breachsignal)

    @staticmethod
    def _plan_action(
        *,
        rule_id: str,
        priority: int,
        action: str,
        reason: str,
        evidence_ids: list[str],
    ) -> MappingEnrichmentAction:
        if rule_id not in RuleRegistry.CCI_ANALYSIS_RULE_IDS:
            raise MappingPolicyError(f"Unknown CCI analysis rule: {rule_id}")
        return MappingEnrichmentAction(
            rule_id=rule_id,
            priority=priority,
            action=action,
            reason=reason,
            evidence_ids=sorted(set(evidence_ids)),
            execution_authorized=False,
            policy_class="ANALYSIS_ONLY",
        )

    def _dimension_result(
        self,
        item: Any,
        *,
        reference_capability_id: str,
        breachsignal_capability_ids: set[str],
    ) -> tuple[MappingDimensionResult, list[MappingEnrichmentAction]]:
        reference_rows = self._evidence(
            item.reference_evidence_ids,
            allowed_capabilities={reference_capability_id},
            label="Reference",
        )
        breachsignal_rows = self._evidence(
            item.breachsignal_evidence_ids,
            allowed_capabilities=breachsignal_capability_ids,
            label="BreachSignal",
        )
        contradiction_rows = self._evidence(
            item.contradicting_evidence_ids,
            allowed_capabilities={reference_capability_id} | breachsignal_capability_ids,
            label="Contradicting",
        )

        all_rows = reference_rows + breachsignal_rows + contradiction_rows
        if item.state != DimensionComparisonState.NOT_APPLICABLE and not all_rows:
            raise MappingPolicyError(
                f"{item.dimension.value} cannot be mapped without persisted evidence."
            )

        implicit_open = any(
            str(row["contradiction_state"]) == "OPEN"
            or int(row.get("open_contradiction_count", 0)) > 0
            for row in reference_rows + breachsignal_rows
        )
        material_contradiction = bool(item.material and (contradiction_rows or implicit_open))
        freshness = _freshness(reference_rows + breachsignal_rows)
        confidence = self._dimension_confidence(
            item.state,
            reference_rows,
            breachsignal_rows,
        )
        if material_contradiction:
            confidence = min(confidence, 0.69)

        plans: list[MappingEnrichmentAction] = []
        evidence_ids = [
            str(row["id"])
            for row in reference_rows + breachsignal_rows + contradiction_rows
        ]
        if material_contradiction:
            plans.append(
                self._plan_action(
                    rule_id="CCI_RESOLVE_MATERIAL_CONTRADICTION",
                    priority=100,
                    action="RESOLVE_CONTRADICTION",
                    reason=(
                        f"{item.dimension.value} has unresolved contradictory evidence; "
                        "seek independent primary/reproduced evidence before promotion."
                    ),
                    evidence_ids=evidence_ids,
                )
            )

        if item.state == DimensionComparisonState.UNKNOWN:
            plans.append(
                self._plan_action(
                    rule_id="CCI_CLOSE_UNKNOWN_DIMENSION",
                    priority=95,
                    action="ENRICH_UNKNOWN_DIMENSION",
                    reason=(
                        f"{item.dimension.value} is explicitly UNKNOWN; gather the missing "
                        "reference or BreachSignal evidence without inferring absence."
                    ),
                    evidence_ids=evidence_ids,
                )
            )

        if freshness != SourceFreshnessState.CURRENT and item.material:
            plans.append(
                self._plan_action(
                    rule_id="CCI_REVALIDATE_STALE_OR_UNKNOWN",
                    priority=92,
                    action="REVALIDATE_EVIDENCE",
                    reason=(
                        f"{item.dimension.value} evidence freshness is {freshness.value}; "
                        "revalidate before a material verdict."
                    ),
                    evidence_ids=evidence_ids,
                )
            )

        if item.state == DimensionComparisonState.ABSENT_VERIFIED:
            if not (_strong_current(reference_rows) and _strong_current(breachsignal_rows)):
                plans.append(
                    self._plan_action(
                        rule_id="CCI_NEGATIVE_SPACE_VALIDATION",
                        priority=96,
                        action="VERIFY_ABSENCE_OR_INSUFFICIENCY",
                        reason=(
                            f"{item.dimension.value} requests ABSENT_VERIFIED but lacks "
                            "CURRENT strong authorized/reproduced evidence on both sides."
                        ),
                        evidence_ids=evidence_ids,
                    )
                )

        if item.state == DimensionComparisonState.BREACHSIGNAL_SUPERIOR:
            plans.append(
                self._plan_action(
                    rule_id="CCI_REQUIRE_REPRODUCIBLE_BENCHMARK",
                    priority=90,
                    action="REGISTER_PHASE5_BENCHMARK",
                    reason=(
                        f"{item.dimension.value} suggests BreachSignal superiority, but "
                        "SUPERIOR is blocked until a reproducible Phase 5 benchmark exists."
                    ),
                    evidence_ids=evidence_ids,
                )
            )

        safe_explanation, _ = redact_cci_text(item.explanation, limit=2000)
        result = MappingDimensionResult(
            dimension=item.dimension,
            state=item.state,
            material=item.material,
            reference_evidence_ids=list(item.reference_evidence_ids),
            breachsignal_evidence_ids=list(item.breachsignal_evidence_ids),
            contradicting_evidence_ids=list(item.contradicting_evidence_ids),
            confidence=round(max(0.0, min(confidence, 1.0)), 4),
            confidence_band=_band(confidence),
            freshness_state=freshness,
            material_contradiction_open=material_contradiction,
            explanation=safe_explanation,
        )
        return result, plans

    @staticmethod
    def _derive_verdict(
        dimensions: list[MappingDimensionResult],
    ) -> tuple[
        ComparisonVerdict,
        float,
        SourceFreshnessState,
        bool,
    ]:
        material = [item for item in dimensions if item.material]
        if not material:
            material = dimensions

        active = [
            item for item in material
            if item.state != DimensionComparisonState.NOT_APPLICABLE
        ]
        if not active:
            confidence = max((item.confidence for item in material), default=0.0)
            freshness = _freshness(
                [{"freshness_state": item.freshness_state.value} for item in material]
            )
            return (
                ComparisonVerdict.NOT_APPLICABLE,
                confidence,
                freshness,
                False,
            )

        confidence = min((item.confidence for item in active), default=0.0)
        freshness = _freshness(
            [{"freshness_state": item.freshness_state.value} for item in active]
        )
        contradiction = any(item.material_contradiction_open for item in active)
        states = {item.state for item in active}

        if (
            contradiction
            or freshness != SourceFreshnessState.CURRENT
            or DimensionComparisonState.UNKNOWN in states
            or DimensionComparisonState.BREACHSIGNAL_SUPERIOR in states
        ):
            return ComparisonVerdict.UNVERIFIED, confidence, freshness, contradiction

        if states == {DimensionComparisonState.EQUIVALENT}:
            if confidence >= 0.75:
                return ComparisonVerdict.PARITY, confidence, freshness, False
            return ComparisonVerdict.UNVERIFIED, confidence, freshness, False

        if states == {DimensionComparisonState.ABSENT_VERIFIED}:
            if confidence >= 0.75:
                return ComparisonVerdict.GAP, confidence, freshness, False
            return ComparisonVerdict.UNVERIFIED, confidence, freshness, False

        if (
            DimensionComparisonState.PARTIAL in states
            or (
                DimensionComparisonState.EQUIVALENT in states
                and DimensionComparisonState.ABSENT_VERIFIED in states
            )
        ):
            if confidence >= 0.40:
                return ComparisonVerdict.PARTIAL, confidence, freshness, False
            return ComparisonVerdict.UNVERIFIED, confidence, freshness, False

        return ComparisonVerdict.UNVERIFIED, confidence, freshness, contradiction

    def create(
        self,
        payload: CapabilityMappingCreate,
        *,
        actor: str,
    ) -> CapabilityMapping:
        reference = self.db.get_cci_capability(payload.reference_capability_id)
        if reference is None:
            raise MappingReferenceError("Reference capability does not exist.")
        if bool(reference["immutable_ovp_root"]):
            raise MappingPolicyError(
                "Reference capability must be an additive reference capability, not an immutable OVP root."
            )

        breachsignal: list[dict[str, Any]] = []
        for capability_id in payload.breachsignal_capability_ids:
            capability = self.db.get_cci_capability(capability_id)
            if capability is None:
                raise MappingReferenceError(
                    f"BreachSignal capability does not exist: {capability_id}"
                )
            if capability_id == payload.reference_capability_id:
                raise MappingPolicyError("Reference capability cannot map to itself.")
            breachsignal.append(capability)

        if payload.supersedes_mapping_id:
            previous = self.db.get_cci_mapping(payload.supersedes_mapping_id)
            if previous is None:
                raise MappingReferenceError("Superseded mapping does not exist.")
            if str(previous["reference_capability_id"]) != payload.reference_capability_id:
                raise MappingPolicyError(
                    "A superseding mapping must preserve the same reference capability."
                )

        dimension_results: list[MappingDimensionResult] = []
        plan: list[MappingEnrichmentAction] = []
        for item in payload.dimensions:
            result, actions = self._dimension_result(
                item,
                reference_capability_id=payload.reference_capability_id,
                breachsignal_capability_ids=set(payload.breachsignal_capability_ids),
            )
            dimension_results.append(result)
            plan.extend(actions)

        all_supporting = sorted(
            {
                evidence_id
                for item in dimension_results
                for evidence_id in (
                    item.reference_evidence_ids + item.breachsignal_evidence_ids
                )
            }
        )
        all_contradicting = sorted(
            {
                evidence_id
                for item in dimension_results
                for evidence_id in item.contradicting_evidence_ids
            }
        )
        if not all_supporting and not all_contradicting:
            raise MappingPolicyError("Mapping requires persisted evidence.")

        verdict, confidence, freshness, contradiction = self._derive_verdict(
            dimension_results
        )

        benchmark_service = BenchmarkRegistryService(self.db)
        qualified_by_dimension: dict[str, bool] = {}
        mapping_dimensions = {item.dimension for item in dimension_results}
        for run_id in payload.benchmark_run_ids:
            run = benchmark_service.get_run(run_id)
            if run is None:
                raise MappingReferenceError(f"Benchmark run does not exist: {run_id}")
            definition = benchmark_service.get(run.benchmark_id)
            if definition is None:
                raise MappingReferenceError(
                    f"Benchmark definition does not exist for run: {run_id}"
                )
            if definition.reference_capability_id != payload.reference_capability_id:
                raise MappingPolicyError(
                    f"Benchmark run {run_id} belongs to another reference capability."
                )
            if definition.breachsignal_capability_id not in payload.breachsignal_capability_ids:
                raise MappingPolicyError(
                    f"Benchmark run {run_id} belongs to an unrelated BreachSignal capability."
                )
            if definition.dimension not in mapping_dimensions:
                raise MappingPolicyError(
                    f"Benchmark run {run_id} targets a dimension absent from this mapping."
                )
            qualified = (
                run.status == BenchmarkRunStatus.COMPLETED
                and run.reproducible
                and run.result.expected_outcome_match
                and run.result.outcome == BenchmarkOutcome.BREACHSIGNAL_SUPERIOR
            )
            qualified_by_dimension[definition.dimension.value] = (
                qualified_by_dimension.get(definition.dimension.value, False)
                or qualified
            )

        material_active = [
            item for item in dimension_results
            if item.material and item.state != DimensionComparisonState.NOT_APPLICABLE
        ]
        superior_dimensions = [
            item for item in material_active
            if item.state == DimensionComparisonState.BREACHSIGNAL_SUPERIOR
        ]
        superior_covered = bool(superior_dimensions) and all(
            qualified_by_dimension.get(item.dimension.value, False)
            for item in superior_dimensions
        )
        superior_shape = bool(material_active) and all(
            item.state in {
                DimensionComparisonState.EQUIVALENT,
                DimensionComparisonState.BREACHSIGNAL_SUPERIOR,
            }
            for item in material_active
        )
        if (
            superior_shape and superior_covered and confidence >= 0.85
            and freshness == SourceFreshnessState.CURRENT
            and not contradiction
        ):
            verdict = ComparisonVerdict.SUPERIOR
        if verdict == ComparisonVerdict.GAP:
            if any(
                item.material
                and item.state == DimensionComparisonState.ABSENT_VERIFIED
                and item.confidence < 0.75
                for item in dimension_results
            ):
                verdict = ComparisonVerdict.UNVERIFIED

        if verdict == ComparisonVerdict.SUPERIOR:
            plan = [
                action for action in plan
                if action.rule_id != "CCI_REQUIRE_REPRODUCIBLE_BENCHMARK"
            ]

        deduped_plan: dict[tuple[str, str], MappingEnrichmentAction] = {}
        for action in sorted(plan, key=lambda item: (-item.priority, item.rule_id)):
            key = (action.rule_id, action.action)
            if key not in deduped_plan:
                deduped_plan[key] = action
        plan = list(deduped_plan.values())[:8]

        explanation = " | ".join(
            f"{item.dimension.value}: {item.explanation}"
            for item in dimension_results
        )[:8000]

        serialized_dimensions = [
            item.model_dump(mode="json") for item in dimension_results
        ]
        identity_payload = {
            "reference_capability_id": payload.reference_capability_id,
            "breachsignal_capability_ids": sorted(payload.breachsignal_capability_ids),
            "dimensions": serialized_dimensions,
            "benchmark_run_ids": sorted(payload.benchmark_run_ids),
            "supersedes_mapping_id": payload.supersedes_mapping_id or "",
        }
        canonical = json.dumps(
            identity_payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        mapping_id = f"cci-map-{digest[:20]}"
        created_at = self._now()

        record = {
            "id": mapping_id,
            "natural_key": digest,
            "reference_capability_id": payload.reference_capability_id,
            "reference_ovp_class_id": str(reference["ovp_class_id"]),
            "breachsignal_capability_ids_json": json.dumps(
                sorted(payload.breachsignal_capability_ids),
                separators=(",", ":"),
            ),
            "breachsignal_ovp_class_ids_json": json.dumps(
                sorted({str(item["ovp_class_id"]) for item in breachsignal}),
                separators=(",", ":"),
            ),
            "verdict": verdict.value,
            "confidence": round(confidence, 4),
            "confidence_band": _band(confidence).value,
            "freshness_state": freshness.value,
            "material_contradiction_open": int(contradiction),
            "supporting_evidence_ids_json": json.dumps(
                all_supporting,
                separators=(",", ":"),
            ),
            "contradicting_evidence_ids_json": json.dumps(
                all_contradicting,
                separators=(",", ":"),
            ),
            "benchmark_ids_json": json.dumps(
                sorted(payload.benchmark_run_ids), separators=(",", ":")
            ),
            "dimensions_json": json.dumps(
                serialized_dimensions,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ),
            "dimension_explanation": explanation,
            "enrichment_plan_json": json.dumps(
                [item.model_dump(mode="json") for item in plan],
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ),
            "supersedes_mapping_id": payload.supersedes_mapping_id,
            "created_by": actor,
            "created_at": created_at,
        }
        try:
            row = self.db.create_cci_mapping(record)
        except sqlite3.IntegrityError as exc:
            raise MappingConflictError(
                "Mapping identity already exists or supersession chain would fork."
            ) from exc
        return self._hydrate(row)

    def get(self, mapping_id: str) -> CapabilityMapping | None:
        row = self.db.get_cci_mapping(mapping_id)
        return self._hydrate(row) if row else None

    def list(
        self,
        *,
        verdict: ComparisonVerdict | None = None,
        reference_capability_id: str | None = None,
        active_only: bool = True,
        limit: int = 100,
        offset: int = 0,
    ) -> CapabilityMappingPage:
        rows, total = self.db.list_cci_mappings(
            verdict=verdict.value if verdict else None,
            reference_capability_id=reference_capability_id,
            active_only=active_only,
            limit=limit,
            offset=offset,
        )
        return CapabilityMappingPage(
            items=[self._hydrate(row) for row in rows],
            total=total,
            limit=limit,
            offset=offset,
        )

    def summary(self) -> CapabilityMappingSummary:
        data = self.db.cci_mapping_summary()
        return CapabilityMappingSummary.model_validate(
            {**data, "schema_version": SCHEMA_VERSION}
        )
