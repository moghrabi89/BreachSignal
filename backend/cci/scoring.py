"""CCI Phase 6 explainable comparative scoring and immutable snapshots."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

from backend.cci.benchmarks import BenchmarkRegistryService
from backend.cci.contracts import (
    BenchmarkOutcome,
    BenchmarkRunStatus,
    ComparativeScore,
    ComparativeScorePage,
    ComparativeScoreRequest,
    ComparativeScoreSummary,
    ComparisonDimension,
    DimensionComparisonState,
    ScoreDimensionResult,
    ScoreDimensionStatus,
    ScoreRegressionState,
    ScoreSnapshot,
    ScoreState,
    SourceFreshnessState,
)
from backend.cci.mapper import CapabilityMappingService
from backend.database import SCHEMA_VERSION, Database

PROFILE_VERSION = "CCI_SCORE_V1"

_PROFILE: tuple[tuple[ComparisonDimension, float, bool], ...] = (
    (ComparisonDimension.TRIGGER, 6.0, False),
    (ComparisonDimension.INPUTS, 6.0, False),
    (ComparisonDimension.STATE_MEMORY, 8.0, False),
    (ComparisonDimension.DECISION_LOGIC, 10.0, False),
    (ComparisonDimension.EXECUTION_MECHANISM, 10.0, False),
    (ComparisonDimension.EVIDENCE_OUTPUT, 12.0, True),
    (ComparisonDimension.SAFETY_GOVERNANCE, 14.0, True),
    (ComparisonDimension.STOP_CONDITION, 10.0, True),
    (ComparisonDimension.RETEST_BEHAVIOR, 10.0, True),
    (ComparisonDimension.OPERATOR_VISIBILITY, 6.0, False),
    (ComparisonDimension.PERFORMANCE_RESOURCES, 8.0, False),
)

_BASE_SCORE: dict[DimensionComparisonState, float] = {
    DimensionComparisonState.ABSENT_VERIFIED: 0.0,
    DimensionComparisonState.PARTIAL: 25.0,
    DimensionComparisonState.EQUIVALENT: 50.0,
    DimensionComparisonState.BREACHSIGNAL_SUPERIOR: 100.0,
}

_CONFIDENCE_FLOOR: dict[DimensionComparisonState, float] = {
    DimensionComparisonState.ABSENT_VERIFIED: 0.75,
    DimensionComparisonState.PARTIAL: 0.40,
    DimensionComparisonState.EQUIVALENT: 0.75,
    DimensionComparisonState.BREACHSIGNAL_SUPERIOR: 0.85,
}


class ScoreReferenceError(ValueError):
    pass


class ScorePolicyError(ValueError):
    pass


class ScoreConflictError(ValueError):
    pass


def _canonical_json(payload: Any) -> str:
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def _sha256(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode()).hexdigest()


class ComparativeScoringService:
    """Server-owned score profile over immutable mapping/benchmark evidence."""

    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    @staticmethod
    def _subject_key(mapping: Any) -> str:
        return _sha256(
            {
                "reference_capability_id": mapping.reference_capability.id,
                "breachsignal_capability_ids": sorted(
                    item.id for item in mapping.breachsignal_capabilities
                ),
                "profile_version": PROFILE_VERSION,
            }
        )

    def _qualified_benchmarks(self, mapping: Any) -> dict[str, list[str]]:
        service = BenchmarkRegistryService(self.db)
        by_dimension: dict[str, list[str]] = {}
        breachsignal_ids = {
            capability.id for capability in mapping.breachsignal_capabilities
        }
        for run_id in mapping.benchmark_ids:
            run = service.get_run(run_id)
            if run is None:
                continue
            definition = service.get(run.benchmark_id)
            if definition is None:
                continue
            if definition.reference_capability_id != mapping.reference_capability.id:
                continue
            if definition.breachsignal_capability_id not in breachsignal_ids:
                continue
            if (
                run.status == BenchmarkRunStatus.COMPLETED
                and run.reproducible
                and run.result.expected_outcome_match
                and run.result.outcome == BenchmarkOutcome.BREACHSIGNAL_SUPERIOR
            ):
                by_dimension.setdefault(definition.dimension.value, []).append(run.id)
        return by_dimension

    def _dimensions(self, mapping: Any) -> list[ScoreDimensionResult]:
        mapped = {item.dimension: item for item in mapping.dimensions}
        qualified_benchmarks = self._qualified_benchmarks(mapping)
        results: list[ScoreDimensionResult] = []

        for dimension, weight, critical in _PROFILE:
            item = mapped.get(dimension)
            if item is None:
                results.append(
                    ScoreDimensionResult(
                        dimension=dimension,
                        mapping_state=DimensionComparisonState.UNKNOWN,
                        status=ScoreDimensionStatus.UNVERIFIED,
                        critical=critical,
                        weight=weight,
                        confidence=0.0,
                        freshness_state=SourceFreshnessState.UNKNOWN,
                        material_contradiction_open=False,
                        evidence_ids=[],
                        benchmark_run_ids=[],
                        explanation="Dimension is absent from the persisted mapping.",
                    )
                )
                continue

            evidence_ids = sorted(
                set(
                    item.reference_evidence_ids
                    + item.breachsignal_evidence_ids
                    + item.contradicting_evidence_ids
                )
            )
            benchmark_ids = sorted(
                qualified_benchmarks.get(dimension.value, [])
            )

            if item.state == DimensionComparisonState.NOT_APPLICABLE:
                results.append(
                    ScoreDimensionResult(
                        dimension=dimension,
                        mapping_state=item.state,
                        status=ScoreDimensionStatus.NOT_APPLICABLE,
                        critical=critical,
                        weight=weight,
                        confidence=item.confidence,
                        freshness_state=item.freshness_state,
                        material_contradiction_open=item.material_contradiction_open,
                        evidence_ids=evidence_ids,
                        benchmark_run_ids=benchmark_ids,
                        explanation="Persisted mapping marks this dimension NOT_APPLICABLE.",
                    )
                )
                continue

            reason = ""
            score: float | None = None
            if item.state == DimensionComparisonState.UNKNOWN:
                reason = "Persisted mapping state is UNKNOWN."
            elif item.material_contradiction_open:
                reason = "Open material contradiction blocks scoring."
            elif item.freshness_state != SourceFreshnessState.CURRENT:
                reason = (
                    "Non-current evidence blocks scoring: "
                    + item.freshness_state.value
                    + "."
                )
            elif item.confidence < _CONFIDENCE_FLOOR[item.state]:
                reason = (
                    f"Confidence {item.confidence:.4f} is below the governed "
                    f"{_CONFIDENCE_FLOOR[item.state]:.2f} floor."
                )
            elif (
                item.state == DimensionComparisonState.BREACHSIGNAL_SUPERIOR
                and not benchmark_ids
            ):
                reason = (
                    "BREACHSIGNAL_SUPERIOR requires a reproduced, completed, "
                    "expectation-matching Phase 5 benchmark for this dimension."
                )
            else:
                score = _BASE_SCORE[item.state]
                reason = (
                    f"Verified {item.state.value} under {PROFILE_VERSION}; "
                    "confidence is preserved separately from capability position."
                )

            status = (
                ScoreDimensionStatus.VERIFIED
                if score is not None
                else ScoreDimensionStatus.UNVERIFIED
            )
            results.append(
                ScoreDimensionResult(
                    dimension=dimension,
                    mapping_state=item.state,
                    status=status,
                    critical=critical,
                    weight=weight,
                    score=score,
                    weighted_contribution=(
                        round(weight * score, 6) if score is not None else None
                    ),
                    confidence=item.confidence,
                    freshness_state=item.freshness_state,
                    material_contradiction_open=item.material_contradiction_open,
                    evidence_ids=evidence_ids,
                    benchmark_run_ids=benchmark_ids,
                    explanation=reason,
                )
            )
        return results

    @staticmethod
    def _aggregate(
        dimensions: list[ScoreDimensionResult],
    ) -> tuple[ScoreState, float | None, float, list[ComparisonDimension]]:
        applicable = [
            item
            for item in dimensions
            if item.status != ScoreDimensionStatus.NOT_APPLICABLE
        ]
        denominator = sum(item.weight for item in applicable)
        if denominator <= 0.0:
            return ScoreState.NOT_APPLICABLE, None, 1.0, []

        verified = [
            item
            for item in applicable
            if item.status == ScoreDimensionStatus.VERIFIED and item.score is not None
        ]
        verified_weight = sum(item.weight for item in verified)
        coverage = round(verified_weight / denominator, 6)
        blockers = [
            item.dimension
            for item in applicable
            if item.critical and item.status != ScoreDimensionStatus.VERIFIED
        ]
        if blockers or verified_weight <= 0.0:
            return ScoreState.BLOCKED_UNVERIFIED, None, coverage, blockers

        weighted_total = 0.0
        for item in verified:
            if item.score is None:
                continue
            weighted_total += item.weight * item.score
        aggregate = round(weighted_total / verified_weight, 4)
        state = (
            ScoreState.COMPLETE
            if abs(coverage - 1.0) <= 0.000001
            else ScoreState.PARTIAL
        )
        return state, aggregate, coverage, blockers

    @staticmethod
    def _regression(
        previous: dict[str, Any] | None,
        *,
        current_dimensions: list[ScoreDimensionResult],
        current_coverage: float,
        current_blockers: list[ComparisonDimension],
    ) -> tuple[ScoreRegressionState, list[ComparisonDimension]]:
        if previous is None:
            return ScoreRegressionState.BASELINE, []

        previous_dimensions = {
            str(item["dimension"]): item
            for item in json.loads(str(previous["dimensions_json"]))
        }
        current_by_name = {
            item.dimension.value: item for item in current_dimensions
        }
        previous_blockers = {
            str(item)
            for item in json.loads(str(previous["critical_blockers_json"]))
        }
        current_blocker_names = {item.value for item in current_blockers}
        changed: set[ComparisonDimension] = set()
        positive = False
        negative = False
        comparable = 0

        for name, current in current_by_name.items():
            prior = previous_dimensions.get(name)
            if prior is None:
                continue
            current_score = current.score
            previous_score = prior.get("score")
            if current_score is None or previous_score is None:
                if (current_score is None) != (previous_score is None):
                    changed.add(current.dimension)
                continue
            comparable += 1
            delta = float(current_score) - float(previous_score)
            if delta > 0.0001:
                positive = True
                changed.add(current.dimension)
            elif delta < -0.0001:
                negative = True
                changed.add(current.dimension)

        if len(current_blocker_names) < len(previous_blockers):
            positive = True
        elif len(current_blocker_names) > len(previous_blockers):
            negative = True
        for name in current_blocker_names.symmetric_difference(previous_blockers):
            try:
                changed.add(ComparisonDimension(name))
            except ValueError:
                pass

        previous_coverage = float(previous["coverage_ratio"])
        if current_coverage > previous_coverage + 0.0001:
            positive = True
        elif current_coverage < previous_coverage - 0.0001:
            negative = True

        if positive and negative:
            state = ScoreRegressionState.MIXED
        elif positive:
            state = ScoreRegressionState.IMPROVED
        elif negative:
            state = ScoreRegressionState.REGRESSED
        elif comparable == 0 and current_blocker_names != previous_blockers:
            state = ScoreRegressionState.INCOMPARABLE
        else:
            state = ScoreRegressionState.UNCHANGED
        return state, sorted(changed, key=lambda item: item.value)

    @staticmethod
    def _snapshot(row: dict[str, Any]) -> ScoreSnapshot:
        return ScoreSnapshot.model_validate(
            {
                "id": str(row["id"]),
                "score_id": str(row["score_id"]),
                "subject_key": str(row["subject_key"]),
                "sequence_no": int(row["sequence_no"]),
                "previous_snapshot_id": (
                    str(row["previous_snapshot_id"])
                    if row["previous_snapshot_id"] is not None
                    else None
                ),
                "regression_state": str(row["regression_state"]),
                "changed_dimensions": json.loads(
                    str(row["changed_dimensions_json"])
                ),
                "aggregate_score": (
                    float(row["aggregate_score"])
                    if row["aggregate_score"] is not None
                    else None
                ),
                "coverage_ratio": float(row["coverage_ratio"]),
                "score_state": str(row["score_state"]),
                "created_at": str(row["created_at"]),
            }
        )

    def _hydrate(self, row: dict[str, Any]) -> ComparativeScore:
        with self.db._read() as conn:
            snapshot = conn.execute(
                "SELECT * FROM cci_snapshots WHERE score_id = ?",
                (str(row["id"]),),
            ).fetchone()
        if snapshot is None:
            raise ScoreReferenceError("Persisted score snapshot is missing.")
        return ComparativeScore.model_validate(
            {
                "id": str(row["id"]),
                "natural_key": str(row["natural_key"]),
                "mapping_id": str(row["mapping_id"]),
                "subject_key": str(row["subject_key"]),
                "profile_version": str(row["profile_version"]),
                "score_state": str(row["score_state"]),
                "aggregate_score": (
                    float(row["aggregate_score"])
                    if row["aggregate_score"] is not None
                    else None
                ),
                "coverage_ratio": float(row["coverage_ratio"]),
                "critical_blockers": json.loads(
                    str(row["critical_blockers_json"])
                ),
                "dimensions": json.loads(str(row["dimensions_json"])),
                "score_explanation": str(row["score_explanation"]),
                "snapshot": self._snapshot(dict(snapshot)),
                "created_by": str(row["created_by"]),
                "created_at": str(row["created_at"]),
            }
        )

    def create(
        self,
        payload: ComparativeScoreRequest,
        *,
        actor: str,
    ) -> ComparativeScore:
        mapping = CapabilityMappingService(self.db).get(payload.mapping_id)
        if mapping is None:
            raise ScoreReferenceError("CCI mapping does not exist.")

        dimensions = self._dimensions(mapping)
        score_state, aggregate, coverage, blockers = self._aggregate(dimensions)
        subject_key = self._subject_key(mapping)
        identity = {
            "mapping_id": mapping.id,
            "profile_version": PROFILE_VERSION,
        }
        natural_key = _sha256(identity)
        score_id = f"cci-score-{natural_key[:20]}"
        created_at = self._now()
        dimensions_payload = [
            item.model_dump(mode="json") for item in dimensions
        ]
        explanation = (
            f"{PROFILE_VERSION}; state={score_state.value}; "
            f"coverage={coverage:.4f}; "
            f"critical_blockers={','.join(item.value for item in blockers) or 'NONE'}. "
            "Aggregate is withheld when a critical dimension is unverified."
        )

        with self.db._read() as conn:
            existing = conn.execute(
                """
                SELECT * FROM cci_scores
                WHERE mapping_id = ? AND profile_version = ?
                """,
                (mapping.id, PROFILE_VERSION),
            ).fetchone()
        if existing is not None:
            return self._hydrate(dict(existing))

        try:
            with self.db._write() as conn:
                previous = conn.execute(
                    """
                    SELECT snap.*, score.dimensions_json,
                           score.critical_blockers_json
                    FROM cci_snapshots snap
                    JOIN cci_scores score ON score.id = snap.score_id
                    WHERE snap.subject_key = ?
                    ORDER BY snap.sequence_no DESC
                    LIMIT 1
                    """,
                    (subject_key,),
                ).fetchone()
                previous_dict = dict(previous) if previous is not None else None
                regression, changed = self._regression(
                    previous_dict,
                    current_dimensions=dimensions,
                    current_coverage=coverage,
                    current_blockers=blockers,
                )
                sequence_no = (
                    int(previous["sequence_no"]) + 1
                    if previous is not None
                    else 1
                )
                previous_snapshot_id = (
                    str(previous["id"]) if previous is not None else None
                )
                snapshot_key = _sha256(
                    {
                        "score_id": score_id,
                        "subject_key": subject_key,
                        "sequence_no": sequence_no,
                    }
                )
                snapshot_id = f"cci-snap-{snapshot_key[:20]}"

                conn.execute(
                    """
                    INSERT INTO cci_scores (
                        id,natural_key,mapping_id,subject_key,profile_version,
                        score_state,aggregate_score,coverage_ratio,
                        critical_blockers_json,dimensions_json,score_explanation,
                        created_by,created_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        score_id,natural_key,mapping.id,subject_key,PROFILE_VERSION,
                        score_state.value,aggregate,coverage,
                        _canonical_json([item.value for item in blockers]),
                        _canonical_json(dimensions_payload),explanation,actor,created_at,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO cci_snapshots (
                        id,score_id,subject_key,sequence_no,previous_snapshot_id,
                        regression_state,changed_dimensions_json,aggregate_score,
                        coverage_ratio,score_state,created_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        snapshot_id,score_id,subject_key,sequence_no,
                        previous_snapshot_id,regression.value,
                        _canonical_json([item.value for item in changed]),
                        aggregate,coverage,score_state.value,created_at,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM cci_scores WHERE id = ?",
                    (score_id,),
                ).fetchone()
        except sqlite3.IntegrityError as exc:
            with self.db._read() as conn:
                row = conn.execute(
                    """
                    SELECT * FROM cci_scores
                    WHERE mapping_id = ? AND profile_version = ?
                    """,
                    (mapping.id, PROFILE_VERSION),
                ).fetchone()
            if row is None:
                raise ScoreConflictError(
                    "Comparative score identity collided during persistence."
                ) from exc

        if row is None:
            raise ScoreConflictError("Comparative score was not persisted.")
        return self._hydrate(dict(row))

    def get(self, score_id: str) -> ComparativeScore | None:
        with self.db._read() as conn:
            row = conn.execute(
                "SELECT * FROM cci_scores WHERE id = ?",
                (score_id,),
            ).fetchone()
        return self._hydrate(dict(row)) if row is not None else None

    def list(
        self,
        *,
        score_state: ScoreState | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> ComparativeScorePage:
        bounded_limit = max(1, min(int(limit), 200))
        bounded_offset = max(0, int(offset))
        with self.db._read() as conn:
            if score_state is None:
                total = int(
                    conn.execute("SELECT COUNT(*) FROM cci_scores").fetchone()[0]
                )
                rows = conn.execute(
                    """
                    SELECT * FROM cci_scores
                    ORDER BY created_at DESC, id LIMIT ? OFFSET ?
                    """,
                    (bounded_limit, bounded_offset),
                ).fetchall()
            else:
                total = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM cci_scores WHERE score_state = ?",
                        (score_state.value,),
                    ).fetchone()[0]
                )
                rows = conn.execute(
                    """
                    SELECT * FROM cci_scores
                    WHERE score_state = ?
                    ORDER BY created_at DESC, id LIMIT ? OFFSET ?
                    """,
                    (score_state.value, bounded_limit, bounded_offset),
                ).fetchall()
        return ComparativeScorePage(
            items=[self._hydrate(dict(row)) for row in rows],
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
        )

    def summary(self) -> ComparativeScoreSummary:
        with self.db._read() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM cci_scores").fetchone()[0])
            blocked = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM cci_scores
                    WHERE score_state = 'BLOCKED_UNVERIFIED'
                    """
                ).fetchone()[0]
            )
            states = conn.execute(
                """
                SELECT score_state, COUNT(*) FROM cci_scores
                GROUP BY score_state ORDER BY score_state
                """
            ).fetchall()
            regressions = conn.execute(
                """
                SELECT regression_state, COUNT(*) FROM cci_snapshots
                GROUP BY regression_state ORDER BY regression_state
                """
            ).fetchall()
        return ComparativeScoreSummary(
            total_scores=total,
            blocked_critical_scores=blocked,
            by_state={str(row[0]): int(row[1]) for row in states},
            by_regression={str(row[0]): int(row[1]) for row in regressions},
            profile_version=PROFILE_VERSION,
            schema_version=SCHEMA_VERSION,
        )
