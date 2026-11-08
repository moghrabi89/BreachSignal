"""CCI Phase 7 TTL, freshness, material-delta and saturation service."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from backend.adaptive.planner import RuleRegistry
from backend.cci.contracts import (
    ClaimClassification,
    EvidenceExtractionMethod,
    FreshnessSaturationState,
    FreshnessSweepResult,
    MaterialDelta,
    MaterialDeltaPage,
    MaterialDeltaSummary,
    MaterialDeltaType,
    ReferenceSource,
    SourceAccessClass,
    SourceFreshnessState,
    SourceHealthObservationRequest,
    SourceHealthObservationResult,
    SourceHealthState,
)
from backend.cci.evidence import derive_evidence_confidence
from backend.cci.source_policy import source_ttl_days
from backend.database import SCHEMA_VERSION, Database


class FreshnessReferenceError(ValueError):
    pass


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _dt(value: Any) -> datetime | None:
    if value is None or str(value).strip() == "":
        return None
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


class FreshnessDeltaService:
    PIVOTS = (
        "SOURCE_FRESHNESS",
        "EVIDENCE_CONFIDENCE",
        "COMPARATIVE_SNAPSHOT",
    )

    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _now() -> datetime:
        return datetime.now(UTC)

    @staticmethod
    def _delta(row: dict[str, Any]) -> MaterialDelta:
        return MaterialDelta.model_validate(
            {
                "id": str(row["id"]),
                "natural_key": str(row["natural_key"]),
                "delta_type": str(row["delta_type"]),
                "material": bool(row["material"]),
                "source_id": row["source_id"],
                "evidence_id": row["evidence_id"],
                "mapping_id": row["mapping_id"],
                "score_id": row["score_id"],
                "snapshot_id": row["snapshot_id"],
                "before_state": json.loads(str(row["before_state_json"])),
                "after_state": json.loads(str(row["after_state_json"])),
                "reason": str(row["reason"]),
                "revalidation_rule_id": row["revalidation_rule_id"],
                "revalidation_due_at": row["revalidation_due_at"],
                "saturation_state": str(row["saturation_state"]),
                "created_by": str(row["created_by"]),
                "created_at": str(row["created_at"]),
            }
        )

    @staticmethod
    def _validate_rule(rule_id: str | None) -> None:
        if rule_id is not None and rule_id not in RuleRegistry.CCI_ANALYSIS_RULE_IDS:
            raise ValueError(f"Unknown CCI analysis rule: {rule_id}")

    def _persist_delta_conn(
        self,
        conn: sqlite3.Connection,
        *,
        delta_type: MaterialDeltaType,
        material: bool,
        actor: str,
        created_at: str,
        before_state: dict[str, Any],
        after_state: dict[str, Any],
        reason: str,
        source_id: str | None = None,
        evidence_id: str | None = None,
        mapping_id: str | None = None,
        score_id: str | None = None,
        snapshot_id: str | None = None,
        revalidation_rule_id: str | None = None,
        revalidation_due_at: str | None = None,
        saturation_state: FreshnessSaturationState = FreshnessSaturationState.ACTIVE,
    ) -> tuple[MaterialDelta, bool]:
        self._validate_rule(revalidation_rule_id)
        identity = {
            "delta_type": delta_type.value,
            "material": material,
            "source_id": source_id or "",
            "evidence_id": evidence_id or "",
            "mapping_id": mapping_id or "",
            "score_id": score_id or "",
            "snapshot_id": snapshot_id or "",
            "before_state": before_state,
            "after_state": after_state,
            "revalidation_rule_id": revalidation_rule_id or "",
            "saturation_state": saturation_state.value,
        }
        natural_key = _sha256(identity)
        delta_id = f"cci-delta-{natural_key[:20]}"
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO cci_material_deltas (
                id,natural_key,delta_type,material,source_id,evidence_id,
                mapping_id,score_id,snapshot_id,before_state_json,
                after_state_json,reason,revalidation_rule_id,
                revalidation_due_at,saturation_state,created_by,created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                delta_id,
                natural_key,
                delta_type.value,
                int(material),
                source_id,
                evidence_id,
                mapping_id,
                score_id,
                snapshot_id,
                _canonical_json(before_state),
                _canonical_json(after_state),
                reason,
                revalidation_rule_id,
                revalidation_due_at,
                saturation_state.value,
                actor,
                created_at,
            ),
        )
        row = conn.execute(
            "SELECT * FROM cci_material_deltas WHERE natural_key = ?",
            (natural_key,),
        ).fetchone()
        if row is None:
            raise RuntimeError("CCI material delta persistence failed.")
        return self._delta(dict(row)), cursor.rowcount == 1

    @staticmethod
    def _source_state(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "health_state": str(row["health_state"]),
            "freshness_state": str(row["freshness_state"]),
        }

    def observe_source(
        self,
        source_id: str,
        payload: SourceHealthObservationRequest,
        *,
        actor: str,
        now: datetime | None = None,
    ) -> SourceHealthObservationResult:
        observed_at = now or self._now()
        if observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=UTC)
        stamp = observed_at.isoformat()

        with self.db._write() as conn:
            raw = conn.execute(
                "SELECT * FROM cci_sources WHERE id = ?",
                (source_id,),
            ).fetchone()
            if raw is None:
                raise FreshnessReferenceError("CCI source not found.")
            previous = dict(raw)
            before = self._source_state(previous)
            freshness = str(previous["freshness_state"])
            last_successful = previous["last_successful_read_at"]
            fresh_until = previous["fresh_until"]

            if payload.successful_read:
                last_successful = stamp
                fresh_until = (
                    observed_at + timedelta(days=source_ttl_days(previous))
                ).isoformat()
                freshness = SourceFreshnessState.CURRENT.value
            elif payload.health_state == SourceHealthState.UNAVAILABLE:
                freshness = SourceFreshnessState.STALE.value

            conn.execute(
                """
                UPDATE cci_sources
                SET health_state = ?, freshness_state = ?,
                    last_successful_read_at = ?, last_checked_at = ?,
                    fresh_until = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    payload.health_state.value,
                    freshness,
                    last_successful,
                    stamp,
                    fresh_until,
                    stamp,
                    source_id,
                ),
            )
            updated_raw = conn.execute(
                "SELECT * FROM cci_sources WHERE id = ?",
                (source_id,),
            ).fetchone()
            if updated_raw is None:
                raise FreshnessReferenceError(
                    "CCI source disappeared during observation."
                )
            updated = dict(updated_raw)

            revision_no = int(
                conn.execute(
                    """
                    SELECT COALESCE(MAX(revision_no),0) + 1
                    FROM cci_source_revisions WHERE source_id = ?
                    """,
                    (source_id,),
                ).fetchone()[0]
            )
            snapshot = _canonical_json(updated)
            snapshot_sha = hashlib.sha256(snapshot.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO cci_source_revisions (
                    id,source_id,revision_no,snapshot_sha256,
                    snapshot_json,created_by,created_at
                ) VALUES (?,?,?,?,?,?,?)
                """,
                (
                    f"cci-rev-{str(updated['natural_key'])[:20]}-{revision_no}",
                    source_id,
                    revision_no,
                    snapshot_sha,
                    snapshot,
                    actor,
                    stamp,
                ),
            )

            after = self._source_state(updated)
            material_change = before != after
            delta: MaterialDelta | None = None
            if material_change:
                rule = (
                    "CCI_REFRESH_SOURCE"
                    if (
                        after["health_state"] != SourceHealthState.HEALTHY.value
                        or after["freshness_state"]
                        != SourceFreshnessState.CURRENT.value
                    )
                    else None
                )
                delta, _ = self._persist_delta_conn(
                    conn,
                    delta_type=MaterialDeltaType.SOURCE_HEALTH,
                    material=True,
                    actor=actor,
                    created_at=stamp,
                    source_id=source_id,
                    before_state=before,
                    after_state=after,
                    reason=(
                        "Source health/freshness changed. UNAVAILABLE remains an "
                        "access failure and never proves capability absence."
                    ),
                    revalidation_rule_id=rule,
                    revalidation_due_at=stamp if rule else None,
                )

        return SourceHealthObservationResult(
            source=ReferenceSource.model_validate(updated),
            material_change=material_change,
            delta=delta,
        )

    @staticmethod
    def _source_freshness(
        row: dict[str, Any],
        now: datetime,
    ) -> tuple[str, str | None]:
        if str(row["health_state"]) == SourceHealthState.UNAVAILABLE.value:
            return SourceFreshnessState.STALE.value, row["fresh_until"]
        fresh_until = _dt(row.get("fresh_until"))
        last_successful = _dt(row.get("last_successful_read_at"))
        if fresh_until is None and last_successful is not None:
            fresh_until = last_successful + timedelta(days=source_ttl_days(row))
        if fresh_until is None:
            return SourceFreshnessState.UNKNOWN.value, None
        state = (
            SourceFreshnessState.CURRENT.value
            if now <= fresh_until
            else SourceFreshnessState.STALE.value
        )
        return state, fresh_until.isoformat()

    @staticmethod
    def _evidence_freshness(
        row: dict[str, Any],
        *,
        current_source: dict[str, Any],
        now: datetime,
    ) -> SourceFreshnessState:
        effective_at = _dt(row.get("effective_at"))
        if effective_at is None:
            freshness = SourceFreshnessState.UNKNOWN
        else:
            freshness = (
                SourceFreshnessState.CURRENT
                if now - effective_at
                <= timedelta(days=source_ttl_days(current_source))
                else SourceFreshnessState.STALE
            )
        if (
            str(current_source["health_state"])
            == SourceHealthState.UNAVAILABLE.value
            or str(current_source["freshness_state"])
            == SourceFreshnessState.STALE.value
        ) and freshness == SourceFreshnessState.CURRENT:
            return SourceFreshnessState.STALE
        return freshness

    @staticmethod
    def _state_fingerprint(conn: sqlite3.Connection) -> str:
        sources = [
            tuple(row)
            for row in conn.execute(
                """
                SELECT id,health_state,freshness_state
                FROM cci_sources ORDER BY id
                """
            ).fetchall()
        ]
        evidence = [
            tuple(row)
            for row in conn.execute(
                """
                SELECT id,freshness_state,confidence
                FROM cci_evidence ORDER BY id
                """
            ).fetchall()
        ]
        mappings = [
            tuple(row)
            for row in conn.execute(
                """
                SELECT id,verdict,freshness_state
                FROM cci_mappings ORDER BY id
                """
            ).fetchall()
        ]
        snapshots = [
            tuple(row)
            for row in conn.execute(
                """
                SELECT id,sequence_no,regression_state,score_state,coverage_ratio
                FROM cci_snapshots ORDER BY subject_key,sequence_no,id
                """
            ).fetchall()
        ]
        return _sha256(
            {
                "sources": sources,
                "evidence": evidence,
                "mappings": mappings,
                "snapshots": snapshots,
            }
        )

    def _comparative_deltas(
        self,
        conn: sqlite3.Connection,
        *,
        actor: str,
        stamp: str,
    ) -> tuple[list[MaterialDelta], int]:
        created: list[MaterialDelta] = []
        deduped = 0

        mappings = conn.execute(
            """
            SELECT current.*, previous.verdict AS previous_verdict,
                   previous.freshness_state AS previous_freshness,
                   previous.dimensions_json AS previous_dimensions_json
            FROM cci_mappings current
            JOIN cci_mappings previous
              ON previous.id = current.supersedes_mapping_id
            ORDER BY current.created_at,current.id
            """
        ).fetchall()
        for raw in mappings:
            item = dict(raw)
            before = {
                "verdict": str(item["previous_verdict"]),
                "freshness_state": str(item["previous_freshness"]),
                "dimensions_json": str(item["previous_dimensions_json"]),
            }
            after = {
                "verdict": str(item["verdict"]),
                "freshness_state": str(item["freshness_state"]),
                "dimensions_json": str(item["dimensions_json"]),
            }
            if before == after:
                continue
            delta, was_created = self._persist_delta_conn(
                conn,
                delta_type=MaterialDeltaType.MAPPING_CHANGE,
                material=True,
                actor=actor,
                created_at=stamp,
                mapping_id=str(item["id"]),
                before_state=before,
                after_state=after,
                reason="Superseding mapping changed a material comparison state.",
                revalidation_rule_id="CCI_RECALCULATE_SCORE",
                revalidation_due_at=stamp,
            )
            if was_created:
                created.append(delta)
            else:
                deduped += 1

        snapshots = conn.execute(
            """
            SELECT snap.*, score.mapping_id
            FROM cci_snapshots snap
            JOIN cci_scores score ON score.id = snap.score_id
            WHERE snap.sequence_no > 1
              AND snap.regression_state <> 'UNCHANGED'
            ORDER BY snap.created_at,snap.id
            """
        ).fetchall()
        for raw in snapshots:
            item = dict(raw)
            previous = conn.execute(
                "SELECT * FROM cci_snapshots WHERE id = ?",
                (item["previous_snapshot_id"],),
            ).fetchone()
            if previous is None:
                continue
            score_before: dict[str, Any] = {
                "aggregate_score": previous["aggregate_score"],
                "coverage_ratio": float(previous["coverage_ratio"]),
                "score_state": str(previous["score_state"]),
            }
            score_after: dict[str, Any] = {
                "aggregate_score": item["aggregate_score"],
                "coverage_ratio": float(item["coverage_ratio"]),
                "score_state": str(item["score_state"]),
                "regression_state": str(item["regression_state"]),
            }
            delta, was_created = self._persist_delta_conn(
                conn,
                delta_type=MaterialDeltaType.SCORE_CHANGE,
                material=True,
                actor=actor,
                created_at=stamp,
                mapping_id=str(item["mapping_id"]),
                score_id=str(item["score_id"]),
                snapshot_id=str(item["id"]),
                before_state=score_before,
                after_state=score_after,
                reason=(
                    "Comparative score snapshot changed materially; "
                    f"regression={item['regression_state']}."
                ),
            )
            if was_created:
                created.append(delta)
            else:
                deduped += 1
        return created, deduped

    def sweep(
        self,
        *,
        actor: str,
        now: datetime | None = None,
    ) -> FreshnessSweepResult:
        swept_at = now or self._now()
        if swept_at.tzinfo is None:
            swept_at = swept_at.replace(tzinfo=UTC)
        stamp = swept_at.isoformat()
        source_updates = 0
        evidence_updates = 0
        claim_ids: set[str] = set()
        created: list[MaterialDelta] = []
        deduped = 0
        scheduled = 0

        with self.db._write() as conn:
            sources = conn.execute("SELECT * FROM cci_sources ORDER BY id").fetchall()
            for raw in sources:
                source = dict(raw)
                desired, computed_until = self._source_freshness(source, swept_at)
                current_until = str(source.get("fresh_until") or "")
                if (
                    desired == str(source["freshness_state"])
                    and (
                        computed_until is None
                        or current_until == computed_until
                    )
                ):
                    continue
                before = self._source_state(source)
                conn.execute(
                    """
                    UPDATE cci_sources
                    SET freshness_state = ?, fresh_until = COALESCE(?, fresh_until),
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (desired, computed_until, stamp, source["id"]),
                )
                source_updates += 1
                after = {
                    "health_state": str(source["health_state"]),
                    "freshness_state": desired,
                }
                if before != after:
                    rule = (
                        "CCI_REFRESH_SOURCE"
                        if desired != SourceFreshnessState.CURRENT.value
                        else None
                    )
                    delta, was_created = self._persist_delta_conn(
                        conn,
                        delta_type=MaterialDeltaType.SOURCE_FRESHNESS,
                        material=True,
                        actor=actor,
                        created_at=stamp,
                        source_id=str(source["id"]),
                        before_state=before,
                        after_state=after,
                        reason="Frozen source TTL changed the persisted freshness state.",
                        revalidation_rule_id=rule,
                        revalidation_due_at=stamp if rule else None,
                    )
                    if was_created:
                        created.append(delta)
                        scheduled += int(rule is not None)
                    else:
                        deduped += 1

            evidence_rows = conn.execute(
                """
                SELECT e.*, c.classification AS claim_classification,
                       s.health_state AS current_source_health,
                       s.freshness_state AS current_source_freshness,
                       s.access_class AS current_source_access,
                       s.source_type AS current_source_type
                FROM cci_evidence e
                JOIN cci_claims c ON c.id = e.claim_id
                JOIN cci_sources s ON s.id = e.source_id
                ORDER BY e.id
                """
            ).fetchall()
            for raw in evidence_rows:
                row = dict(raw)
                current_source = {
                    "health_state": row["current_source_health"],
                    "freshness_state": row["current_source_freshness"],
                    "access_class": row["current_source_access"],
                    "source_type": row["current_source_type"],
                }
                freshness = self._evidence_freshness(
                    row,
                    current_source=current_source,
                    now=swept_at,
                )
                confidence, band = derive_evidence_confidence(
                    ClaimClassification(str(row["claim_classification"])),
                    SourceAccessClass(str(row["source_access_class"])),
                    EvidenceExtractionMethod(str(row["extraction_method"])),
                    freshness,
                )
                if (
                    freshness.value == str(row["freshness_state"])
                    and abs(confidence - float(row["confidence"])) <= 0.000001
                ):
                    continue
                evidence_before: dict[str, Any] = {
                    "freshness_state": str(row["freshness_state"]),
                    "confidence": float(row["confidence"]),
                    "confidence_band": str(row["confidence_band"]),
                }
                evidence_after: dict[str, Any] = {
                    "freshness_state": freshness.value,
                    "confidence": confidence,
                    "confidence_band": band.value,
                }
                conn.execute(
                    """
                    UPDATE cci_evidence
                    SET freshness_state = ?, confidence = ?, confidence_band = ?
                    WHERE id = ?
                    """,
                    (freshness.value, confidence, band.value, row["id"]),
                )
                evidence_updates += 1
                claim_ids.add(str(row["claim_id"]))
                rule = (
                    "CCI_REVALIDATE_STALE_OR_UNKNOWN"
                    if freshness != SourceFreshnessState.CURRENT
                    else None
                )
                delta, was_created = self._persist_delta_conn(
                    conn,
                    delta_type=MaterialDeltaType.EVIDENCE_FRESHNESS,
                    material=True,
                    actor=actor,
                    created_at=stamp,
                    source_id=str(row["source_id"]),
                    evidence_id=str(row["id"]),
                    before_state=evidence_before,
                    after_state=evidence_after,
                    reason=(
                        "Evidence freshness/confidence changed under frozen TTL/source-health "
                        "policy; this is not capability absence."
                    ),
                    revalidation_rule_id=rule,
                    revalidation_due_at=stamp if rule else None,
                )
                if was_created:
                    created.append(delta)
                    scheduled += int(rule is not None)
                else:
                    deduped += 1

            for claim_id in sorted(claim_ids):
                self.db._recompute_cci_claim_conn(conn, claim_id)

            comparative, comparative_deduped = self._comparative_deltas(
                conn,
                actor=actor,
                stamp=stamp,
            )
            created.extend(comparative)
            deduped += comparative_deduped
            scheduled += sum(
                1 for item in comparative if item.revalidation_rule_id is not None
            )

            material_created = sum(1 for item in created if item.material)
            unresolved = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM cci_sources
                    WHERE health_state IN ('DEGRADED','UNAVAILABLE')
                       OR freshness_state = 'STALE'
                    """
                ).fetchone()[0]
            ) + int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM cci_evidence
                    WHERE freshness_state IN ('STALE','EXPIRED')
                    """
                ).fetchone()[0]
            )

            saturation_state = FreshnessSaturationState.ACTIVE
            no_yield_pivots = 0
            if material_created == 0 and unresolved == 0:
                no_yield_pivots = len(self.PIVOTS)
                saturation_state = FreshnessSaturationState.SATURATED
                fingerprint = self._state_fingerprint(conn)
                saturation, was_created = self._persist_delta_conn(
                    conn,
                    delta_type=MaterialDeltaType.SATURATION,
                    material=False,
                    actor=actor,
                    created_at=stamp,
                    before_state={"state_fingerprint": fingerprint},
                    after_state={
                        "state_fingerprint": fingerprint,
                        "no_yield_pivots": no_yield_pivots,
                    },
                    reason=(
                        "Three independent Phase 7 pivots produced no material delta "
                        "and no stale/unavailable revalidation remains."
                    ),
                    saturation_state=FreshnessSaturationState.SATURATED,
                )
                if was_created:
                    created.append(saturation)
                else:
                    deduped += 1

        return FreshnessSweepResult(
            swept_at=swept_at,
            source_updates=source_updates,
            evidence_updates=evidence_updates,
            claim_updates=len(claim_ids),
            created_material_deltas=sum(1 for item in created if item.material),
            deduplicated_deltas=deduped,
            scheduled_revalidations=scheduled,
            no_yield_pivots=no_yield_pivots,
            saturation_state=saturation_state,
            deltas=created[:100],
            schema_version=SCHEMA_VERSION,
        )

    def list(
        self,
        *,
        material_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> MaterialDeltaPage:
        bounded_limit = max(1, min(int(limit), 200))
        bounded_offset = max(0, int(offset))
        with self.db._read() as conn:
            if material_only:
                total = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM cci_material_deltas WHERE material = 1"
                    ).fetchone()[0]
                )
                rows = conn.execute(
                    """
                    SELECT * FROM cci_material_deltas
                    WHERE material = 1
                    ORDER BY created_at DESC,id LIMIT ? OFFSET ?
                    """,
                    (bounded_limit, bounded_offset),
                ).fetchall()
            else:
                total = int(
                    conn.execute("SELECT COUNT(*) FROM cci_material_deltas").fetchone()[0]
                )
                rows = conn.execute(
                    """
                    SELECT * FROM cci_material_deltas
                    ORDER BY created_at DESC,id LIMIT ? OFFSET ?
                    """,
                    (bounded_limit, bounded_offset),
                ).fetchall()
        return MaterialDeltaPage(
            items=[self._delta(dict(row)) for row in rows],
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
        )

    def summary(self) -> MaterialDeltaSummary:
        with self.db._read() as conn:
            total = int(
                conn.execute("SELECT COUNT(*) FROM cci_material_deltas").fetchone()[0]
            )
            material = int(
                conn.execute(
                    "SELECT COUNT(*) FROM cci_material_deltas WHERE material = 1"
                ).fetchone()[0]
            )
            scheduled = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM cci_material_deltas
                    WHERE revalidation_due_at IS NOT NULL
                    """
                ).fetchone()[0]
            )
            saturation = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM cci_material_deltas
                    WHERE delta_type = 'SATURATION'
                    """
                ).fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT delta_type,COUNT(*) FROM cci_material_deltas
                GROUP BY delta_type ORDER BY delta_type
                """
            ).fetchall()
        return MaterialDeltaSummary(
            total_deltas=total,
            material_deltas=material,
            scheduled_revalidations=scheduled,
            saturation_markers=saturation,
            by_type={str(row[0]): int(row[1]) for row in rows},
            schema_version=SCHEMA_VERSION,
        )
