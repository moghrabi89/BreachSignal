"""CCI Phase 8 evidence-backed roadmap candidate generation and human review."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

from backend.adaptive.planner import (
    CCI_ROADMAP_WORKER,
    PlannerScoring,
    PolicyGate,
    RuleCandidate,
)
from backend.cci.contracts import (
    CandidateDecisionType,
    RoadmapCandidate,
    RoadmapCandidateDecision,
    RoadmapCandidateDecisionRequest,
    RoadmapCandidatePage,
    RoadmapCandidateStatus,
    RoadmapCandidateSummary,
    RoadmapDecisionResult,
    RoadmapGenerationRequest,
    RoadmapGenerationResult,
    RoadmapPolicyState,
    RoadmapReproducibilityState,
)
from backend.database import SCHEMA_VERSION, Database


class RoadmapReferenceError(ValueError):
    pass


class RoadmapConflictError(ValueError):
    pass


class RoadmapPolicyError(ValueError):
    pass


_CRITICAL_DIMENSIONS = {
    "EVIDENCE_OUTPUT",
    "SAFETY_GOVERNANCE",
    "STOP_CONDITION",
    "RETEST_BEHAVIOR",
}


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _json_list(value: Any) -> list[str]:
    if not value:
        return []
    try:
        parsed = json.loads(str(value))
    except (TypeError, ValueError):
        return []
    if not isinstance(parsed, list):
        return []
    return [str(item) for item in parsed if str(item)]


def _json_dict_list(value: Any) -> list[dict[str, Any]]:
    if not value:
        return []
    try:
        parsed = json.loads(str(value))
    except (TypeError, ValueError):
        return []
    if not isinstance(parsed, list):
        return []
    return [dict(item) for item in parsed if isinstance(item, dict)]


class RoadmapCandidateService:
    """Deterministic Phase 8 planner. It never authorizes engineering execution."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.policy_gate = PolicyGate()
        self.planner_scoring = PlannerScoring()

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    @staticmethod
    def _decision_from_row(
        row: sqlite3.Row | dict[str, Any],
    ) -> RoadmapCandidateDecision:
        item = dict(row)
        return RoadmapCandidateDecision.model_validate(
            {
                **item,
                "implementation_authorized": bool(item["implementation_authorized"]),
            }
        )

    def _candidate_from_row(
        self,
        conn: sqlite3.Connection,
        row: sqlite3.Row | dict[str, Any],
    ) -> RoadmapCandidate:
        item = dict(row)
        decisions = conn.execute(
            """
            SELECT * FROM cci_candidate_decisions
            WHERE candidate_id = ? ORDER BY sequence_no
            """,
            (item["id"],),
        ).fetchall()
        return RoadmapCandidate.model_validate(
            {
                "id": str(item["id"]),
                "natural_key": str(item["natural_key"]),
                "subject_key": str(item["subject_key"]),
                "reference_capability_id": str(item["reference_capability_id"]),
                "breachsignal_capability_ids": _json_list(
                    item["breachsignal_capability_ids_json"]
                ),
                "mapping_id": str(item["mapping_id"]),
                "score_id": item["score_id"],
                "material_delta_ids": _json_list(item["material_delta_ids_json"]),
                "evidence_ids": _json_list(item["evidence_ids_json"]),
                "benchmark_run_ids": _json_list(item["benchmark_run_ids_json"]),
                "verdict": str(item["verdict"]),
                "impact_score": float(item["impact_score"]),
                "confidence": float(item["confidence"]),
                "confidence_band": str(item["confidence_band"]),
                "reproducibility_state": str(item["reproducibility_state"]),
                "estimated_cost_score": float(item["estimated_cost_score"]),
                "risk_score": float(item["risk_score"]),
                "priority_score": float(item["priority_score"]),
                "policy_state": str(item["policy_state"]),
                "policy_reasons": _json_list(item["policy_reasons_json"]),
                "planner_rule_id": str(item["planner_rule_id"]),
                "planner_trace": json.loads(str(item["planner_trace_json"])),
                "status": str(item["status"]),
                "implementation_authorized": bool(item["implementation_authorized"]),
                "created_by": str(item["created_by"]),
                "created_at": str(item["created_at"]),
                "updated_at": str(item["updated_at"]),
                "decisions": [self._decision_from_row(value) for value in decisions],
            }
        )

    @staticmethod
    def _active_mapping_rows(
        conn: sqlite3.Connection,
        *,
        mapping_id: str | None,
        limit: int,
    ) -> list[sqlite3.Row]:
        clauses = [
            "m.verdict IN ('GAP','PARTIAL')",
            "NOT EXISTS (SELECT 1 FROM cci_mappings newer "
            "WHERE newer.supersedes_mapping_id = m.id)",
        ]
        params: list[Any] = []
        if mapping_id:
            clauses.append("m.id = ?")
            params.append(mapping_id)
        params.append(limit)
        return conn.execute(
            f"""
            SELECT m.* FROM cci_mappings m
            WHERE {" AND ".join(clauses)}
            ORDER BY m.created_at DESC,m.id
            LIMIT ?
            """,
            tuple(params),
        ).fetchall()

    @staticmethod
    def _latest_score(conn: sqlite3.Connection, mapping_id: str) -> sqlite3.Row | None:
        return conn.execute(
            """
            SELECT * FROM cci_scores
            WHERE mapping_id = ?
            ORDER BY created_at DESC,id DESC LIMIT 1
            """,
            (mapping_id,),
        ).fetchone()

    @staticmethod
    def _material_delta_ids(
        conn: sqlite3.Connection,
        mapping_id: str,
        score_id: str | None,
    ) -> list[str]:
        if score_id:
            rows = conn.execute(
                """
                SELECT id FROM cci_material_deltas
                WHERE material = 1 AND (mapping_id = ? OR score_id = ?)
                ORDER BY created_at,id
                """,
                (mapping_id, score_id),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id FROM cci_material_deltas
                WHERE material = 1 AND mapping_id = ?
                ORDER BY created_at,id
                """,
                (mapping_id,),
            ).fetchall()
        return [str(row[0]) for row in rows]

    @staticmethod
    def _evidence_gate(
        conn: sqlite3.Connection,
        evidence_ids: list[str],
    ) -> tuple[list[str], bool]:
        reasons: list[str] = []
        if not evidence_ids:
            return ["No persisted supporting evidence backs this comparison."], False
        placeholders = ",".join("?" for _ in evidence_ids)
        rows = conn.execute(
            f"""
            SELECT e.id,e.freshness_state,e.confidence,e.extraction_method,
                   c.classification,c.contradiction_state
            FROM cci_evidence e
            JOIN cci_claims c ON c.id = e.claim_id
            WHERE e.id IN ({placeholders})
            """,
            tuple(evidence_ids),
        ).fetchall()
        if len(rows) != len(set(evidence_ids)):
            reasons.append("One or more supporting evidence IDs cannot be read back.")
        reproduced = False
        for row in rows:
            if str(row["freshness_state"]) != "CURRENT":
                reasons.append(f"Evidence {row['id']} is not CURRENT.")
            if float(row["confidence"]) < 0.70:
                reasons.append(f"Evidence {row['id']} confidence is below 0.70.")
            if str(row["contradiction_state"]) == "OPEN":
                reasons.append(f"Evidence claim for {row['id']} has an open contradiction.")
            if (
                str(row["extraction_method"]) == "REPRODUCED_FIXTURE"
                and str(row["classification"]) == "REPRODUCED_BEHAVIOR"
            ):
                reproduced = True
        return reasons, reproduced

    @staticmethod
    def _benchmark_reproducibility(
        conn: sqlite3.Connection,
        run_ids: list[str],
        evidence_reproduced: bool,
    ) -> RoadmapReproducibilityState:
        if run_ids:
            placeholders = ",".join("?" for _ in run_ids)
            rows = conn.execute(
                f"""
                SELECT r.id,r.status,r.reproduced_against_run_id,
                       result.expected_outcome_match
                FROM cci_benchmark_runs r
                JOIN cci_benchmark_results result ON result.run_id = r.id
                WHERE r.id IN ({placeholders})
                """,
                tuple(run_ids),
            ).fetchall()
            if any(
                str(row["status"]) == "COMPLETED"
                and bool(row["expected_outcome_match"])
                and row["reproduced_against_run_id"] is not None
                for row in rows
            ):
                return RoadmapReproducibilityState.REPRODUCED_BENCHMARK
            if any(
                str(row["status"]) == "COMPLETED"
                and bool(row["expected_outcome_match"])
                for row in rows
            ):
                return RoadmapReproducibilityState.SINGLE_RUN
        if evidence_reproduced:
            return RoadmapReproducibilityState.REPRODUCED_EVIDENCE
        return RoadmapReproducibilityState.NOT_TESTED

    @staticmethod
    def _metrics(
        dimensions: list[dict[str, Any]],
        verdict: str,
    ) -> tuple[float, float, float, bool]:
        material_gaps = [
            item
            for item in dimensions
            if bool(item.get("material", False))
            and str(item.get("state", "")) in {"ABSENT_VERIFIED", "PARTIAL"}
        ]
        absent = sum(
            1 for item in material_gaps if str(item.get("state")) == "ABSENT_VERIFIED"
        )
        partial = sum(1 for item in material_gaps if str(item.get("state")) == "PARTIAL")
        critical = sum(
            1
            for item in material_gaps
            if str(item.get("dimension", "")) in _CRITICAL_DIMENSIONS
        )
        names = {str(item.get("dimension", "")) for item in material_gaps}
        impact = min(
            100.0,
            (55.0 if verdict == "GAP" else 40.0)
            + absent * 5.0
            + partial * 3.0
            + critical * 10.0,
        )
        cost = min(
            100.0,
            20.0
            + (absent + partial) * 8.0
            + (10.0 if "EXECUTION_MECHANISM" in names else 0.0),
        )
        risk = min(
            100.0,
            15.0
            + critical * 5.0
            + (20.0 if "SAFETY_GOVERNANCE" in names else 0.0)
            + (10.0 if "EXECUTION_MECHANISM" in names else 0.0),
        )
        return impact, cost, risk, bool(material_gaps)

    def _build_candidate_payload(
        self,
        conn: sqlite3.Connection,
        mapping: sqlite3.Row,
        *,
        actor: str,
        stamp: str,
    ) -> dict[str, Any] | None:
        item = dict(mapping)
        dimensions = _json_dict_list(item["dimensions_json"])
        impact, cost, risk, material_gap = self._metrics(
            dimensions, str(item["verdict"])
        )
        if not material_gap:
            return None

        score = self._latest_score(conn, str(item["id"]))
        score_id = str(score["id"]) if score is not None else None
        evidence_ids = _json_list(item["supporting_evidence_ids_json"])
        benchmark_run_ids = _json_list(item["benchmark_ids_json"])
        evidence_reasons, evidence_reproduced = self._evidence_gate(conn, evidence_ids)
        reproducibility = self._benchmark_reproducibility(
            conn, benchmark_run_ids, evidence_reproduced
        )
        delta_ids = self._material_delta_ids(conn, str(item["id"]), score_id)
        breachsignal_ids = _json_list(item["breachsignal_capability_ids_json"])
        subject_key = (
            str(item["reference_capability_id"])
            + "::"
            + ",".join(sorted(breachsignal_ids))
        )

        rule_candidate = RuleCandidate(
            rule_id="CCI_CREATE_ROADMAP_CANDIDATE",
            trigger=f"material {item['verdict']} comparison requires governed roadmap triage",
            action_type="CCI_CREATE_ROADMAP_CANDIDATE",
            collector_name=CCI_ROADMAP_WORKER,
            target=subject_key,
            hypothesis_id=None,
            target_entity_id=None,
            evidence_strength=float(item["confidence"]) * 25.0,
            novelty=20.0,
            expected_information_gain=min(20.0, impact / 5.0),
            execution_cost=min(15.0, cost * 0.15),
            policy_risk=min(25.0, risk * 0.25),
            policy_class="ANALYSIS_ONLY",
        )
        planner_score, components = self.planner_scoring.score(
            rule_candidate,
            criticality="HIGH",
            no_material_delta=False,
        )
        base_allowed, base_reason = self.policy_gate.evaluate(
            rule_candidate,
            {
                "profile": "LOCAL_SAFE",
                "allowed_collectors": [],
                "external_submission_allowed": False,
            },
        )

        policy_reasons = list(evidence_reasons)
        if not base_allowed:
            policy_reasons.append(base_reason)
        if str(item["freshness_state"]) != "CURRENT":
            policy_reasons.append("Mapping is not CURRENT.")
        if bool(item["material_contradiction_open"]):
            policy_reasons.append("Mapping has an open material contradiction.")
        if float(item["confidence"]) < 0.70:
            policy_reasons.append("Mapping confidence is below 0.70.")
        if score is None:
            policy_reasons.append("No Phase 6 comparative score exists for this mapping.")
        else:
            blockers = _json_list(score["critical_blockers_json"])
            if str(score["score_state"]) == "BLOCKED_UNVERIFIED" or blockers:
                policy_reasons.append(
                    "Comparative score retains unverified critical dimensions."
                )
            if str(score["score_state"]) == "NOT_APPLICABLE":
                policy_reasons.append("Comparative score is NOT_APPLICABLE.")
        if reproducibility not in {
            RoadmapReproducibilityState.REPRODUCED_BENCHMARK,
            RoadmapReproducibilityState.REPRODUCED_EVIDENCE,
        }:
            policy_reasons.append(
                "Material comparison is not independently reproducible yet."
            )

        policy_state = (
            RoadmapPolicyState.PASS
            if not policy_reasons
            else RoadmapPolicyState.BLOCKED
        )
        candidate_status = (
            RoadmapCandidateStatus.PENDING_REVIEW
            if policy_state == RoadmapPolicyState.PASS
            else RoadmapCandidateStatus.POLICY_BLOCKED
        )
        trace: dict[str, Any] = {
            "rule_id": rule_candidate.rule_id,
            "worker": CCI_ROADMAP_WORKER,
            "execution_authorized": False,
            "implementation_authorized": False,
            "input": {
                "mapping_id": str(item["id"]),
                "score_id": score_id,
                "material_delta_ids": delta_ids,
                "evidence_ids": evidence_ids,
                "benchmark_run_ids": benchmark_run_ids,
            },
            "metrics": {
                "impact_score": impact,
                "estimated_cost_score": cost,
                "risk_score": risk,
                "planner_score": planner_score,
                "planner_components": components,
            },
            "policy_gate": {
                "base_allowed": base_allowed,
                "base_reason": base_reason,
                "evidence_policy_state": policy_state.value,
                "reasons": policy_reasons,
            },
        }
        identity = {
            "subject_key": subject_key,
            "mapping_id": str(item["id"]),
            "score_id": score_id or "",
            "material_delta_ids": delta_ids,
            "evidence_ids": sorted(evidence_ids),
            "benchmark_run_ids": sorted(benchmark_run_ids),
            "policy_state": policy_state.value,
            "reproducibility_state": reproducibility.value,
        }
        natural_key = _sha256(identity)
        return {
            "id": f"cci-roadmap-{natural_key[:20]}",
            "natural_key": natural_key,
            "subject_key": subject_key,
            "reference_capability_id": str(item["reference_capability_id"]),
            "breachsignal_capability_ids_json": _canonical_json(breachsignal_ids),
            "mapping_id": str(item["id"]),
            "score_id": score_id,
            "material_delta_ids_json": _canonical_json(delta_ids),
            "evidence_ids_json": _canonical_json(evidence_ids),
            "benchmark_run_ids_json": _canonical_json(benchmark_run_ids),
            "verdict": str(item["verdict"]),
            "impact_score": impact,
            "confidence": float(item["confidence"]),
            "confidence_band": str(item["confidence_band"]),
            "reproducibility_state": reproducibility.value,
            "estimated_cost_score": cost,
            "risk_score": risk,
            "priority_score": planner_score,
            "policy_state": policy_state.value,
            "policy_reasons_json": _canonical_json(policy_reasons),
            "planner_rule_id": rule_candidate.rule_id,
            "planner_trace_json": _canonical_json(trace),
            "status": candidate_status.value,
            "implementation_authorized": 0,
            "created_by": actor,
            "created_at": stamp,
            "updated_at": stamp,
        }

    @staticmethod
    def _append_decision_conn(
        conn: sqlite3.Connection,
        *,
        candidate_id: str,
        decision: CandidateDecisionType,
        resulting_status: RoadmapCandidateStatus,
        rationale: str,
        actor: str,
        stamp: str,
    ) -> RoadmapCandidateDecision:
        sequence_no = int(
            conn.execute(
                """
                SELECT COALESCE(MAX(sequence_no),0) + 1
                FROM cci_candidate_decisions WHERE candidate_id = ?
                """,
                (candidate_id,),
            ).fetchone()[0]
        )
        decision_key = hashlib.sha256(
            f"{candidate_id}:{sequence_no}:{decision.value}".encode("utf-8")
        ).hexdigest()
        decision_id = f"cci-decision-{decision_key[:20]}"
        conn.execute(
            """
            INSERT INTO cci_candidate_decisions (
                id,candidate_id,sequence_no,decision,resulting_status,rationale,
                implementation_authorized,decided_by,decided_at
            ) VALUES (?,?,?,?,?,?,0,?,?)
            """,
            (
                decision_id,
                candidate_id,
                sequence_no,
                decision.value,
                resulting_status.value,
                rationale,
                actor,
                stamp,
            ),
        )
        conn.execute(
            """
            UPDATE cci_roadmap_candidates
            SET status = ?, implementation_authorized = 0, updated_at = ?
            WHERE id = ?
            """,
            (resulting_status.value, stamp, candidate_id),
        )
        row = conn.execute(
            "SELECT * FROM cci_candidate_decisions WHERE id = ?",
            (decision_id,),
        ).fetchone()
        if row is None:
            raise RuntimeError("CCI candidate decision persistence failed.")
        return RoadmapCandidateService._decision_from_row(row)

    def _close_other_subject_candidates(
        self,
        conn: sqlite3.Connection,
        *,
        subject_key: str,
        keep_natural_key: str,
        actor: str,
        stamp: str,
    ) -> int:
        rows = conn.execute(
            """
            SELECT id FROM cci_roadmap_candidates
            WHERE subject_key = ? AND natural_key <> ?
              AND status IN ('PENDING_REVIEW','POLICY_BLOCKED','DEFERRED')
            """,
            (subject_key, keep_natural_key),
        ).fetchall()
        for row in rows:
            self._append_decision_conn(
                conn,
                candidate_id=str(row["id"]),
                decision=CandidateDecisionType.CLOSE_STALE,
                resulting_status=RoadmapCandidateStatus.CLOSED_STALE,
                rationale=(
                    "Superseded by a newer evidence/material-delta identity for the same "
                    "capability subject."
                ),
                actor=actor,
                stamp=stamp,
            )
        return len(rows)

    def _close_inactive_candidates(
        self,
        conn: sqlite3.Connection,
        *,
        actor: str,
        stamp: str,
    ) -> int:
        rows = conn.execute(
            """
            SELECT candidate.id
            FROM cci_roadmap_candidates candidate
            JOIN cci_mappings mapping ON mapping.id = candidate.mapping_id
            WHERE candidate.status IN ('PENDING_REVIEW','POLICY_BLOCKED','DEFERRED')
              AND (
                mapping.verdict NOT IN ('GAP','PARTIAL')
                OR EXISTS (
                    SELECT 1 FROM cci_mappings newer
                    WHERE newer.supersedes_mapping_id = mapping.id
                )
              )
            """
        ).fetchall()
        for row in rows:
            self._append_decision_conn(
                conn,
                candidate_id=str(row["id"]),
                decision=CandidateDecisionType.CLOSE_STALE,
                resulting_status=RoadmapCandidateStatus.CLOSED_STALE,
                rationale="Underlying mapping is no longer the active GAP/PARTIAL comparison.",
                actor=actor,
                stamp=stamp,
            )
        return len(rows)

    def generate(
        self,
        request: RoadmapGenerationRequest,
        *,
        actor: str,
    ) -> RoadmapGenerationResult:
        stamp = self._now()
        generated = 0
        deduplicated = 0
        stale_closed = 0
        candidate_ids: list[str] = []

        with self.db._write() as conn:
            mappings = self._active_mapping_rows(
                conn,
                mapping_id=request.mapping_id,
                limit=request.limit,
            )
            if request.mapping_id and not mappings:
                exists = conn.execute(
                    "SELECT id FROM cci_mappings WHERE id = ?",
                    (request.mapping_id,),
                ).fetchone()
                if exists is None:
                    raise RoadmapReferenceError("CCI mapping not found.")
                raise RoadmapPolicyError(
                    "Mapping is not an active GAP/PARTIAL comparison."
                )

            stale_closed += self._close_inactive_candidates(
                conn, actor=actor, stamp=stamp
            )
            for mapping in mappings:
                payload = self._build_candidate_payload(
                    conn, mapping, actor=actor, stamp=stamp
                )
                if payload is None:
                    continue
                stale_closed += self._close_other_subject_candidates(
                    conn,
                    subject_key=str(payload["subject_key"]),
                    keep_natural_key=str(payload["natural_key"]),
                    actor=actor,
                    stamp=stamp,
                )
                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO cci_roadmap_candidates (
                        id,natural_key,subject_key,reference_capability_id,
                        breachsignal_capability_ids_json,mapping_id,score_id,
                        material_delta_ids_json,evidence_ids_json,benchmark_run_ids_json,
                        verdict,impact_score,confidence,confidence_band,
                        reproducibility_state,estimated_cost_score,risk_score,
                        priority_score,policy_state,policy_reasons_json,
                        planner_rule_id,planner_trace_json,status,
                        implementation_authorized,created_by,created_at,updated_at
                    ) VALUES (
                        :id,:natural_key,:subject_key,:reference_capability_id,
                        :breachsignal_capability_ids_json,:mapping_id,:score_id,
                        :material_delta_ids_json,:evidence_ids_json,:benchmark_run_ids_json,
                        :verdict,:impact_score,:confidence,:confidence_band,
                        :reproducibility_state,:estimated_cost_score,:risk_score,
                        :priority_score,:policy_state,:policy_reasons_json,
                        :planner_rule_id,:planner_trace_json,:status,
                        :implementation_authorized,:created_by,:created_at,:updated_at
                    )
                    """,
                    payload,
                )
                generated += int(cursor.rowcount == 1)
                deduplicated += int(cursor.rowcount == 0)
                candidate_ids.append(str(payload["id"]))

            candidates: list[RoadmapCandidate] = []
            for candidate_id in candidate_ids:
                row = conn.execute(
                    "SELECT * FROM cci_roadmap_candidates WHERE id = ?",
                    (candidate_id,),
                ).fetchone()
                if row is not None:
                    candidates.append(self._candidate_from_row(conn, row))

        return RoadmapGenerationResult(
            generated=generated,
            deduplicated=deduplicated,
            stale_closed=stale_closed,
            candidates=candidates,
            schema_version=SCHEMA_VERSION,
        )

    def _has_newer_material_state(
        self,
        conn: sqlite3.Connection,
        candidate: sqlite3.Row,
    ) -> bool:
        evidence_ids = _json_list(candidate["evidence_ids_json"])
        clauses = ["mapping_id = ?", "score_id = ?"]
        params: list[Any] = [candidate["mapping_id"], candidate["score_id"]]
        if evidence_ids:
            placeholders = ",".join("?" for _ in evidence_ids)
            clauses.append(f"evidence_id IN ({placeholders})")
            params.extend(evidence_ids)
        params.append(candidate["created_at"])
        return (
            conn.execute(
                f"""
                SELECT 1 FROM cci_material_deltas
                WHERE material = 1
                  AND ({" OR ".join(clauses)})
                  AND created_at > ?
                LIMIT 1
                """,
                tuple(params),
            ).fetchone()
            is not None
        )

    def decide(
        self,
        candidate_id: str,
        request: RoadmapCandidateDecisionRequest,
        *,
        actor: str,
    ) -> RoadmapDecisionResult:
        stamp = self._now()
        with self.db._write() as conn:
            row = conn.execute(
                "SELECT * FROM cci_roadmap_candidates WHERE id = ?",
                (candidate_id,),
            ).fetchone()
            if row is None:
                raise RoadmapReferenceError("CCI roadmap candidate not found.")
            current_status = str(row["status"])
            if current_status in {
                RoadmapCandidateStatus.APPROVED_FOR_ROADMAP.value,
                RoadmapCandidateStatus.REJECTED.value,
                RoadmapCandidateStatus.CLOSED_STALE.value,
            }:
                raise RoadmapConflictError(
                    f"Candidate is terminal in status {current_status}."
                )

            if request.decision == CandidateDecisionType.APPROVE_ROADMAP:
                if str(row["policy_state"]) != RoadmapPolicyState.PASS.value:
                    raise RoadmapPolicyError(
                        "Policy-blocked candidate cannot be approved for roadmap review."
                    )
                active = conn.execute(
                    """
                    SELECT 1 FROM cci_mappings mapping
                    WHERE mapping.id = ?
                      AND mapping.verdict IN ('GAP','PARTIAL')
                      AND NOT EXISTS (
                          SELECT 1 FROM cci_mappings newer
                          WHERE newer.supersedes_mapping_id = mapping.id
                      )
                    """,
                    (row["mapping_id"],),
                ).fetchone()
                if active is None or self._has_newer_material_state(conn, row):
                    raise RoadmapConflictError(
                        "Candidate state changed; regenerate roadmap candidates before approval."
                    )
                resulting_status = RoadmapCandidateStatus.APPROVED_FOR_ROADMAP
            elif request.decision == CandidateDecisionType.REJECT:
                resulting_status = RoadmapCandidateStatus.REJECTED
            elif request.decision == CandidateDecisionType.DEFER:
                resulting_status = RoadmapCandidateStatus.DEFERRED
            else:
                resulting_status = RoadmapCandidateStatus.CLOSED_STALE

            decision = self._append_decision_conn(
                conn,
                candidate_id=candidate_id,
                decision=request.decision,
                resulting_status=resulting_status,
                rationale=request.rationale,
                actor=actor,
                stamp=stamp,
            )
            updated = conn.execute(
                "SELECT * FROM cci_roadmap_candidates WHERE id = ?",
                (candidate_id,),
            ).fetchone()
            if updated is None:
                raise RuntimeError("CCI roadmap candidate disappeared after decision.")
            candidate = self._candidate_from_row(conn, updated)
        return RoadmapDecisionResult(candidate=candidate, decision=decision)

    def get(self, candidate_id: str) -> RoadmapCandidate | None:
        with self.db._read() as conn:
            row = conn.execute(
                "SELECT * FROM cci_roadmap_candidates WHERE id = ?",
                (candidate_id,),
            ).fetchone()
            return self._candidate_from_row(conn, row) if row is not None else None

    def list(
        self,
        *,
        status: RoadmapCandidateStatus | None = None,
        policy_state: RoadmapPolicyState | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> RoadmapCandidatePage:
        bounded_limit = max(1, min(int(limit), 200))
        bounded_offset = max(0, int(offset))
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if policy_state is not None:
            clauses.append("policy_state = ?")
            params.append(policy_state.value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.db._read() as conn:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM cci_roadmap_candidates{where}",
                    tuple(params),
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM cci_roadmap_candidates{where}
                ORDER BY priority_score DESC,created_at DESC,id
                LIMIT ? OFFSET ?
                """,
                tuple([*params, bounded_limit, bounded_offset]),
            ).fetchall()
            items = [self._candidate_from_row(conn, row) for row in rows]
        return RoadmapCandidatePage(
            items=items,
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
        )

    def summary(self) -> RoadmapCandidateSummary:
        with self.db._read() as conn:
            total = int(
                conn.execute("SELECT COUNT(*) FROM cci_roadmap_candidates").fetchone()[0]
            )
            approved = int(
                conn.execute(
                    "SELECT COUNT(*) FROM cci_roadmap_candidates "
                    "WHERE status = 'APPROVED_FOR_ROADMAP'"
                ).fetchone()[0]
            )
            blocked = int(
                conn.execute(
                    "SELECT COUNT(*) FROM cci_roadmap_candidates "
                    "WHERE policy_state = 'BLOCKED'"
                ).fetchone()[0]
            )
            implementation = int(
                conn.execute(
                    "SELECT COUNT(*) FROM cci_roadmap_candidates "
                    "WHERE implementation_authorized <> 0"
                ).fetchone()[0]
            )
            by_status = {
                str(row[0]): int(row[1])
                for row in conn.execute(
                    "SELECT status,COUNT(*) FROM cci_roadmap_candidates "
                    "GROUP BY status ORDER BY status"
                ).fetchall()
            }
            by_policy = {
                str(row[0]): int(row[1])
                for row in conn.execute(
                    "SELECT policy_state,COUNT(*) FROM cci_roadmap_candidates "
                    "GROUP BY policy_state ORDER BY policy_state"
                ).fetchall()
            }
        return RoadmapCandidateSummary(
            total_candidates=total,
            approved_for_roadmap=approved,
            policy_blocked=blocked,
            implementation_authorized_count=implementation,
            by_status=by_status,
            by_policy_state=by_policy,
            schema_version=SCHEMA_VERSION,
        )
