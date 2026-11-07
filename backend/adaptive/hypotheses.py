"""Deterministic hypothesis lifecycle for Adaptive Intelligence v1 Phase 3."""

from __future__ import annotations

import json
from enum import StrEnum
from typing import Any

from backend.adaptive.contracts import HypothesisStatus, HypothesisType, stable_adaptive_id
from backend.database import Database


class HypothesisTransitionError(ValueError):
    """Raised when a requested hypothesis transition violates the state machine."""


class EvidenceRelation(StrEnum):
    SUPPORTS = "SUPPORTS"
    WEAKENS = "WEAKENS"
    CONTRADICTS = "CONTRADICTS"
    CONFIRMS = "CONFIRMS"
    REJECTS = "REJECTS"
    SATURATES = "SATURATES"


class HypothesisEngine:
    BASE_CONFIDENCE = 0.50
    CLOSED_STATES = {HypothesisStatus.REJECTED.value, HypothesisStatus.SATURATED.value}
    LIVE_OR_MANUAL = {"LIVE", "MANUAL"}
    CONFIDENCE_EFFECT = {
        EvidenceRelation.SUPPORTS.value: 0.12,
        EvidenceRelation.WEAKENS.value: -0.08,
        EvidenceRelation.CONTRADICTS.value: -0.20,
        EvidenceRelation.CONFIRMS.value: 0.25,
        EvidenceRelation.REJECTS.value: -0.30,
        EvidenceRelation.SATURATES.value: 0.0,
    }
    VALID_TRANSITIONS = {
        HypothesisStatus.OPEN.value: {
            HypothesisStatus.OPEN.value,
            HypothesisStatus.SUPPORTED.value,
            HypothesisStatus.WEAKENED.value,
            HypothesisStatus.CONTRADICTED.value,
            HypothesisStatus.CONFIRMED.value,
            HypothesisStatus.REJECTED.value,
            HypothesisStatus.SATURATED.value,
        },
        HypothesisStatus.SUPPORTED.value: {
            HypothesisStatus.SUPPORTED.value,
            HypothesisStatus.WEAKENED.value,
            HypothesisStatus.CONTRADICTED.value,
            HypothesisStatus.CONFIRMED.value,
            HypothesisStatus.REJECTED.value,
            HypothesisStatus.SATURATED.value,
        },
        HypothesisStatus.WEAKENED.value: {
            HypothesisStatus.WEAKENED.value,
            HypothesisStatus.SUPPORTED.value,
            HypothesisStatus.CONTRADICTED.value,
            HypothesisStatus.CONFIRMED.value,
            HypothesisStatus.REJECTED.value,
            HypothesisStatus.SATURATED.value,
        },
        HypothesisStatus.CONTRADICTED.value: {
            HypothesisStatus.CONTRADICTED.value,
            HypothesisStatus.WEAKENED.value,
            HypothesisStatus.SUPPORTED.value,
            HypothesisStatus.CONFIRMED.value,
            HypothesisStatus.REJECTED.value,
            HypothesisStatus.SATURATED.value,
        },
        HypothesisStatus.CONFIRMED.value: {
            HypothesisStatus.CONFIRMED.value,
            HypothesisStatus.WEAKENED.value,
            HypothesisStatus.CONTRADICTED.value,
            HypothesisStatus.REJECTED.value,
            HypothesisStatus.SATURATED.value,
        },
        HypothesisStatus.REJECTED.value: {HypothesisStatus.REJECTED.value},
        HypothesisStatus.SATURATED.value: {HypothesisStatus.SATURATED.value},
    }

    def __init__(self, db: Database, actor: str = "SOC_AUTOMATION"):
        self.db = db
        self.actor = actor

    def create_hypothesis(
        self,
        *,
        run_id: str,
        target: str,
        hypothesis_type: HypothesisType | str,
        natural_key: str,
        statement: str,
    ) -> dict[str, Any]:
        hypothesis_type_value = str(hypothesis_type)
        if isinstance(hypothesis_type, HypothesisType):
            hypothesis_type_value = hypothesis_type.value
        hypothesis_id = stable_adaptive_id(
            "hypothesis",
            run_id,
            hypothesis_type_value,
            natural_key,
        )
        existing = self.db.get_hypothesis(hypothesis_id)
        record = self.db.create_hypothesis_record(
            {
                "id": hypothesis_id,
                "run_id": run_id,
                "target": target,
                "hypothesis_type": hypothesis_type_value,
                "natural_key": natural_key,
                "statement": statement,
                "status": HypothesisStatus.OPEN.value,
                "confidence": self.BASE_CONFIDENCE,
                "rationale": "Created from deterministic Phase 3 rule; awaiting evidence.",
            }
        )
        if not existing:
            self.db.add_audit_log(
                event_type="HYPOTHESIS_STATE_CHANGED",
                target_id=hypothesis_id,
                action_details=(
                    f"state=NONE->OPEN; type={hypothesis_type_value}; "
                    f"entity={natural_key}; run_id={run_id}."
                ),
                analyst_id=self.actor,
            )
        return record

    def support_hypothesis(
        self,
        hypothesis_id: str,
        evidence_link_id: str,
        *,
        weight: float = 1.0,
        reason: str = "Evidence supports the hypothesis.",
        material_new_evidence: bool = False,
    ) -> dict[str, Any]:
        return self._apply_evidence(
            hypothesis_id,
            evidence_link_id,
            EvidenceRelation.SUPPORTS,
            HypothesisStatus.SUPPORTED,
            weight=weight,
            reason=reason,
            material_new_evidence=material_new_evidence,
        )

    def weaken_hypothesis(
        self,
        hypothesis_id: str,
        evidence_link_id: str,
        *,
        weight: float = 1.0,
        reason: str = "Evidence weakens the hypothesis.",
        material_new_evidence: bool = False,
    ) -> dict[str, Any]:
        return self._apply_evidence(
            hypothesis_id,
            evidence_link_id,
            EvidenceRelation.WEAKENS,
            HypothesisStatus.WEAKENED,
            weight=weight,
            reason=reason,
            material_new_evidence=material_new_evidence,
        )

    def contradict_hypothesis(
        self,
        hypothesis_id: str,
        evidence_link_id: str,
        *,
        weight: float = 1.0,
        reason: str = "Evidence contradicts the hypothesis.",
        material_new_evidence: bool = False,
    ) -> dict[str, Any]:
        return self._apply_evidence(
            hypothesis_id,
            evidence_link_id,
            EvidenceRelation.CONTRADICTS,
            HypothesisStatus.CONTRADICTED,
            weight=weight,
            reason=reason,
            material_new_evidence=material_new_evidence,
        )

    def confirm_hypothesis(
        self,
        hypothesis_id: str,
        evidence_link_id: str,
        *,
        weight: float = 1.0,
        reason: str = "Independent evidence confirms the hypothesis.",
    ) -> dict[str, Any]:
        current = self._require_hypothesis(hypothesis_id)
        if str(current["status"]) in self.CLOSED_STATES:
            raise HypothesisTransitionError(
                "Rejected or saturated hypotheses must be reopened by new material evidence first"
            )

        evidence = self._require_evidence(hypothesis_id, evidence_link_id)
        origin = self._evidence_origin(evidence)
        if origin not in self.LIVE_OR_MANUAL:
            raise HypothesisTransitionError(
                "SIMULATED/NONE evidence cannot confirm a hypothesis"
            )

        existing = self.db.hypothesis_evidence_rows(hypothesis_id)
        supports = {
            str(row["evidence_link_id"])
            for row in existing
            if str(row["relationship_type"]) == EvidenceRelation.SUPPORTS.value
        }
        if not supports:
            raise HypothesisTransitionError(
                "Confirmation requires prior supporting evidence"
            )
        if evidence_link_id in supports:
            raise HypothesisTransitionError(
                "Confirmation requires evidence distinct from the supporting evidence"
            )

        return self._apply_evidence(
            hypothesis_id,
            evidence_link_id,
            EvidenceRelation.CONFIRMS,
            HypothesisStatus.CONFIRMED,
            weight=weight,
            reason=reason,
        )

    def reject_hypothesis(
        self,
        hypothesis_id: str,
        evidence_link_id: str,
        *,
        weight: float = 1.0,
        reason: str = "Evidence rejects the hypothesis.",
    ) -> dict[str, Any]:
        return self._apply_evidence(
            hypothesis_id,
            evidence_link_id,
            EvidenceRelation.REJECTS,
            HypothesisStatus.REJECTED,
            weight=weight,
            reason=reason,
        )

    def saturate_hypothesis(
        self,
        hypothesis_id: str,
        evidence_link_id: str,
        *,
        reason: str = "No justified additional evidence action remains.",
    ) -> dict[str, Any]:
        return self._apply_evidence(
            hypothesis_id,
            evidence_link_id,
            EvidenceRelation.SATURATES,
            HypothesisStatus.SATURATED,
            weight=1.0,
            reason=reason,
        )

    def generate_for_run(
        self,
        *,
        run_id: str,
        target: str,
        material_delta: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        snapshot = self.db.adaptive_graph_snapshot(run_id)
        if not snapshot.get("run"):
            raise ValueError("Unknown adaptive run")
        evidence_rows = self.db.adaptive_evidence_for_run(run_id)
        delta = material_delta or {}
        created: list[dict[str, Any]] = []

        created.extend(
            self._generate_new_subdomain_hypotheses(
                run_id=run_id,
                target=target,
                snapshot=snapshot,
                evidence_rows=evidence_rows,
                delta=delta,
            )
        )
        created.extend(
            self._generate_technology_hypotheses(
                run_id=run_id,
                target=target,
                snapshot=snapshot,
                evidence_rows=evidence_rows,
            )
        )
        created.extend(
            self._generate_dns_hypotheses(
                run_id=run_id,
                target=target,
                evidence_rows=evidence_rows,
            )
        )
        created.extend(
            self._generate_external_scan_hypotheses(
                run_id=run_id,
                target=target,
                evidence_rows=evidence_rows,
            )
        )
        surface_change = self._generate_surface_change_hypothesis(
            run_id=run_id,
            target=target,
            evidence_rows=evidence_rows,
            delta=delta,
        )
        if surface_change:
            created.append(surface_change)
        created.extend(
            self._generate_application_hypotheses(
                run_id=run_id,
                target=target,
                snapshot=snapshot,
                evidence_rows=evidence_rows,
                delta=delta,
            )
        )
        created.extend(
            self._generate_authorization_hypotheses(
                run_id=run_id,
                target=target,
                snapshot=snapshot,
                evidence_rows=evidence_rows,
                delta=delta,
            )
        )
        created.extend(
            self._generate_authenticated_app_hypotheses(
                run_id=run_id,
                target=target,
                snapshot=snapshot,
                evidence_rows=evidence_rows,
                delta=delta,
            )
        )
        created.extend(
            self._generate_dast_hypotheses(
                run_id=run_id,
                target=target,
                snapshot=snapshot,
                evidence_rows=evidence_rows,
                delta=delta,
            )
        )
        created.extend(
            self._generate_business_logic_hypotheses(
                run_id=run_id,
                target=target,
                snapshot=snapshot,
                evidence_rows=evidence_rows,
                delta=delta,
            )
        )
        created.extend(
            self._generate_exploitability_hypotheses(
                run_id=run_id,
                target=target,
                snapshot=snapshot,
                evidence_rows=evidence_rows,
                delta=delta,
            )
        )
        created.extend(
            self._generate_retest_hypotheses(
                run_id=run_id,
                target=target,
                snapshot=snapshot,
                evidence_rows=evidence_rows,
                delta=delta,
            )
        )

        # Return a canonical database readback rather than in-memory objects.
        return self.summaries_for_run(run_id)

    def summaries_for_run(self, run_id: str) -> list[dict[str, Any]]:
        summaries: list[dict[str, Any]] = []
        for row in self.db.list_hypotheses_for_run(run_id):
            summaries.append(
                {
                    "id": row["id"],
                    "state": row["status"],
                    "type": row["hypothesis_type"],
                    "target": row["target"],
                    "entity": row["natural_key"],
                    "confidence": round(float(row["confidence"]), 4),
                    "supporting_evidence_count": int(row["supporting_evidence_count"]),
                    "contradicting_evidence_count": int(row["contradicting_evidence_count"]),
                    "weakening_evidence_count": int(row["weakening_evidence_count"]),
                    "last_update": row["updated_at"],
                    "rationale": row["rationale"],
                }
            )
        return summaries

    def _apply_evidence(
        self,
        hypothesis_id: str,
        evidence_link_id: str,
        relation: EvidenceRelation,
        target_status: HypothesisStatus,
        *,
        weight: float,
        reason: str,
        material_new_evidence: bool = False,
    ) -> dict[str, Any]:
        if weight <= 0:
            raise ValueError("Evidence weight must be positive")

        current = self._require_hypothesis(hypothesis_id)
        current_status = str(current["status"])
        self._require_evidence(hypothesis_id, evidence_link_id)

        existing_relations = self.db.hypothesis_evidence_rows(hypothesis_id)
        if any(
            str(row["evidence_link_id"]) == evidence_link_id
            and str(row["relationship_type"]) == relation.value
            for row in existing_relations
        ):
            return self._summary(hypothesis_id)

        if current_status in self.CLOSED_STATES:
            if not material_new_evidence:
                raise HypothesisTransitionError(
                    "Rejected or saturated hypotheses are closed without explicit new material evidence"
                )
            previous_closed_status = current_status
            current = self.db.update_hypothesis_state(
                hypothesis_id,
                status=HypothesisStatus.OPEN.value,
                confidence=float(current["confidence"]),
                rationale=(
                    f"Reopened by explicit new material evidence {evidence_link_id}; "
                    f"previous state={current_status}."
                ),
            )
            current_status = HypothesisStatus.OPEN.value
            self.db.add_audit_log(
                event_type="HYPOTHESIS_STATE_CHANGED",
                target_id=hypothesis_id,
                action_details=(
                    f"state={previous_closed_status}->OPEN; "
                    f"evidence={evidence_link_id}; reason=material_new_evidence."
                ),
                analyst_id=self.actor,
            )

        if (
            current_status == HypothesisStatus.CONFIRMED.value
            and target_status == HypothesisStatus.SUPPORTED
        ):
            target_status = HypothesisStatus.CONFIRMED

        allowed = self.VALID_TRANSITIONS.get(current_status, set())
        if target_status.value not in allowed:
            raise HypothesisTransitionError(
                f"Invalid hypothesis transition {current_status} -> {target_status.value}"
            )

        inserted = self.db.add_hypothesis_evidence(
            hypothesis_id,
            evidence_link_id,
            relation.value,
            weight,
        )
        if not inserted:
            # Duplicate evidence is idempotent and must not rewrite state.
            return self._summary(hypothesis_id)

        confidence, explanation = self._recalculate_confidence(hypothesis_id)
        previous_status = current_status
        self.db.update_hypothesis_state(
            hypothesis_id,
            status=target_status.value,
            confidence=confidence,
            rationale=f"{reason} {explanation}",
        )
        if previous_status != target_status.value:
            self.db.add_audit_log(
                event_type="HYPOTHESIS_STATE_CHANGED",
                target_id=hypothesis_id,
                action_details=(
                    f"state={previous_status}->{target_status.value}; "
                    f"evidence={evidence_link_id}; relation={relation.value}."
                ),
                analyst_id=self.actor,
            )
        return self._summary(hypothesis_id)

    def _recalculate_confidence(self, hypothesis_id: str) -> tuple[float, str]:
        rows = self.db.hypothesis_evidence_rows(hypothesis_id)
        score = self.BASE_CONFIDENCE
        terms: list[str] = [f"base={self.BASE_CONFIDENCE:.2f}"]
        for relation in EvidenceRelation:
            relation_rows = [
                row for row in rows if str(row["relationship_type"]) == relation.value
            ]
            if not relation_rows:
                continue
            effect = self.CONFIDENCE_EFFECT[relation.value]
            weighted = sum(float(row["weight"]) for row in relation_rows)
            delta = effect * weighted
            score += delta
            terms.append(
                f"{relation.value}={len(relation_rows)} weight={weighted:.2f} delta={delta:+.2f}"
            )
        score = max(0.01, min(0.99, score))
        return score, "Confidence: " + "; ".join(terms) + f"; result={score:.2f}."

    def _summary(self, hypothesis_id: str) -> dict[str, Any]:
        hypothesis = self._require_hypothesis(hypothesis_id)
        rows = self.db.hypothesis_evidence_rows(hypothesis_id)
        supporting = sum(
            1
            for row in rows
            if str(row["relationship_type"])
            in {EvidenceRelation.SUPPORTS.value, EvidenceRelation.CONFIRMS.value}
        )
        contradicting = sum(
            1
            for row in rows
            if str(row["relationship_type"])
            in {EvidenceRelation.CONTRADICTS.value, EvidenceRelation.REJECTS.value}
        )
        weakening = sum(
            1
            for row in rows
            if str(row["relationship_type"]) == EvidenceRelation.WEAKENS.value
        )
        return {
            "id": hypothesis["id"],
            "state": hypothesis["status"],
            "type": hypothesis["hypothesis_type"],
            "target": hypothesis["target"],
            "entity": hypothesis["natural_key"],
            "confidence": round(float(hypothesis["confidence"]), 4),
            "supporting_evidence_count": supporting,
            "contradicting_evidence_count": contradicting,
            "weakening_evidence_count": weakening,
            "last_update": hypothesis["updated_at"],
            "rationale": hypothesis["rationale"],
        }

    def _require_hypothesis(self, hypothesis_id: str) -> dict[str, Any]:
        hypothesis = self.db.get_hypothesis(hypothesis_id)
        if not hypothesis:
            raise ValueError("Unknown hypothesis")
        return hypothesis

    def _require_evidence(
        self, hypothesis_id: str, evidence_link_id: str
    ) -> dict[str, Any]:
        hypothesis = self._require_hypothesis(hypothesis_id)
        rows = self.db.adaptive_evidence_for_run(str(hypothesis["run_id"]))
        evidence = next(
            (row for row in rows if str(row["id"]) == evidence_link_id),
            None,
        )
        if not evidence:
            raise ValueError("Evidence link does not belong to the hypothesis run")
        return evidence

    @staticmethod
    def _evidence_origin(evidence: dict[str, Any]) -> str:
        for key in ("observation_provenance_json", "evidence_provenance_json"):
            raw = evidence.get(key, "{}")
            try:
                payload = json.loads(raw) if isinstance(raw, str) else raw
            except (TypeError, ValueError):
                payload = {}
            if isinstance(payload, dict) and payload.get("data_origin"):
                return str(payload["data_origin"]).upper()
        return "NONE"

    def _generate_new_subdomain_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        snapshot: dict[str, Any],
        evidence_rows: list[dict[str, Any]],
        delta: dict[str, Any],
    ) -> list[dict[str, Any]]:
        added = set(delta.get("added_entities", []))
        first_run = bool(delta.get("is_first_run", False))
        results: list[dict[str, Any]] = []
        for entity in snapshot.get("entities", []):
            if entity.get("entity_type") != "DOMAIN":
                continue
            name = str(entity.get("natural_key", ""))
            if not name or name == target:
                continue
            token = f"DOMAIN:{name}"
            if not first_run and token not in added:
                continue
            evidence = self._first_evidence(
                evidence_rows,
                observation_type="CT_DOMAIN",
                natural_key=f"ct-domain:{name}",
                allowed_origins={"LIVE"},
            )
            if not evidence:
                continue
            hypothesis = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW,
                natural_key=name,
                statement=(
                    f"Certificate Transparency disclosed {name}; verify whether the "
                    "subdomain is expected and requires surface review."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypothesis["id"]),
                    str(evidence["id"]),
                    reason="Live CT evidence disclosed the subdomain.",
                )
            )
        return results

    def _generate_technology_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        snapshot: dict[str, Any],
        evidence_rows: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for entity in snapshot.get("entities", []):
            if entity.get("entity_type") != "TECHNOLOGY":
                continue
            technology = str(entity.get("natural_key", "")).strip()
            if not technology:
                continue
            evidence = next(
                (
                    row
                    for row in evidence_rows
                    if str(row.get("observation_type")) == "COLLECTOR_RAW"
                    and self._evidence_origin(row) == "LIVE"
                    and technology in str(row.get("observation_value_json", ""))
                ),
                None,
            )
            if not evidence:
                continue
            hypothesis = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.TECHNOLOGY_EXPOSURE_REQUIRES_CONTEXT,
                natural_key=technology,
                statement=(
                    f"Observed technology exposure '{technology}' requires context "
                    "before it can be treated as a security concern."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypothesis["id"]),
                    str(evidence["id"]),
                    reason="Live collector output exposed a technology identifier.",
                )
            )
        return results

    def _generate_dns_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        evidence_rows: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for evidence in evidence_rows:
            observation_type = str(evidence.get("observation_type", ""))
            if not observation_type.startswith("DNS_"):
                continue
            if self._evidence_origin(evidence) != "LIVE":
                continue
            try:
                value = json.loads(str(evidence.get("observation_value_json") or "{}"))
            except (TypeError, ValueError):
                continue
            if not isinstance(value, dict):
                continue
            state = str(value.get("state", "")).upper()
            if state not in {"ABSENT_CONFIRMED", "NOANSWER"}:
                continue
            record_type = str(value.get("record_type") or observation_type.removeprefix("DNS_"))
            natural_key = f"{record_type.lower()}:{target}"
            hypothesis = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.DNS_HYGIENE_GAP,
                natural_key=natural_key,
                statement=(
                    f"DNS hygiene evidence indicates no {record_type} record was "
                    "observed; review whether this is intentional."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypothesis["id"]),
                    str(evidence["id"]),
                    reason=f"Live DNS evidence reported state={state} for {record_type}.",
                )
            )
        return results

    def _generate_external_scan_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        evidence_rows: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for evidence in evidence_rows:
            if not str(evidence.get("collector", "")).startswith("urlscan.io"):
                continue
            if str(evidence.get("observation_type")) != "FINDING":
                continue
            if self._evidence_origin(evidence) != "LIVE":
                continue
            natural_key = str(evidence.get("observation_natural_key", "urlscan"))
            hypothesis = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.EXTERNAL_SCAN_SIGNAL_REQUIRES_CORRELATION,
                natural_key=natural_key,
                statement=(
                    "An opt-in external scan produced a signal that requires "
                    "correlation with other evidence before conclusion."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypothesis["id"]),
                    str(evidence["id"]),
                    reason="Live urlscan finding requires correlation.",
                )
            )
        return results

    def _generate_surface_change_hypothesis(
        self,
        *,
        run_id: str,
        target: str,
        evidence_rows: list[dict[str, Any]],
        delta: dict[str, Any],
    ) -> dict[str, Any] | None:
        if not delta or bool(delta.get("is_first_run", False)):
            return None

        material: list[str] = []
        for key in (
            "added_entities",
            "removed_entities",
            "added_relationships",
            "removed_relationships",
            "changed_observations",
        ):
            material.extend(str(item) for item in delta.get(key, []))
        surface_tokens = ("IP:", "ENDPOINT:", "TECHNOLOGY:", "CERTIFICATE:", "RESOLVES_TO")
        relevant = [item for item in material if any(token in item for token in surface_tokens)]
        if not relevant:
            return None

        evidence = next(
            (
                row
                for row in evidence_rows
                if str(row.get("observation_type")) == "COLLECTOR_RAW"
                and str(row.get("collector", "")).startswith("Live Surface OSINT")
                and self._evidence_origin(row) == "LIVE"
            ),
            None,
        )
        if not evidence:
            evidence = next(
                (row for row in evidence_rows if self._evidence_origin(row) == "LIVE"),
                None,
            )
        if not evidence:
            return None

        hypothesis = self.create_hypothesis(
            run_id=run_id,
            target=target,
            hypothesis_type=HypothesisType.SURFACE_CHANGE_REQUIRES_RETEST,
            natural_key=f"surface-change:{run_id}",
            statement=(
                "Material surface evidence changed relative to the prior adaptive run; "
                "a bounded retest should be considered before conclusion."
            ),
        )
        return self.support_hypothesis(
            str(hypothesis["id"]),
            str(evidence["id"]),
            reason=f"Material surface delta detected ({len(relevant)} change(s)).",
        )

    def _generate_application_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        snapshot: dict[str, Any],
        evidence_rows: list[dict[str, Any]],
        delta: dict[str, Any],
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []

        # Scope guard: only generate application hypotheses when application mapping
        # is in scope (via delta, trigger, or presence of application topology in graph).
        app_in_scope = (
            bool(delta.get("app_delta"))
            or bool(delta.get("app_surface"))
            or str(delta.get("trigger", "")) in {"APP_MAPPER", "APPLICATION_MAPPING", "WEB_MAP"}
            or any(
                str(e.get("entity_type")) in {"APPLICATION", "PAGE", "FORM", "SCRIPT", "OPENAPI_DOCUMENT", "AUTH_SURFACE"}
                for e in snapshot.get("entities", [])
            )
            or any(
                str(o.get("observation_type", "")).startswith("APPLICATION_")
                for o in snapshot.get("observations", [])
            )
        )
        if not app_in_scope:
            return results

        # Find web surface evidence: Live Surface OSINT with http_security or web endpoint/technology
        surface_evidence = next(
            (
                row
                for row in evidence_rows
                if str(row.get("collector", "")).startswith("Live Surface OSINT")
                and self._evidence_origin(row) == "LIVE"
                and any(k in str(row.get("observation_value_json", "")) for k in ("http_security", "server_banner", "final_url"))
            ),
            None,
        )
        if not surface_evidence:
            surface_evidence = next(
                (
                    row
                    for row in evidence_rows
                    if self._evidence_origin(row) in self.LIVE_OR_MANUAL
                    and str(row.get("observation_type", "")).startswith("APPLICATION_")
                ),
                None,
            )
        if not surface_evidence:
            surface_evidence = next(
                (
                    row
                    for row in evidence_rows
                    if self._evidence_origin(row) in self.LIVE_OR_MANUAL
                ),
                None,
            )
        if not surface_evidence:
            return results

        entities = snapshot.get("entities", [])
        has_app_entity = any(
            str(e.get("entity_type")) == "APPLICATION"
            and str(e.get("natural_key", "")).lower() == target.lower()
            for e in entities
        )
        observations = snapshot.get("observations", [])
        topo_obs = next(
            (
                o for o in observations
                if str(o.get("observation_type")) == "APPLICATION_TOPOLOGY"
            ),
            None,
        )

        if not has_app_entity or not topo_obs:
            hypothesis = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.APPLICATION_SURFACE_UNKNOWN,
                natural_key=f"app-surface:{target}",
                statement=(
                    f"Web surface evidence observed for '{target}', but application topology "
                    "is unmapped; passive application mapping is recommended."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypothesis["id"]),
                    str(surface_evidence["id"]),
                    reason="Web surface observed without application topology mapping.",
                )
            )
        else:
            is_first_run = bool(delta.get("is_first_run", False))
            is_stale_or_incomplete = False
            raw_val = topo_obs.get("value_json", "{}")
            try:
                topo_val = json.loads(raw_val) if isinstance(raw_val, str) else raw_val
            except (TypeError, ValueError):
                topo_val = {}
            if isinstance(topo_val, dict):
                comp = str(topo_val.get("completeness", "")).upper()
                if comp in {"FAILED", "PARTIAL", "LIMIT_REACHED"}:
                    is_stale_or_incomplete = True

            if not is_first_run and delta:
                material_count = sum(
                    len(delta.get(k, []))
                    for k in (
                        "added_entities",
                        "removed_entities",
                        "added_relationships",
                        "removed_relationships",
                        "changed_observations",
                    )
                )
                if material_count > 0:
                    is_stale_or_incomplete = True

            if is_stale_or_incomplete:
                app_evidence = next(
                    (
                        row for row in evidence_rows
                        if str(row.get("observation_type")) in {
                            "APPLICATION_TOPOLOGY",
                            "APPLICATION_MAPPING_FAILURE",
                        }
                    ),
                    surface_evidence,
                )
                hypothesis = self.create_hypothesis(
                    run_id=run_id,
                    target=target,
                    hypothesis_type=HypothesisType.APPLICATION_MAPPING_STALE,
                    natural_key=f"app-stale:{target}",
                    statement=(
                        f"Application mapping for '{target}' is stale or incomplete relative "
                        "to material surface changes; passive application mapping retest is recommended."
                    ),
                )
                results.append(
                    self.support_hypothesis(
                        str(hypothesis["id"]),
                        str(app_evidence["id"]),
                        reason="Application mapping is stale or incomplete relative to current surface delta.",
                    )
                )

        # Check API surface hypotheses when an OpenAPI document or shadow API observations exist
        has_openapi_doc = any(
            str(e.get("entity_type")) == "OPENAPI_DOCUMENT"
            for e in entities
        ) or any(
            str(o.get("observation_type")) == "APPLICATION_OPENAPI_DISCOVERED"
            for o in observations
        )
        api_assessment_obs = next(
            (o for o in observations if str(o.get("observation_type")) == "API_CONTRACT_ASSESSMENT"),
            None,
        )
        undocumented_obs = [
            o for o in observations if str(o.get("observation_type")) == "UNDOCUMENTED_API_ENDPOINT"
        ]

        if undocumented_obs:
            hypo_undoc = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.UNDOCUMENTED_API_SURFACE_REQUIRES_REVIEW,
                natural_key=f"api-undoc:{target}",
                statement=(
                    f"Undocumented API surface detected for '{target}' ({len(undocumented_obs)} endpoint(s)); "
                    "contract exposure review and verification is recommended."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypo_undoc["id"]),
                    str(surface_evidence["id"]),
                    reason="Undocumented endpoints observed outside documented OpenAPI specification.",
                )
            )
        elif has_openapi_doc and not api_assessment_obs:
            hypo_api = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.API_CONTRACT_UNVERIFIED,
                natural_key=f"api-unverified:{target}",
                statement=(
                    f"API specification or endpoints discovered for '{target}', but API contract "
                    "validation has not been conducted; contract and exposure verification is recommended."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypo_api["id"]),
                    str(surface_evidence["id"]),
                    reason="OpenAPI schema or API endpoints discovered without contract validation.",
                )
            )

        return results

    def _generate_authorization_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        snapshot: dict[str, Any],
        evidence_rows: list[dict[str, Any]],
        delta: dict[str, Any],
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []

        # Find best anchor evidence link for authorization hypotheses
        auth_evidence = next(
            (
                row
                for row in evidence_rows
                if str(row.get("observation_type")) in {
                    "AUTHORIZATION_MATRIX_COMPILED",
                    "AUTH_CONTEXT_OBSERVED",
                    "OBJECT_REFERENCE_OBSERVED",
                    "ROLE_HINT_OBSERVED",
                    "AUTHORIZATION_DIFFERENTIAL",
                }
            ),
            None,
        )
        if not auth_evidence:
            auth_evidence = next(
                (
                    row
                    for row in evidence_rows
                    if str(row.get("observation_type", "")).startswith("APPLICATION_")
                    or self._evidence_origin(row) in self.LIVE_OR_MANUAL
                ),
                None,
            )
        if not auth_evidence and evidence_rows:
            auth_evidence = evidence_rows[0]
        if not auth_evidence:
            return results

        evidence_link_id = str(auth_evidence["id"])

        observations = snapshot.get("observations", [])
        entities = snapshot.get("entities", [])

        # 1. Check for registered personas / auth contexts
        auth_context_obs = [
            o for o in observations if str(o.get("observation_type")) == "AUTH_CONTEXT_OBSERVED"
        ]
        auth_context_entities = [
            e for e in entities if str(e.get("entity_type")) == "AUTH_CONTEXT"
        ]
        has_auth_contexts = bool(auth_context_obs or auth_context_entities)

        # 2. Check for Object-Level Authorization (BOLA/IDOR) opportunities
        object_obs = [
            o for o in observations if str(o.get("observation_type")) == "OBJECT_REFERENCE_OBSERVED"
        ]
        has_multi_personas = len(auth_context_obs) >= 2 or len(auth_context_entities) >= 2

        if object_obs and has_multi_personas:
            for o in object_obs:
                val = o.get("value_json", {})
                if isinstance(val, str):
                    try:
                        val = json.loads(val)
                    except (TypeError, ValueError):
                        val = {}
                rtype = str(val.get("resource_type", "resource"))
                hypo_obj = self.create_hypothesis(
                    run_id=run_id,
                    target=target,
                    hypothesis_type=HypothesisType.OBJECT_AUTHORIZATION_REQUIRES_VALIDATION,
                    natural_key=f"obj-auth:{target}:{rtype}",
                    statement=(
                        f"Object reference observed for resource type '{rtype}' with multiple authenticated "
                        "personas; bounded object-level authorization (BOLA) validation is required."
                    ),
                )
                results.append(
                    self.support_hypothesis(
                        str(hypo_obj["id"]),
                        evidence_link_id,
                        reason="Multiple authenticated personas and discovered object references warrant BOLA validation.",
                    )
                )

        # 3. Check for Function-Level Authorization (BFLA / Privilege Boundary)
        role_obs = [
            o for o in observations if str(o.get("observation_type")) == "ROLE_HINT_OBSERVED"
        ]
        admin_endpoints: list[str] = []
        for o in observations:
            obs_type = str(o.get("observation_type", ""))
            if obs_type in {"APPLICATION_ENDPOINT_DISCOVERED", "UNDOCUMENTED_API_ENDPOINT"}:
                val = o.get("value_json", {})
                if isinstance(val, str):
                    try:
                        val = json.loads(val)
                    except (TypeError, ValueError):
                        val = {}
                path = str(val.get("path", "")).lower()
                if any(kw in path for kw in ("/admin", "/manage", "/settings", "/billing", "/internal")):
                    admin_endpoints.append(str(val.get("path", "")))

        if (role_obs or admin_endpoints) and has_auth_contexts:
            target_path = admin_endpoints[0] if admin_endpoints else "privileged-surface"
            hypo_bfla = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.FUNCTION_AUTHORIZATION_REQUIRES_VALIDATION,
                natural_key=f"func-auth:{target}:{target_path}",
                statement=(
                    f"Privileged operation or function boundary detected at '{target_path}'; "
                    "function-level authorization (BFLA) validation is required to verify role restrictions."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypo_bfla["id"]),
                    evidence_link_id,
                    reason="Privileged endpoint or role hint detected alongside authenticated personas.",
                )
            )

        # 4. Check for Role Boundary validation across personas
        distinct_roles: set[str] = set()
        for o in auth_context_obs:
            val = o.get("value_json", {})
            if isinstance(val, str):
                try:
                    val = json.loads(val)
                except (TypeError, ValueError):
                    val = {}
            rrole = str(val.get("persona_role", "")).upper()
            if rrole and rrole != "ANONYMOUS":
                distinct_roles.add(rrole)

        if len(distinct_roles) >= 2:
            hypo_role = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.ROLE_BOUNDARY_REQUIRES_VALIDATION,
                natural_key=f"role-boundary:{target}",
                statement=(
                    f"Multiple distinct application roles ({', '.join(sorted(distinct_roles))}) "
                    f"registered for '{target}'; comparative role boundary validation is required."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypo_role["id"]),
                    evidence_link_id,
                    reason="Multiple distinct authenticated persona roles registered for this assessment.",
                )
            )

        # 5. Check for API Authentication Declaration Mismatch
        for o in observations:
            obs_type = str(o.get("observation_type", ""))
            if obs_type == "APPLICATION_ENDPOINT_DISCOVERED":
                val = o.get("value_json", {})
                if isinstance(val, str):
                    try:
                        val = json.loads(val)
                    except (TypeError, ValueError):
                        val = {}
                req_auth = bool(val.get("requires_auth_hint", False))
                status_code = val.get("status_code")
                path = str(val.get("path", ""))
                # If declared as requiring auth, but responded 200 anonymously
                if req_auth and status_code == 200:
                    hypo_decl = self.create_hypothesis(
                        run_id=run_id,
                        target=target,
                        hypothesis_type=HypothesisType.API_AUTH_DECLARATION_MISMATCH,
                        natural_key=f"api-auth-mismatch:{target}:{path}",
                        statement=(
                            f"Endpoint '{path}' was flagged as requiring authentication, but returned HTTP 200 "
                            "under unauthenticated crawl; authorization declaration verification is required."
                        ),
                    )
                    results.append(
                        self.support_hypothesis(
                            str(hypo_decl["id"]),
                            evidence_link_id,
                            reason="Declared auth requirement contradicted by unauthenticated HTTP 200 response.",
                        )
                    )
                    break

        return results

    def _generate_authenticated_app_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        snapshot: dict[str, Any],
        evidence_rows: list[dict[str, Any]],
        delta: dict[str, Any],
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        observations = snapshot.get("observations", [])

        # Find any valid evidence link for provenance
        evidence_link_id: str | None = None
        for row in evidence_rows:
            if self._evidence_origin(row) in self.LIVE_OR_MANUAL:
                evidence_link_id = str(row["id"])
                break
        if not evidence_link_id:
            return results

        # 1. Role Visibility Validation
        auth_routes = [
            o for o in observations
            if str(o.get("observation_type")) in {"AUTHENTICATED_ROUTE_OBSERVED", "ROLE_VISIBLE_RESOURCE"}
        ]
        if auth_routes:
            hypo_role_vis = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.ROLE_VISIBILITY_REQUIRES_VALIDATION,
                natural_key=f"role-vis:{target}",
                statement=(
                    f"Authenticated routes or role-visible resources discovered for '{target}'; "
                    "differential role visibility comparison is required."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypo_role_vis["id"]),
                    evidence_link_id,
                    reason="Role-visible routes and resources mapped under authenticated context.",
                )
            )

        # 2. Workflow Transition Validation
        wf_trans = [
            o for o in observations
            if str(o.get("observation_type")) == "WORKFLOW_TRANSITION_OBSERVED"
        ]
        if wf_trans:
            hypo_wf = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.WORKFLOW_TRANSITION_REQUIRES_VALIDATION,
                natural_key=f"wf-trans:{target}",
                statement=(
                    f"Application workflow states and transitions identified on '{target}'; "
                    "transition expectation verification is required."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypo_wf["id"]),
                    evidence_link_id,
                    reason="Workflow transitions detected and awaiting state-dependent verification.",
                )
            )

        # 3. Session Boundary Validation
        sess_obs = [
            o for o in observations
            if str(o.get("observation_type")) in {"SESSION_BOUNDARY_OBSERVED", "SESSION_BOUND_RESOURCE"}
        ]
        if sess_obs:
            hypo_sess = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.SESSION_BOUNDARY_REQUIRES_VALIDATION,
                natural_key=f"sess-boundary:{target}",
                statement=(
                    f"Session-bound application resources observed for '{target}'; "
                    "session continuity, expiration, and isolation boundary validation is required."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypo_sess["id"]),
                    evidence_link_id,
                    reason="Session boundary attributes observed and require boundary verification.",
                )
            )

        # 4. CSRF Boundary Validation
        csrf_obs = [
            o for o in observations
            if str(o.get("observation_type")) in {"CSRF_CONTROL_OBSERVED", "MUTATION_CAPABLE_ACTION_OBSERVED"}
        ]
        if csrf_obs:
            hypo_csrf = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.CSRF_BOUNDARY_REQUIRES_VALIDATION,
                natural_key=f"csrf-boundary:{target}",
                statement=(
                    f"Mutation-capable actions or CSRF controls observed on '{target}'; "
                    "anti-CSRF boundary and token alignment validation is required."
                ),
            )
            results.append(
                self.support_hypothesis(
                    str(hypo_csrf["id"]),
                    evidence_link_id,
                    reason="Mutation-capable actions observed requiring CSRF protection evaluation.",
                )
            )

        # 5. Authenticated Surface Changed (Material Delta)
        if delta and ("added_observations" in delta or "modified_observations" in delta or "authenticated_delta" in delta):
            auth_delta_present = any(
                "auth_" in str(item) or "wf_" in str(item)
                for item in delta.get("added_observations", []) + delta.get("modified_observations", [])
            ) or bool(delta.get("authenticated_delta"))
            if auth_delta_present:
                hypo_change = self.create_hypothesis(
                    run_id=run_id,
                    target=target,
                    hypothesis_type=HypothesisType.AUTHENTICATED_SURFACE_CHANGED,
                    natural_key=f"auth-surface-changed:{target}",
                    statement=(
                        f"Material change detected in authenticated routes or workflow states on '{target}'; "
                        "targeted authenticated revalidation is required."
                    ),
                )
                results.append(
                    self.support_hypothesis(
                        str(hypo_change["id"]),
                        evidence_link_id,
                        reason="Material delta indicates new or changed authenticated application surface.",
                    )
                )

        return results

    def _generate_dast_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        snapshot: dict[str, Any],
        evidence_rows: list[dict[str, Any]],
        delta: dict[str, Any],
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        observations = snapshot.get("observations", [])
        evidence_link_id: str | None = None
        for row in evidence_rows:
            if self._evidence_origin(row) in self.LIVE_OR_MANUAL:
                evidence_link_id = str(row["id"])
                break
        if not evidence_link_id:
            return results

        for obs in observations:
            prov = obs.get("provenance_json") or obs.get("provenance") or {}
            if isinstance(prov, str):
                try:
                    prov = json.loads(prov)
                except (TypeError, ValueError):
                    prov = {}
            if str(prov.get("data_origin", "")).upper() == "SIMULATED":
                continue
            obs_type = str(obs.get("observation_type", ""))
            val = obs.get("value_json", {})
            if isinstance(val, str):
                try:
                    val = json.loads(val)
                except (TypeError, ValueError):
                    val = {}

            if obs_type in {
                "APPLICATION_ENDPOINT_DISCOVERED",
                "APPLICATION_FORM_DISCOVERED",
                "PARAMETER_OBSERVED",
                "INPUT_PARAMETER_OBSERVED",
            }:
                ep_path = str(val.get("path") or val.get("endpoint_path") or val.get("action_url") or "/api")
                params = val.get("parameters") or val.get("fields") or val.get("inputs") or []
                param_name = "id"
                if params and isinstance(params, list):
                    first_p = params[0]
                    param_name = str(first_p.get("name") or "id") if isinstance(first_p, dict) else str(first_p)
                elif val.get("name"):
                    param_name = str(val.get("name"))

                hypo_sqli = self.create_hypothesis(
                    run_id=run_id,
                    target=target,
                    hypothesis_type=HypothesisType.SQL_INJECTION_SUSPECTED,
                    natural_key=f"dast:sqli:{target}:{ep_path}:{param_name}",
                    statement=(
                        f"Input surface at '{ep_path}' with parameter '{param_name}' observed; "
                        "bounded non-destructive SQL injection verification is required."
                    ),
                )
                results.append(
                    self.support_hypothesis(
                        str(hypo_sqli["id"]),
                        evidence_link_id,
                        reason="Input parameter observed on application surface requiring targeted DAST injection validation.",
                    )
                )
                break
        return results

    def _generate_business_logic_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        snapshot: dict[str, Any],
        evidence_rows: list[dict[str, Any]],
        delta: dict[str, Any],
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        observations = snapshot.get("observations", [])
        evidence_link_id: str | None = None
        for row in evidence_rows:
            if self._evidence_origin(row) in self.LIVE_OR_MANUAL:
                evidence_link_id = str(row["id"])
                break
        if not evidence_link_id:
            return results

        has_checkout = False
        has_redeem = False
        has_limit = False
        has_approval = False

        for obs in observations:
            prov = obs.get("provenance_json") or obs.get("provenance") or {}
            if isinstance(prov, str):
                try:
                    prov = json.loads(prov)
                except (TypeError, ValueError):
                    prov = {}
            if str(prov.get("data_origin", "")).upper() == "SIMULATED":
                continue
            val = obs.get("value_json", {})
            if isinstance(val, str):
                try:
                    val = json.loads(val)
                except (TypeError, ValueError):
                    val = {}
            path = str(val.get("path") or val.get("target_operation") or "").lower()
            if "checkout" in path or "confirm" in path or "sequence" in path:
                has_checkout = True
            if "redeem" in path or "voucher" in path or "promo" in path or "token" in path:
                has_redeem = True
            if "cart" in path or "item" in path or "limit" in path:
                has_limit = True
            if "approve" in path or "order" in path or "dual" in path:
                has_approval = True

        if has_checkout:
            hypo_seq = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.SEQUENCE_INVARIANT_SUSPECTED,
                natural_key=f"bl:seq:{target}:checkout",
                statement="Prerequisite ordering and multi-step sequence invariant requires verification.",
            )
            results.append(self.support_hypothesis(str(hypo_seq["id"]), evidence_link_id, reason="Multi-step sequence observed."))

        if has_redeem:
            hypo_rep = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.REPLAY_SUSPECTED,
                natural_key=f"bl:replay:{target}:redeem",
                statement="Single-use token or voucher redemption requires duplicate submission and replay verification.",
            )
            results.append(self.support_hypothesis(str(hypo_rep["id"]), evidence_link_id, reason="Single-use operation observed."))

        if has_limit:
            hypo_lim = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.LIMIT_INVARIANT_SUSPECTED,
                natural_key=f"bl:limit:{target}:items",
                statement="Numeric quantity or threshold parameter requires limit and boundary verification.",
            )
            results.append(self.support_hypothesis(str(hypo_lim["id"]), evidence_link_id, reason="Numeric parameter observed."))

        if has_approval:
            hypo_app = self.create_hypothesis(
                run_id=run_id,
                target=target,
                hypothesis_type=HypothesisType.APPROVAL_CHAIN_SUSPECTED,
                natural_key=f"bl:approval:{target}:order",
                statement="Privileged action or state lock requires approval chain separation of duties verification.",
            )
            results.append(self.support_hypothesis(str(hypo_app["id"]), evidence_link_id, reason="Approval workflow observed."))

        return results

    def _generate_exploitability_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        snapshot: dict[str, Any],
        evidence_rows: list[dict[str, Any]],
        delta: dict[str, Any],
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        observations = snapshot.get("observations", [])
        evidence_link_id: str | None = None
        for row in evidence_rows:
            if self._evidence_origin(row) in self.LIVE_OR_MANUAL:
                evidence_link_id = str(row["id"])
                break
        if not evidence_link_id:
            return results

        for obs in observations:
            prov = obs.get("provenance_json") or obs.get("provenance") or {}
            if isinstance(prov, str):
                try:
                    prov = json.loads(prov)
                except (TypeError, ValueError):
                    prov = {}
            if str(prov.get("data_origin", "")).upper() == "SIMULATED":
                continue
            obs_type = str(obs.get("observation_type", ""))
            val = obs.get("value_json", {})
            if isinstance(val, str):
                try:
                    val = json.loads(val)
                except (TypeError, ValueError):
                    val = {}
            if "INJECTION" in obs_type or "VULNERABILITY" in obs_type or val.get("has_violations") or val.get("findings"):
                hypo_exp = self.create_hypothesis(
                    run_id=run_id,
                    target=target,
                    hypothesis_type=HypothesisType.EXPLOITABILITY_SUSPECTED,
                    natural_key=f"exploit:{target}:{obs_type.lower()}",
                    statement=f"Confirmed security weakness or violation in '{obs_type}' warrants controlled exploitability proof.",
                )
                results.append(self.support_hypothesis(str(hypo_exp["id"]), evidence_link_id, reason="Security weakness observed requiring safe proof."))
                break
        return results

    def _generate_retest_hypotheses(
        self,
        *,
        run_id: str,
        target: str,
        snapshot: dict[str, Any],
        evidence_rows: list[dict[str, Any]],
        delta: dict[str, Any],
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        observations = snapshot.get("observations", [])
        evidence_link_id: str | None = None
        for row in evidence_rows:
            if self._evidence_origin(row) in self.LIVE_OR_MANUAL:
                evidence_link_id = str(row["id"])
                break
        if not evidence_link_id:
            return results

        for obs in observations:
            prov = obs.get("provenance_json") or obs.get("provenance") or {}
            if isinstance(prov, str):
                try:
                    prov = json.loads(prov)
                except (TypeError, ValueError):
                    prov = {}
            if str(prov.get("data_origin", "")).upper() == "SIMULATED":
                continue
            obs_type = str(obs.get("observation_type", ""))
            val = obs.get("value_json", {})
            if isinstance(val, str):
                try:
                    val = json.loads(val)
                except (TypeError, ValueError):
                    val = {}
            if obs_type in {"FINDING_LIFECYCLE_RECORD", "REMEDIATION_CLAIM_RECORD"}:
                fid = str(val.get("finding_id") or "finding-01")
                hypo_retest = self.create_hypothesis(
                    run_id=run_id,
                    target=target,
                    hypothesis_type=HypothesisType.RETEST_PENDING_REQUIRES_VALIDATION,
                    natural_key=f"retest:{target}:{fid}",
                    statement=f"Remediation claim or retest pending for finding '{fid}' requires authoritative verification.",
                )
                results.append(self.support_hypothesis(str(hypo_retest["id"]), evidence_link_id, reason="Lifecycle record requires retest verification."))
                break
        return results

    def _first_evidence(
        self,
        rows: list[dict[str, Any]],
        *,
        observation_type: str,
        natural_key: str,
        allowed_origins: set[str],
    ) -> dict[str, Any] | None:
        return next(
            (
                row
                for row in rows
                if str(row.get("observation_type")) == observation_type
                and str(row.get("observation_natural_key")) == natural_key
                and self._evidence_origin(row) in allowed_origins
            ),
            None,
        )
