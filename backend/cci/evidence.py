"""CCI Phase 3 evidence intake, provenance, confidence and contradiction model."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import unicodedata
from datetime import UTC, datetime, timedelta
from typing import Any

from backend.cci.contracts import (
    CciClaim,
    CciContradiction,
    CciEvidence,
    ClaimClassification,
    ConfidenceBand,
    ContradictionResolutionRequest,
    ContradictionState,
    EvidenceContentFormat,
    EvidenceExtractionMethod,
    EvidenceGraphEdge,
    EvidenceGraphNode,
    EvidenceGraphReadModel,
    EvidenceImportRequest,
    EvidenceImportResult,
    EvidencePage,
    EvidenceSensitivity,
    SourceAccessClass,
    SourceFreshnessState,
)
from backend.database import Database


class EvidenceConflictError(ValueError):
    pass


class EvidenceReferenceError(ValueError):
    pass


class EvidencePolicyError(ValueError):
    pass


class EvidenceResolutionError(ValueError):
    pass


_CLASSIFICATION_CEILING: dict[ClaimClassification, float] = {
    ClaimClassification.UNKNOWN_UNVERIFIED: 0.20,
    ClaimClassification.CONTRADICTED: 0.39,
    ClaimClassification.MARKETING_CLAIM: 0.35,
    ClaimClassification.INFERRED_BEHAVIOR: 0.55,
    ClaimClassification.DOCUMENTATION_CLAIM: 0.69,
    ClaimClassification.OBSERVED_FACT: 0.80,
    ClaimClassification.REPRODUCED_BEHAVIOR: 0.90,
}

_SOURCE_CEILING: dict[SourceAccessClass, float] = {
    SourceAccessClass.PUBLIC_PRIMARY: 0.85,
    SourceAccessClass.OPEN_SOURCE_LICENSED: 0.85,
    SourceAccessClass.PUBLIC_STANDARD_RESEARCH: 0.85,
    SourceAccessClass.PUBLIC_SECONDARY: 0.60,
    SourceAccessClass.USER_SUPPLIED_LICENSED: 0.80,
    SourceAccessClass.AUTHORIZED_OBSERVED_ENV: 0.95,
    SourceAccessClass.RESTRICTED_PROHIBITED: 0.0,
}

_METHOD_CEILING: dict[EvidenceExtractionMethod, float] = {
    EvidenceExtractionMethod.MANUAL_IMPORT: 0.75,
    EvidenceExtractionMethod.STRUCTURED_IMPORT: 0.80,
    EvidenceExtractionMethod.AUTHORIZED_OBSERVATION: 0.90,
    EvidenceExtractionMethod.REPRODUCED_FIXTURE: 0.95,
}

_SUPERSESSION_RANK: dict[ClaimClassification, int] = {
    ClaimClassification.UNKNOWN_UNVERIFIED: 0,
    ClaimClassification.CONTRADICTED: 0,
    ClaimClassification.MARKETING_CLAIM: 1,
    ClaimClassification.INFERRED_BEHAVIOR: 2,
    ClaimClassification.DOCUMENTATION_CLAIM: 3,
    ClaimClassification.OBSERVED_FACT: 4,
    ClaimClassification.REPRODUCED_BEHAVIOR: 5,
}

_PRIVATE_KEY_MARKERS = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
)

_BEARER_RE = re.compile(
    r"(?i)(authorization\s*:\s*bearer\s+)([^\s,;]+)"
)
_SECRET_RE = re.compile(
    r"""(?ix)
    \b(api[_-]?key|token|secret|password|session|cookie)\b
    (["']?\s*[:=]\s*["']?)
    ([^"'\s,;}]+)
    """
)


def _normalize_statement(value: str) -> str:
    text = unicodedata.normalize("NFKC", value).casefold().strip()
    return " ".join(text.split())


def _confidence_band(value: float) -> ConfidenceBand:
    if value < 0.40:
        return ConfidenceBand.LOW
    if value < 0.70:
        return ConfidenceBand.MODERATE
    if value < 0.85:
        return ConfidenceBand.HIGH
    return ConfidenceBand.VERY_HIGH


def _canonical_content(content: str, content_format: EvidenceContentFormat) -> str:
    if any(marker in content for marker in _PRIVATE_KEY_MARKERS):
        raise EvidencePolicyError("Private-key material is not accepted by CCI evidence intake.")
    if content_format == EvidenceContentFormat.JSON:
        try:
            payload = json.loads(content)
        except (TypeError, ValueError) as exc:
            raise EvidencePolicyError("JSON evidence content is invalid.") from exc
        return json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    return content.replace("\r\n", "\n").replace("\r", "\n")


def _redacted_excerpt(content: str, *, limit: int = 1200) -> tuple[str, int]:
    count = 0

    def bearer(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}[REDACTED]"

    def secret(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f"{match.group(1)}{match.group(2)}[REDACTED]"

    redacted = _BEARER_RE.sub(bearer, content)
    redacted = _SECRET_RE.sub(secret, redacted)
    return redacted[:limit], count


def redact_cci_text(content: str, *, limit: int = 1200) -> tuple[str, int]:
    """Return a bounded CCI-safe text representation and redaction count."""
    return _redacted_excerpt(content, limit=limit)




class EvidenceIntakeService:
    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _now() -> datetime:
        return datetime.now(UTC)

    @staticmethod
    def _ttl_days(source: dict[str, Any]) -> int:
        access = str(source["access_class"])
        source_type = str(source["source_type"])
        if access == SourceAccessClass.PUBLIC_STANDARD_RESEARCH.value:
            return 365
        if access in {
            SourceAccessClass.OPEN_SOURCE_LICENSED.value,
            SourceAccessClass.USER_SUPPLIED_LICENSED.value,
            SourceAccessClass.AUTHORIZED_OBSERVED_ENV.value,
            SourceAccessClass.PUBLIC_SECONDARY.value,
        }:
            return 30
        if access == SourceAccessClass.PUBLIC_PRIMARY.value and source_type == "DOCUMENTATION":
            return 60
        return 30

    def _freshness(
        self,
        source: dict[str, Any],
        effective_at: datetime | None,
        *,
        now: datetime,
    ) -> SourceFreshnessState:
        if effective_at is None:
            return SourceFreshnessState.UNKNOWN
        if effective_at > now + timedelta(minutes=5):
            raise EvidencePolicyError("effective_at cannot be materially in the future.")
        age = now - effective_at
        if age <= timedelta(days=self._ttl_days(source)):
            return SourceFreshnessState.CURRENT
        return SourceFreshnessState.STALE

    @staticmethod
    def _validate_method(
        payload: EvidenceImportRequest,
        source: dict[str, Any],
    ) -> None:
        access = str(source["access_class"])
        if str(source.get("policy_decision", "")) == "BLOCK" or access == (
            SourceAccessClass.RESTRICTED_PROHIBITED.value
        ):
            raise EvidencePolicyError("Blocked/restricted source cannot enter evidence intake.")

        if payload.extraction_method in {
            EvidenceExtractionMethod.AUTHORIZED_OBSERVATION,
            EvidenceExtractionMethod.REPRODUCED_FIXTURE,
        } and access != SourceAccessClass.AUTHORIZED_OBSERVED_ENV.value:
            raise EvidencePolicyError(
                "Observed/reproduced extraction methods require AUTHORIZED_OBSERVED_ENV."
            )

        if payload.classification == ClaimClassification.REPRODUCED_BEHAVIOR and (
            payload.extraction_method
            not in {
                EvidenceExtractionMethod.AUTHORIZED_OBSERVATION,
                EvidenceExtractionMethod.REPRODUCED_FIXTURE,
            }
        ):
            raise EvidencePolicyError(
                "REPRODUCED_BEHAVIOR requires an authorized observation or reproduced fixture."
            )

        if payload.classification == ClaimClassification.OBSERVED_FACT and (
            payload.extraction_method == EvidenceExtractionMethod.MANUAL_IMPORT
        ):
            raise EvidencePolicyError(
                "OBSERVED_FACT cannot be asserted by a manual text import."
            )

        if payload.classification in {
            ClaimClassification.OBSERVED_FACT,
            ClaimClassification.REPRODUCED_BEHAVIOR,
        } and payload.effective_at is None:
            raise EvidencePolicyError(
                "Observed/reproduced evidence requires an effective_at timestamp."
            )

    @staticmethod
    def _confidence(
        classification: ClaimClassification,
        access_class: SourceAccessClass,
        method: EvidenceExtractionMethod,
        freshness: SourceFreshnessState,
    ) -> tuple[float, ConfidenceBand]:
        value = min(
            _CLASSIFICATION_CEILING[classification],
            _SOURCE_CEILING[access_class],
            _METHOD_CEILING[method],
        )
        if freshness == SourceFreshnessState.UNKNOWN:
            value = min(value, 0.69)
        elif freshness == SourceFreshnessState.STALE:
            value = min(value * 0.70, 0.69)
        elif freshness == SourceFreshnessState.EXPIRED:
            value = min(value * 0.50, 0.39)
        value = round(max(0.0, min(value, 1.0)), 4)
        return value, _confidence_band(value)

    def _claim(self, claim_id: str) -> CciClaim:
        row = self.db.get_cci_claim_with_counts(claim_id)
        if row is None:
            raise EvidenceReferenceError("CCI claim not found.")
        return CciClaim.model_validate(row)

    @staticmethod
    def _evidence_from_row(row: dict[str, Any]) -> CciEvidence:
        public = {
            field: row[field]
            for field in CciEvidence.model_fields
            if field in row
        }
        return CciEvidence.model_validate(public)

    def _evidence(self, evidence_id: str) -> CciEvidence:
        row = self.db.get_cci_evidence_with_claim(evidence_id)
        if row is None:
            raise EvidenceReferenceError("CCI evidence not found.")
        return self._evidence_from_row(row)

    @staticmethod
    def _contradiction(row: dict[str, Any]) -> CciContradiction:
        return CciContradiction.model_validate(row)

    def import_evidence(
        self,
        payload: EvidenceImportRequest,
        *,
        actor: str,
    ) -> EvidenceImportResult:
        source = self.db.get_cci_source(payload.source_id)
        if source is None:
            raise EvidenceReferenceError("Reference source does not exist.")
        capability = self.db.get_cci_capability(payload.capability_id)
        if capability is None:
            raise EvidenceReferenceError("Capability does not exist.")

        self._validate_method(payload, source)

        superseded: dict[str, Any] | None = None
        if payload.supersedes_claim_id:
            superseded = self.db.get_cci_claim(payload.supersedes_claim_id)
            if superseded is None:
                raise EvidenceReferenceError("Superseded claim does not exist.")
            if str(superseded["capability_id"]) != payload.capability_id:
                raise EvidencePolicyError(
                    "Supersession is allowed only within the same capability."
                )
            prior_class = ClaimClassification(str(superseded["classification"]))
            if _SUPERSESSION_RANK[payload.classification] <= _SUPERSESSION_RANK[prior_class]:
                raise EvidencePolicyError(
                    "Supersession requires a strictly stronger claim classification."
                )

        contradiction_targets: list[dict[str, Any]] = []
        for claim_id in payload.contradicts_claim_ids:
            target = self.db.get_cci_claim(claim_id)
            if target is None:
                raise EvidenceReferenceError(
                    f"Contradiction target does not exist: {claim_id}"
                )
            if str(target["capability_id"]) != payload.capability_id:
                raise EvidencePolicyError(
                    "Contradiction targets must belong to the same capability."
                )
            contradiction_targets.append(target)

        now = self._now()
        content = _canonical_content(payload.content, payload.content_format)
        content_sha256 = hashlib.sha256(content.encode()).hexdigest()
        safe_excerpt, redaction_count = _redacted_excerpt(content)
        raw_source_provenance = str(source.get("provenance", ""))
        safe_source_provenance, provenance_redactions = _redacted_excerpt(
            raw_source_provenance,
            limit=2000,
        )
        redaction_count += provenance_redactions
        source_provenance_sha256 = hashlib.sha256(
            raw_source_provenance.encode("utf-8")
        ).hexdigest()
        sensitivity = (
            EvidenceSensitivity.REDACTED
            if redaction_count > 0 or payload.sensitivity == EvidenceSensitivity.REDACTED
            else EvidenceSensitivity.PUBLIC
        )
        freshness = self._freshness(source, payload.effective_at, now=now)
        access_class = SourceAccessClass(str(source["access_class"]))
        confidence, band = self._confidence(
            payload.classification,
            access_class,
            payload.extraction_method,
            freshness,
        )

        normalized_statement = _normalize_statement(payload.statement)
        if not normalized_statement:
            raise EvidencePolicyError("Claim statement normalizes to an empty value.")

        supersedes = payload.supersedes_claim_id or ""
        claim_key_material = "|".join(
            (
                payload.capability_id,
                normalized_statement,
                payload.classification.value,
                supersedes,
            )
        )
        claim_digest = hashlib.sha256(claim_key_material.encode("utf-8")).hexdigest()
        claim_id = f"cci-claim-{claim_digest[:20]}"
        captured_at = now.isoformat()
        effective_at = payload.effective_at.isoformat() if payload.effective_at else None
        claim = {
            "id": claim_id,
            "natural_key": claim_digest,
            "capability_id": payload.capability_id,
            "statement": payload.statement,
            "normalized_statement": normalized_statement,
            "classification": payload.classification.value,
            "confidence": confidence,
            "confidence_band": band.value,
            "freshness_state": freshness.value,
            "contradiction_state": ContradictionState.NONE.value,
            "supersedes_claim_id": payload.supersedes_claim_id,
            "created_by": actor,
            "created_at": captured_at,
            "updated_at": captured_at,
        }

        evidence_key_material = "|".join(
            (
                payload.source_id,
                claim_id,
                content_sha256,
                effective_at or "",
            )
        )
        evidence_digest = hashlib.sha256(evidence_key_material.encode("utf-8")).hexdigest()
        evidence_id = f"cci-evidence-{evidence_digest[:20]}"

        provenance_payload = {
            "source_id": payload.source_id,
            "source_reference": str(source["canonical_reference"]),
            "source_access_class": str(source["access_class"]),
            "source_type": str(source["source_type"]),
            "license_identifier": str(source.get("license_identifier", "")),
            "source_provenance_sha256": source_provenance_sha256,
            "capability_id": payload.capability_id,
            "claim_id": claim_id,
            "classification": payload.classification.value,
            "content_sha256": content_sha256,
            "content_format": payload.content_format.value,
            "extraction_method": payload.extraction_method.value,
            "effective_at": effective_at,
            "captured_at": captured_at,
            "actor": actor,
        }
        provenance_json = json.dumps(
            provenance_payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        provenance_sha256 = hashlib.sha256(provenance_json.encode("utf-8")).hexdigest()

        evidence = {
            "id": evidence_id,
            "natural_key": evidence_digest,
            "claim_id": claim_id,
            "source_id": payload.source_id,
            "capability_id": payload.capability_id,
            "relationship_type": "SUPPORTS",
            "content_sha256": content_sha256,
            "provenance_sha256": provenance_sha256,
            "source_reference": str(source["canonical_reference"]),
            "source_access_class": str(source["access_class"]),
            "source_type": str(source["source_type"]),
            "license_identifier": str(source.get("license_identifier", "")),
            "source_provenance": safe_source_provenance,
            "extraction_method": payload.extraction_method.value,
            "content_format": payload.content_format.value,
            "safe_excerpt": safe_excerpt,
            "redaction_count": redaction_count,
            "sensitivity": sensitivity.value,
            "confidence": confidence,
            "confidence_band": band.value,
            "freshness_state": freshness.value,
            "effective_at": effective_at,
            "captured_at": captured_at,
            "created_by": actor,
            "created_at": captured_at,
        }

        contradictions: list[dict[str, Any]] = []
        for target in contradiction_targets:
            target_id = str(target["id"])
            digest = hashlib.sha256(
                f"{target_id}|{claim_id}".encode()
            ).hexdigest()
            contradictions.append(
                {
                    "id": f"cci-contradiction-{digest[:20]}",
                    "claim_id": target_id,
                    "contradicting_claim_id": claim_id,
                    "evidence_id": evidence_id,
                    "state": ContradictionState.OPEN.value,
                    "rationale": payload.contradiction_rationale,
                    "created_by": actor,
                    "created_at": captured_at,
                }
            )

        try:
            persisted = self.db.create_cci_evidence_import(
                claim=claim,
                evidence=evidence,
                contradictions=contradictions,
            )
        except sqlite3.IntegrityError as exc:
            raise EvidenceConflictError(
                "Evidence content/source/claim identity already exists or collided."
            ) from exc

        persisted_claim_id = str(persisted["claim_id"])
        persisted_evidence_id = str(persisted["evidence_id"])
        contradiction_rows = [
            self._contradiction(row)
            for row in self.db.list_cci_contradictions_by_evidence(persisted_evidence_id)
        ]
        return EvidenceImportResult(
            claim=self._claim(persisted_claim_id),
            evidence=self._evidence(persisted_evidence_id),
            contradictions=contradiction_rows,
        )

    def get_evidence(self, evidence_id: str) -> CciEvidence | None:
        row = self.db.get_cci_evidence_with_claim(evidence_id)
        return self._evidence_from_row(row) if row else None

    def list_evidence(
        self,
        *,
        source_id: str | None = None,
        capability_id: str | None = None,
        classification: ClaimClassification | None = None,
        freshness_state: SourceFreshnessState | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> EvidencePage:
        rows, total = self.db.list_cci_evidence_with_claims(
            source_id=source_id,
            capability_id=capability_id,
            classification=classification.value if classification else None,
            freshness_state=freshness_state.value if freshness_state else None,
            limit=limit,
            offset=offset,
        )
        return EvidencePage(
            items=[self._evidence_from_row(row) for row in rows],
            total=total,
            limit=limit,
            offset=offset,
        )

    def get_claim(self, claim_id: str) -> CciClaim | None:
        row = self.db.get_cci_claim_with_counts(claim_id)
        return CciClaim.model_validate(row) if row else None

    def resolve_contradiction(
        self,
        contradiction_id: str,
        payload: ContradictionResolutionRequest,
        *,
        actor: str,
    ) -> CciContradiction:
        contradiction = self.db.get_cci_contradiction(contradiction_id)
        if contradiction is None:
            raise EvidenceReferenceError("Contradiction does not exist.")
        if str(contradiction["state"]) != ContradictionState.OPEN.value:
            raise EvidenceResolutionError("Contradiction is not open.")

        resolution = self.db.get_cci_evidence_with_claim(payload.resolution_evidence_id)
        if resolution is None:
            raise EvidenceReferenceError("Resolution evidence does not exist.")
        target = self.db.get_cci_claim(str(contradiction["claim_id"]))
        if target is None:
            raise EvidenceReferenceError("Contradiction target claim does not exist.")
        if str(resolution["capability_id"]) != str(target["capability_id"]):
            raise EvidenceResolutionError(
                "Resolution evidence must belong to the contradicted capability."
            )
        if float(resolution["confidence"]) < 0.70:
            raise EvidenceResolutionError(
                "Resolution evidence must have HIGH or VERY_HIGH confidence."
            )
        if str(resolution["freshness_state"]) != SourceFreshnessState.CURRENT.value:
            raise EvidenceResolutionError(
                "Resolution evidence must be CURRENT."
            )

        row = self.db.resolve_cci_contradiction(
            contradiction_id,
            resolution_evidence_id=payload.resolution_evidence_id,
            rationale=payload.rationale,
            actor=actor,
            resolved_at=self._now().isoformat(),
        )
        return self._contradiction(row)

    def graph(
        self,
        *,
        capability_id: str | None = None,
        source_id: str | None = None,
        limit: int = 200,
    ) -> EvidenceGraphReadModel:
        rows, _ = self.db.list_cci_evidence_with_claims(
            source_id=source_id,
            capability_id=capability_id,
            classification=None,
            freshness_state=None,
            limit=limit,
            offset=0,
        )
        nodes: dict[str, EvidenceGraphNode] = {}
        edges: dict[tuple[str, str, str], EvidenceGraphEdge] = {}

        def add_claim_node(claim_id: str) -> None:
            if claim_id in nodes:
                return
            claim = self.db.get_cci_claim_with_counts(claim_id)
            if claim is None:
                return
            nodes[claim_id] = EvidenceGraphNode(
                id=claim_id,
                node_type="CLAIM",
                label=str(claim["statement"]),
                state=(
                    f"{claim['classification']} / "
                    f"{claim['confidence_band']} / "
                    f"{claim['contradiction_state']}"
                ),
            )

        for row in rows:
            source = self.db.get_cci_source(str(row["source_id"]))
            capability = self.db.get_cci_capability(str(row["capability_id"]))
            if source is None or capability is None:
                continue

            source_node = EvidenceGraphNode(
                id=str(row["source_id"]),
                node_type="SOURCE",
                label=str(source["name"]),
                state=str(source["access_class"]),
            )
            evidence_node = EvidenceGraphNode(
                id=str(row["id"]),
                node_type="EVIDENCE",
                label=str(row["id"]),
                state=f"{row['classification']} / {row['freshness_state']}",
            )
            claim_node = EvidenceGraphNode(
                id=str(row["claim_id"]),
                node_type="CLAIM",
                label=str(row["statement"]),
                state=(
                    f"{row['classification']} / "
                    f"{row['claim_confidence_band']} / "
                    f"{row['contradiction_state']}"
                ),
            )
            capability_node = EvidenceGraphNode(
                id=str(row["capability_id"]),
                node_type="CAPABILITY",
                label=str(capability["canonical_name"]),
                state=str(capability["ovp_class_id"]),
            )
            for node in (source_node, evidence_node, claim_node, capability_node):
                nodes[node.id] = node

            for edge in (
                EvidenceGraphEdge(
                    source_id=source_node.id,
                    target_id=evidence_node.id,
                    relationship="PROVIDES",
                ),
                EvidenceGraphEdge(
                    source_id=evidence_node.id,
                    target_id=claim_node.id,
                    relationship="SUPPORTS",
                ),
                EvidenceGraphEdge(
                    source_id=claim_node.id,
                    target_id=capability_node.id,
                    relationship="ABOUT",
                ),
            ):
                edges[(edge.source_id, edge.target_id, edge.relationship)] = edge

            if row.get("supersedes_claim_id"):
                add_claim_node(str(row["supersedes_claim_id"]))
                edge = EvidenceGraphEdge(
                    source_id=claim_node.id,
                    target_id=str(row["supersedes_claim_id"]),
                    relationship="SUPERSEDES",
                )
                edges[(edge.source_id, edge.target_id, edge.relationship)] = edge

            for contradiction in self.db.list_cci_contradictions_for_claim(
                str(row["claim_id"]),
                include_as_contradicting=True,
            ):
                if str(contradiction["state"]) != ContradictionState.OPEN.value:
                    continue
                add_claim_node(str(contradiction["contradicting_claim_id"]))
                add_claim_node(str(contradiction["claim_id"]))
                edge = EvidenceGraphEdge(
                    source_id=str(contradiction["contradicting_claim_id"]),
                    target_id=str(contradiction["claim_id"]),
                    relationship="CONTRADICTS",
                )
                edges[(edge.source_id, edge.target_id, edge.relationship)] = edge

        return EvidenceGraphReadModel(
            nodes=list(nodes.values()),
            edges=list(edges.values()),
        )
