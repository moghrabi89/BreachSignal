"""CCI source registry service: deterministic identity, persistence and readback."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime

from backend.cci.contracts import (
    CciSourceSummary,
    ReferenceSource,
    ReferenceSourceCreate,
    ReferenceSourcePage,
    SourceAccessClass,
    SourceFreshnessState,
    SourceHealthState,
    SourcePolicyDecision,
)
from backend.cci.source_policy import canonicalize_source_reference, evaluate_source_policy
from backend.database import Database


class SourceConflictError(ValueError):
    pass


class SourcePolicyBlockedError(ValueError):
    pass


class SourceRegistryService:
    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    @staticmethod
    def _source_identity(canonical_reference: str) -> tuple[str, str]:
        digest = hashlib.sha256(canonical_reference.encode("utf-8")).hexdigest()
        return f"cci-src-{digest[:20]}", digest

    def register_source(self, payload: ReferenceSourceCreate, *, actor: str) -> ReferenceSource:
        canonical_reference = canonicalize_source_reference(
            payload.canonical_reference,
            payload.access_class,
        )
        policy = evaluate_source_policy(payload.access_class)
        if policy.decision == SourcePolicyDecision.BLOCK:
            raise SourcePolicyBlockedError(policy.reason)

        source_id, natural_key = self._source_identity(canonical_reference)
        now = self._now()
        values = payload.model_dump(mode="json")
        record = {
            "id": source_id,
            "natural_key": natural_key,
            "name": values["name"],
            "source_type": values["source_type"],
            "access_class": values["access_class"],
            "canonical_reference": canonical_reference,
            "license_identifier": values["license_identifier"],
            "provenance": values["provenance"],
            "health_state": values["health_state"],
            "freshness_state": values["freshness_state"],
            "policy_decision": policy.decision.value,
            "policy_reason": policy.reason,
            "last_successful_read_at": values["last_successful_read_at"],
            "last_checked_at": values["last_checked_at"],
            "fresh_until": values["fresh_until"],
            "notes": values["notes"],
            "created_by": actor,
            "created_at": now,
            "updated_at": now,
        }
        snapshot = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        snapshot_hash = hashlib.sha256(snapshot.encode("utf-8")).hexdigest()
        revision = {
            "id": f"cci-rev-{digest_prefix(natural_key)}-1",
            "source_id": source_id,
            "revision_no": 1,
            "snapshot_sha256": snapshot_hash,
            "snapshot_json": snapshot,
            "created_by": actor,
            "created_at": now,
        }
        try:
            row = self.db.create_cci_source(record, revision)
        except sqlite3.IntegrityError as exc:
            raise SourceConflictError(
                "A CCI source with this canonical reference is already registered."
            ) from exc
        return ReferenceSource.model_validate(row)

    def get_source(self, source_id: str) -> ReferenceSource | None:
        row = self.db.get_cci_source(source_id)
        return ReferenceSource.model_validate(row) if row else None

    def list_sources(
        self,
        *,
        access_class: SourceAccessClass | None = None,
        health_state: SourceHealthState | None = None,
        freshness_state: SourceFreshnessState | None = None,
        policy_decision: SourcePolicyDecision | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> ReferenceSourcePage:
        rows, total = self.db.list_cci_sources(
            access_class=access_class.value if access_class else None,
            health_state=health_state.value if health_state else None,
            freshness_state=freshness_state.value if freshness_state else None,
            policy_decision=policy_decision.value if policy_decision else None,
            limit=limit,
            offset=offset,
        )
        return ReferenceSourcePage(
            items=[ReferenceSource.model_validate(row) for row in rows],
            total=total,
            limit=limit,
            offset=offset,
        )

    def summary(self) -> CciSourceSummary:
        return CciSourceSummary.model_validate(self.db.cci_source_summary())


def digest_prefix(value: str) -> str:
    return value[:20]
