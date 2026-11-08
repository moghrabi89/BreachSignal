"""CCI Phase 2 capability ontology service.

The ontology is additive. OVP-01..OVP-17 are immutable roots whose CLOSED
semantics are preserved. Aliases normalize names only; they never merge
different behavior scopes or OVP classes.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import unicodedata
from datetime import UTC, datetime
from typing import Any

from backend.cci.contracts import (
    CapabilityAliasCreate,
    CapabilityCreate,
    CapabilityPage,
    CapabilityResolution,
    CciCapability,
)
from backend.database import Database


OVP_ROOTS: tuple[tuple[str, str], ...] = (
    ("OVP-01", "Surface OSINT & Discovery"),
    ("OVP-02", "DNS Hygiene & Defenses"),
    ("OVP-03", "Certificate Transparency"),
    ("OVP-04", "Credential Exposure & Stealer Ingestion"),
    ("OVP-05", "Application Surface Mapping"),
    ("OVP-06", "Authenticated App Mapping"),
    ("OVP-07", "Authorization Matrix Analysis"),
    ("OVP-08", "BOLA / IDOR Detection"),
    ("OVP-09", "BFLA Detection"),
    ("OVP-10", "Token & Session Telemetry"),
    ("OVP-11", "Targeted DAST Validation"),
    ("OVP-12", "Business Logic Sequencing"),
    ("OVP-13", "Replay & Idempotency"),
    ("OVP-14", "Limit & Boundary Enforcement"),
    ("OVP-15", "Approval & Separation of Duties"),
    ("OVP-16", "Controlled Exploitability Proof"),
    ("OVP-17", "Continuous Retest & Closure"),
)
OVP_ROOT_IDS = frozenset(item[0] for item in OVP_ROOTS)


class CapabilityConflictError(ValueError):
    pass


class CapabilityParentError(ValueError):
    pass


class CapabilityNotFoundError(ValueError):
    pass


def normalize_capability_label(value: str) -> str:
    text = unicodedata.normalize("NFKC", value).casefold().strip()
    text = text.replace("&", " and ")
    text = re.sub(r"[^\w]+", " ", text, flags=re.UNICODE)
    return " ".join(text.split())


def _stable_capability_id(
    *,
    ovp_class_id: str,
    parent_id: str,
    normalized_name: str,
    version: str,
    behavior_scope: str,
) -> tuple[str, str]:
    normalized_scope = normalize_capability_label(behavior_scope)
    natural = "|".join(
        (ovp_class_id, parent_id, normalized_name, version.casefold(), normalized_scope)
    )
    digest = hashlib.sha256(natural.encode("utf-8")).hexdigest()
    return f"cci-cap-{digest[:20]}", digest


def _stable_alias_id(capability_id: str, normalized_alias: str) -> str:
    digest = hashlib.sha256(
        f"{capability_id}|{normalized_alias}".encode("utf-8")
    ).hexdigest()
    return f"cci-alias-{digest[:20]}"


class CapabilityOntologyService:
    def __init__(self, db: Database) -> None:
        self.db = db

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    def _hydrate(self, row: dict[str, Any]) -> CciCapability:
        aliases = [
            item["alias"]
            for item in self.db.list_cci_capability_aliases(str(row["id"]))
        ]
        return CciCapability.model_validate({**row, "aliases": aliases})

    def get(self, capability_id: str) -> CciCapability | None:
        row = self.db.get_cci_capability(capability_id)
        return self._hydrate(row) if row else None

    def list(
        self,
        *,
        ovp_class_id: str | None = None,
        parent_id: str | None = None,
        roots_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> CapabilityPage:
        rows, total = self.db.list_cci_capabilities(
            ovp_class_id=ovp_class_id,
            parent_id=parent_id,
            roots_only=roots_only,
            limit=limit,
            offset=offset,
        )
        return CapabilityPage(
            items=[self._hydrate(row) for row in rows],
            total=total,
            limit=limit,
            offset=offset,
        )

    def create(self, payload: CapabilityCreate, *, actor: str) -> CciCapability:
        if payload.ovp_class_id not in OVP_ROOT_IDS:
            raise CapabilityParentError("ovp_class_id must be one of OVP-01..OVP-17")

        parent = self.db.get_cci_capability(payload.parent_id)
        if parent is None:
            raise CapabilityParentError("Parent capability does not exist.")
        if str(parent["ovp_class_id"]) != payload.ovp_class_id:
            raise CapabilityParentError(
                "Child capability must inherit the same OVP class as its parent."
            )

        normalized_name = normalize_capability_label(payload.canonical_name)
        if not normalized_name:
            raise CapabilityConflictError("Capability name normalizes to an empty value.")

        existing = self.db.find_cci_capabilities_by_normalized_name(normalized_name)
        if existing:
            raise CapabilityConflictError(
                "Canonical capability name collides with an existing capability."
            )
        alias_match = self.db.get_cci_capability_alias_by_normalized(normalized_name)
        if alias_match is not None:
            raise CapabilityConflictError(
                "Canonical capability name collides with an existing alias."
            )

        aliases: list[dict[str, Any]] = []
        seen_aliases: set[str] = set()
        for alias in payload.aliases:
            normalized_alias = normalize_capability_label(alias)
            if not normalized_alias:
                raise CapabilityConflictError("Alias normalizes to an empty value.")
            if normalized_alias == normalized_name:
                raise CapabilityConflictError(
                    "Alias must not normalize to the canonical capability name."
                )
            if normalized_alias in seen_aliases:
                raise CapabilityConflictError("Duplicate normalized alias in request.")
            seen_aliases.add(normalized_alias)
            if self.db.find_cci_capabilities_by_normalized_name(normalized_alias):
                raise CapabilityConflictError(
                    f"Alias '{alias}' collides with a canonical capability name."
                )
            if self.db.get_cci_capability_alias_by_normalized(normalized_alias):
                raise CapabilityConflictError(
                    f"Alias '{alias}' collides with an existing alias."
                )

        capability_id, natural_key = _stable_capability_id(
            ovp_class_id=payload.ovp_class_id,
            parent_id=payload.parent_id,
            normalized_name=normalized_name,
            version=payload.version,
            behavior_scope=payload.behavior_scope,
        )
        now = self._now()
        record = {
            "id": capability_id,
            "natural_key": natural_key,
            "canonical_name": payload.canonical_name,
            "normalized_name": normalized_name,
            "version": payload.version,
            "behavior_scope": payload.behavior_scope,
            "parent_id": payload.parent_id,
            "ovp_class_id": payload.ovp_class_id,
            "immutable_ovp_root": 0,
            "description": payload.description,
            "created_by": actor,
            "created_at": now,
            "updated_at": now,
        }
        aliases = [
            {
                "id": _stable_alias_id(capability_id, normalize_capability_label(alias)),
                "capability_id": capability_id,
                "alias": alias,
                "normalized_alias": normalize_capability_label(alias),
                "created_by": actor,
                "created_at": now,
            }
            for alias in payload.aliases
        ]
        try:
            row = self.db.create_cci_capability(record, aliases)
        except sqlite3.IntegrityError as exc:
            raise CapabilityConflictError(
                "Capability identity or alias collided with persisted ontology state."
            ) from exc
        return self._hydrate(row)

    def add_alias(
        self,
        capability_id: str,
        payload: CapabilityAliasCreate,
        *,
        actor: str,
    ) -> CciCapability:
        capability = self.db.get_cci_capability(capability_id)
        if capability is None:
            raise CapabilityNotFoundError("Capability not found.")

        normalized_alias = normalize_capability_label(payload.alias)
        if not normalized_alias:
            raise CapabilityConflictError("Alias normalizes to an empty value.")
        if normalized_alias == str(capability["normalized_name"]):
            raise CapabilityConflictError(
                "Alias must not normalize to the canonical capability name."
            )
        if self.db.find_cci_capabilities_by_normalized_name(normalized_alias):
            raise CapabilityConflictError(
                "Alias collides with a canonical capability name."
            )
        existing_alias = self.db.get_cci_capability_alias_by_normalized(normalized_alias)
        if existing_alias is not None:
            raise CapabilityConflictError("Alias collides with an existing alias.")

        now = self._now()
        alias = {
            "id": _stable_alias_id(capability_id, normalized_alias),
            "capability_id": capability_id,
            "alias": payload.alias,
            "normalized_alias": normalized_alias,
            "created_by": actor,
            "created_at": now,
        }
        try:
            self.db.create_cci_capability_alias(alias)
        except sqlite3.IntegrityError as exc:
            raise CapabilityConflictError("Alias collided with persisted ontology state.") from exc
        refreshed = self.get(capability_id)
        if refreshed is None:
            raise CapabilityNotFoundError("Capability disappeared after alias write.")
        return refreshed

    def resolve(self, label: str) -> CapabilityResolution | None:
        normalized = normalize_capability_label(label)
        if not normalized:
            return None
        canonical = self.db.find_cci_capabilities_by_normalized_name(normalized)
        if len(canonical) > 1:
            raise CapabilityConflictError(
                "Canonical label is ambiguous in persisted ontology state."
            )
        if canonical:
            return CapabilityResolution(
                query=label,
                normalized_query=normalized,
                matched_by="CANONICAL",
                capability=self._hydrate(canonical[0]),
            )

        alias = self.db.get_cci_capability_alias_by_normalized(normalized)
        if alias is None:
            return None
        capability = self.db.get_cci_capability(str(alias["capability_id"]))
        if capability is None:
            raise CapabilityNotFoundError("Alias points to a missing capability.")
        return CapabilityResolution(
            query=label,
            normalized_query=normalized,
            matched_by="ALIAS",
            capability=self._hydrate(capability),
        )
