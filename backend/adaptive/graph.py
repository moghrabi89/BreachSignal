"""Persistence and read-only query service for the Phase 2 evidence graph."""

from __future__ import annotations

import json
from typing import Any

from backend.adaptive.normalizer import EvidenceBundle, canonical_material_value
from backend.database import Database


class EvidenceGraphService:
    def __init__(self, db: Database):
        self.db = db

    def commit(self, bundle: EvidenceBundle) -> dict[str, Any]:
        self.db.persist_adaptive_evidence(
            {
                "run": bundle.run,
                "entities": bundle.entities,
                "relationships": bundle.relationships,
                "observations": bundle.observations,
                "evidence_links": bundle.evidence_links,
            }
        )
        return self.db.adaptive_readback(str(bundle.run["id"]))

    def latest_run_for_target(self, target: str) -> dict[str, Any] | None:
        return self.db.latest_adaptive_run(target)

    def entities_for_target(
        self, target: str, run_id: str | None = None
    ) -> list[dict[str, Any]]:
        return self.db.adaptive_entities_for_target(target, run_id)

    def relationships_for_entity(self, entity_id: str) -> list[dict[str, Any]]:
        return self.db.adaptive_relationships_for_entity(entity_id)

    def observations_for_run(self, run_id: str) -> list[dict[str, Any]]:
        return self.db.adaptive_observations_for_run(run_id)

    def evidence_for_reference(self, reference: str) -> list[dict[str, Any]]:
        return self.db.adaptive_evidence_for_reference(reference)

    def material_delta_since_prior_run(
        self, target: str, run_id: str
    ) -> dict[str, Any]:
        current = self.db.adaptive_graph_snapshot(run_id)
        run = current.get("run")
        if not run:
            return {
                "run_id": run_id,
                "previous_run_id": None,
                "is_first_run": True,
                "added_entities": [],
                "removed_entities": [],
                "added_relationships": [],
                "removed_relationships": [],
                "added_observations": [],
                "removed_observations": [],
                "changed_observations": [],
            }

        previous_run_id = run.get("previous_run_id")
        if not previous_run_id:
            return self._first_run_delta(current, run_id)

        previous = self.db.adaptive_graph_snapshot(str(previous_run_id))
        return self._compare_snapshots(
            target=target,
            run_id=run_id,
            previous_run_id=str(previous_run_id),
            current=current,
            previous=previous,
        )

    def material_fingerprint(self, run_id: str) -> str:
        """Fingerprint all material state, including adaptive-action evidence."""
        snapshot = self.db.adaptive_graph_snapshot(run_id)
        payload = {
            "entities": sorted(self._entity_tokens(snapshot, include_action=True)),
            "relationships": sorted(
                self._relationship_tokens(snapshot, include_action=True)
            ),
            "observations": self._observation_map(snapshot, include_action=True),
        }
        return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def summary(snapshot: dict[str, Any]) -> dict[str, int]:
        return {
            "entities": len(snapshot.get("entities", [])),
            "relationships": len(snapshot.get("relationships", [])),
            "observations": len(snapshot.get("observations", [])),
        }

    def _first_run_delta(self, current: dict[str, Any], run_id: str) -> dict[str, Any]:
        entity_tokens = sorted(self._entity_tokens(current))
        relationship_tokens = sorted(self._relationship_tokens(current))
        observation_map = self._observation_map(current)
        return {
            "run_id": run_id,
            "previous_run_id": None,
            "is_first_run": True,
            "added_entities": entity_tokens,
            "removed_entities": [],
            "added_relationships": relationship_tokens,
            "removed_relationships": [],
            "added_observations": sorted(observation_map),
            "removed_observations": [],
            "changed_observations": [],
        }

    def _compare_snapshots(
        self,
        *,
        target: str,
        run_id: str,
        previous_run_id: str,
        current: dict[str, Any],
        previous: dict[str, Any],
    ) -> dict[str, Any]:
        current_entities = self._entity_tokens(current)
        previous_entities = self._entity_tokens(previous)
        current_relationships = self._relationship_tokens(current)
        previous_relationships = self._relationship_tokens(previous)
        current_observations = self._observation_map(current)
        previous_observations = self._observation_map(previous)

        current_keys = set(current_observations)
        previous_keys = set(previous_observations)
        changed = sorted(
            key
            for key in current_keys & previous_keys
            if current_observations[key] != previous_observations[key]
        )
        return {
            "target": target,
            "run_id": run_id,
            "previous_run_id": previous_run_id,
            "is_first_run": False,
            "added_entities": sorted(current_entities - previous_entities),
            "removed_entities": sorted(previous_entities - current_entities),
            "added_relationships": sorted(current_relationships - previous_relationships),
            "removed_relationships": sorted(previous_relationships - current_relationships),
            "added_observations": sorted(current_keys - previous_keys),
            "removed_observations": sorted(previous_keys - current_keys),
            "changed_observations": changed,
        }

    @staticmethod
    def _action_scoped(row: dict[str, Any]) -> bool:
        raw = row.get("provenance_json", "{}")
        try:
            provenance = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            provenance = {}
        return bool(isinstance(provenance, dict) and provenance.get("adaptive_action"))

    @classmethod
    def _entity_tokens(
        cls, snapshot: dict[str, Any], *, include_action: bool = False
    ) -> set[str]:
        return {
            f"{row['entity_type']}:{row['natural_key']}"
            for row in snapshot.get("entities", [])
            if include_action or not cls._action_scoped(row)
        }

    @classmethod
    def _relationship_tokens(
        cls, snapshot: dict[str, Any], *, include_action: bool = False
    ) -> set[str]:
        return {
            (
                f"{row['source_type']}:{row['source_key']}|"
                f"{row['relationship_type']}|"
                f"{row['target_type']}:{row['target_key']}"
            )
            for row in snapshot.get("relationships", [])
            if include_action or not cls._action_scoped(row)
        }

    @classmethod
    def _observation_map(
        cls, snapshot: dict[str, Any], *, include_action: bool = False
    ) -> dict[str, str]:
        material: dict[str, str] = {}
        for row in snapshot.get("observations", []):
            if not include_action and cls._action_scoped(row):
                continue
            observation_type = str(row.get("observation_type", ""))
            if observation_type == "COLLECTOR_RAW":
                continue
            key = (
                f"{row.get('collector', '')}|"
                f"{observation_type}|"
                f"{row.get('natural_key', '')}"
            )
            raw = row.get("value_json", "{}")
            try:
                parsed = json.loads(raw) if isinstance(raw, str) else raw
            except (TypeError, ValueError):
                parsed = {"raw": str(raw)}
            if not isinstance(parsed, dict):
                parsed = {"value": parsed}
            material[key] = canonical_material_value(parsed)
        return material
