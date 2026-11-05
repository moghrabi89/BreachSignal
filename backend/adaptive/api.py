"""Safe read-model serializers for Adaptive Intelligence API surfaces."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_SENSITIVE_KEYS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "raw_payload",
)


class AdaptivePage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[dict[str, Any]]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class AdaptiveRunDetail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run: dict[str, Any]
    counts: dict[str, int]
    schema_version: int = Field(ge=1)
    integrity_ok: bool
    material_delta: dict[str, Any]


class AdaptiveEntityDetail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entity: dict[str, Any]
    relationships: list[dict[str, Any]]
    relationships_total: int = Field(ge=0)


def _redact(value: Any, *, key: str = "") -> Any:
    lowered = key.lower()
    if key and any(marker in lowered for marker in _SENSITIVE_KEYS):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {
            str(item_key): _redact(item_value, key=str(item_key))
            for item_key, item_value in value.items()
        }
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


def _json_object(raw: Any) -> dict[str, Any]:
    try:
        value = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        value = {}
    return value if isinstance(value, dict) else {}


def adaptive_run_payload(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "target": row["target"],
        "status": row["status"],
        "trigger": row["trigger"],
        "previous_run_id": row.get("previous_run_id"),
        "started_at": row.get("started_at"),
        "completed_at": row.get("completed_at"),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "provenance": _redact(_json_object(row.get("provenance_json"))),
    }


def adaptive_observation_payload(row: dict[str, Any]) -> dict[str, Any]:
    observation_type = str(row.get("observation_type", ""))
    if observation_type == "COLLECTOR_RAW":
        value: dict[str, Any] = {
            "redacted": True,
            "reason": "Raw collector payload is intentionally not exposed by the API.",
        }
    else:
        value = _redact(_json_object(row.get("value_json")))
    return {
        "id": row["id"],
        "run_id": row["run_id"],
        "entity_id": row.get("entity_id"),
        "collector": row["collector"],
        "observation_type": observation_type,
        "natural_key": row["natural_key"],
        "value": value,
        "confidence": float(row["confidence"]),
        "provenance": _redact(_json_object(row.get("provenance_json"))),
        "observed_at": row["observed_at"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def adaptive_hypothesis_payload(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "run_id": row["run_id"],
        "target": row["target"],
        "type": row["hypothesis_type"],
        "entity": row["natural_key"],
        "statement": row["statement"],
        "state": row["status"],
        "confidence": round(float(row["confidence"]), 4),
        "rationale": row["rationale"],
        "supporting_evidence_count": int(row["supporting_evidence_count"]),
        "contradicting_evidence_count": int(row["contradicting_evidence_count"]),
        "weakening_evidence_count": int(row["weakening_evidence_count"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def adaptive_decision_payload(row: dict[str, Any]) -> dict[str, Any]:
    input_state = _redact(_json_object(row.get("input_state_json")))
    output_state = _redact(_json_object(row.get("output_state_json")))
    return {
        "id": row["id"],
        "run_id": row["run_id"],
        "candidate_id": row["candidate_id"],
        "hypothesis_id": row.get("hypothesis_id"),
        "target_entity_id": row.get("target_entity_id"),
        "decision": row["decision"],
        "action": row["action_type"],
        "collector": row["collector_name"],
        "priority": round(float(row["priority"]), 2),
        "score": round(float(row["score"]), 2),
        "reason": row["reason"],
        "rationale": row["candidate_rationale"],
        "policy_class": row["policy_class"],
        "policy_name": row.get("policy_name"),
        "policy_profile": row.get("policy_profile"),
        "status": row["candidate_status"],
        "input": input_state,
        "output": output_state,
        "decided_at": row["decided_at"],
    }


def adaptive_entity_payload(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "run_id": row["run_id"],
        "target": row["target"],
        "entity_type": row["entity_type"],
        "natural_key": row["natural_key"],
        "label": row["label"],
        "attributes": _redact(_json_object(row.get("attributes_json"))),
        "provenance": _redact(_json_object(row.get("provenance_json"))),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def adaptive_relationship_payload(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "run_id": row["run_id"],
        "source_entity_id": row["source_entity_id"],
        "target_entity_id": row["target_entity_id"],
        "source_type": row["source_type"],
        "source_key": row["source_key"],
        "target_type": row["target_type"],
        "target_key": row["target_key"],
        "relationship_type": row["relationship_type"],
        "attributes": _redact(_json_object(row.get("attributes_json"))),
        "provenance": _redact(_json_object(row.get("provenance_json"))),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
