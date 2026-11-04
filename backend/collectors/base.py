"""Shared collector contracts and helpers."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

_NAMESPACE = uuid.UUID("0d6f0a1e-2a4e-5f2b-8d7e-1c3b5a9e7f21")


def stable_id(prefix: str, *parts: Any) -> str:
    material = "|".join(str(part) for part in parts)
    return f"{prefix}-{uuid.uuid5(_NAMESPACE, material).hex[:16]}"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class CollectorOutcome:
    name: str
    layer: int
    status: str  # ok | skipped | error | simulated
    data_origin: str  # LIVE | SIMULATED | NONE
    findings: List[Dict[str, Any]] = field(default_factory=list)
    notes: str = ""
    duration_ms: float = 0.0
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "layer": self.layer,
            "name": self.name,
            "status": self.status,
            "data_origin": self.data_origin,
            "findings_count": len(self.findings),
            "notes": self.notes,
            "duration_ms": round(self.duration_ms, 1),
        }


def build_finding(
    *,
    prefix: str,
    key: str,
    domain: str,
    source: str,
    source_channel: str,
    severity: str,
    title: str,
    summary: str,
    raw_payload: str,
    mitre: str,
    confidence: float,
    remediation: str,
    data_origin: str,
    status: str = "ACTIVE",
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "id": stable_id(prefix, domain, key),
        "timestamp": utc_now(),
        "target_domain": domain,
        "target_entity": domain.split(".")[0].upper()[:64],
        "source": source,
        "source_channel": source_channel[:200],
        "severity": severity,
        "risk_score": 0.0,  # assigned by the risk engine
        "title": title[:200],
        "summary": summary[:2000],
        "raw_payload_snippet": raw_payload[:4000],
        "mitre_attack_technique": mitre[:120],
        "confidence": max(0.0, min(1.0, float(confidence))),
        "remediation_action": remediation[:1000],
        "status": status[:64],
        "data_origin": data_origin,
        "metadata": metadata or {},
    }
