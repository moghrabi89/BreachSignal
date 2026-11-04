"""
OASIS STIX 2.1 bundle generator.

IDs are deterministic (UUIDv5) so repeated exports of the same evidence are
idempotent, and every object carries a TLP marking and provenance.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any

from backend.engine.nlp_extractor import ThreatEntityExtractor

_NAMESPACE = uuid.UUID("b3b1f5b6-6f8f-5c1e-9a6a-2f4c8d7e1a10")
_TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


class STIX21BundleGenerator:
    @classmethod
    def _id(cls, object_type: str, *parts: Any) -> str:
        material = "|".join(str(part) for part in parts)
        return f"{object_type}--{uuid.uuid5(_NAMESPACE, material)}"

    @classmethod
    def generate_bundle(
        cls,
        threats: list[dict[str, Any]],
        organization_name: str,
        tlp: str = "CLEAR",
    ) -> dict[str, Any]:
        now = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        tlp = tlp.upper()
        identity_id = cls._id("identity", organization_name)
        marking_id = cls._id("marking-definition", "tlp", tlp)
        attack_patterns: dict[str, dict[str, Any]] = {}

        objects: list[dict[str, Any]] = [
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": identity_id,
                "created": now,
                "modified": now,
                "name": f"BreachSignal CTI: {organization_name}",
                "identity_class": "organization",
                "sectors": ["technology"],
            },
            {
                "type": "marking-definition",
                "spec_version": "2.1",
                "id": marking_id,
                "created": now,
                "name": f"TLP:{tlp}",
                "definition_type": "tlp",
                "definition": {"tlp": tlp.lower()},
            },
        ]

        for threat in threats:
            threat_id = str(threat.get("id", "unknown"))
            domain = str(threat.get("target_domain", "unknown.invalid"))
            entities = ThreatEntityExtractor.extract_entities(
                " ".join(
                    [
                        str(threat.get("title", "")),
                        str(threat.get("summary", "")),
                        str(threat.get("raw_payload_snippet", "")),
                    ]
                )
            )
            patterns = [f"[domain-name:value = '{_escape(domain)}']"]
            for email in entities.get("emails", [])[:5]:
                patterns.append(f"[email-addr:value = '{_escape(email)}']")
            for ip in entities.get("ips", [])[:5]:
                patterns.append(f"[ipv4-addr:value = '{_escape(ip)}']")
            pattern = " OR ".join(patterns)

            origin = str(threat.get("data_origin", "SIMULATED")).upper()
            indicator_id = cls._id("indicator", threat_id, pattern)
            indicator = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "object_marking_refs": [marking_id],
                "name": f"[{threat.get('severity', 'HIGH')}] {threat.get('title', 'Threat finding')}",
                "description": str(threat.get("summary", "")),
                "indicator_types": [
                    "compromised-credentials"
                    if threat.get("source") == "Stealer Log (RedLine/Vidar/Lumma)"
                    else "malicious-activity"
                ],
                "pattern": pattern,
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": str(threat.get("timestamp", now)),
                "confidence": int(round(float(threat.get("confidence", 0.5)) * 100)),
                "labels": ["demo-data"] if origin == "SIMULATED" else ["production-data"],
                "x_breachsignal_risk_score": float(threat.get("risk_score", 0.0)),
                "x_breachsignal_data_origin": origin,
            }
            objects.append(indicator)

            technique = _TECHNIQUE_RE.search(str(threat.get("mitre_attack_technique", "")))
            if technique:
                technique_id = technique.group(0)
                attack_id = cls._id("attack-pattern", technique_id)
                if attack_id not in attack_patterns:
                    attack_patterns[attack_id] = {
                        "type": "attack-pattern",
                        "spec_version": "2.1",
                        "id": attack_id,
                        "created": now,
                        "modified": now,
                        "created_by_ref": identity_id,
                        "object_marking_refs": [marking_id],
                        "name": str(threat.get("mitre_attack_technique", technique_id)),
                        "external_references": [
                            {
                                "source_name": "mitre-attack",
                                "external_id": technique_id,
                                "url": f"https://attack.mitre.org/techniques/{technique_id.split('.')[0]}/",
                            }
                        ],
                    }
                objects.append(
                    {
                        "type": "relationship",
                        "spec_version": "2.1",
                        "id": cls._id("relationship", indicator_id, attack_id),
                        "created": now,
                        "modified": now,
                        "created_by_ref": identity_id,
                        "object_marking_refs": [marking_id],
                        "relationship_type": "indicates",
                        "source_ref": indicator_id,
                        "target_ref": attack_id,
                    }
                )

        objects.extend(attack_patterns.values())
        return {
            "type": "bundle",
            "id": cls._id("bundle", organization_name, now),
            "spec_version": "2.1",
            "objects": _dedupe(objects),
        }


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _dedupe(objects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    result: list[dict[str, Any]] = []
    for obj in objects:
        obj_id = obj.get("id")
        if obj_id and obj_id in seen:
            continue
        if obj_id:
            seen.add(obj_id)
        result.append(obj)
    return result


def validate_bundle(bundle: dict[str, Any]) -> str | None:
    """Minimal structural validation used by tests and the export endpoint."""
    if bundle.get("type") != "bundle":
        return "root object must be a bundle"
    if bundle.get("spec_version") != "2.1":
        return "spec_version must be 2.1"
    if not str(bundle.get("id", "")).startswith("bundle--"):
        return "bundle id is invalid"
    objects = bundle.get("objects")
    if not isinstance(objects, list) or not objects:
        return "bundle must contain objects"
    required = {
        "identity": {"name"},
        "indicator": {"pattern", "pattern_type", "valid_from"},
        "attack-pattern": {"name"},
        "relationship": {"relationship_type", "source_ref", "target_ref"},
        "marking-definition": {"definition_type", "definition"},
    }
    for obj in objects:
        obj_type = obj.get("type")
        if obj_type not in required:
            return f"unsupported object type: {obj_type}"
        missing = required[obj_type] - set(obj)
        if missing:
            return f"{obj_type} missing {sorted(missing)}"
        if not str(obj.get("id", "")).startswith(f"{obj_type}--"):
            return f"{obj_type} has an invalid id"
    return None
