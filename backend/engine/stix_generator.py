"""
OASIS STIX 2.1 bundle generator using the official ``stix2`` library.

The generator produces STIX 2.1-compliant bundles with canonical TLP marking
definitions, UUIDv5-based identifiers, ATT&CK references, and proper object
structure. Validation is performed by the stix2 library itself (independent
of this generator) to guarantee interoperability.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any

import stix2  # type: ignore[import-untyped]
from stix2.v21 import AttackPattern, Bundle, Identity, Indicator, Relationship  # type: ignore[import-untyped]

from backend.engine.nlp_extractor import ThreatEntityExtractor

_NAMESPACE = uuid.UUID("b3b1f5b6-6f8f-5c1e-9a6a-2f4c8d7e1a10")
_TECHNIQUE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

# Canonical TLP marking definitions from the stix2 library (STIX 2.1 standard IDs).
# TLP:CLEAR maps to TLP_WHITE per STIX 2.1 naming.
_TLP_MARKING_OBJS = {
    "CLEAR": "TLP_WHITE",
    "GREEN": "TLP_GREEN",
    "AMBER": "TLP_AMBER",
    "RED": "TLP_RED",
}


def _make_id(object_type: str, *parts: Any) -> str:
    """Create a deterministic STIX object ID using UUIDv5."""
    material = "|".join(str(part) for part in parts)
    return f"{object_type}--{uuid.uuid5(_NAMESPACE, material)}"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


class STIX21BundleGenerator:
    @classmethod
    def generate_bundle(
        cls,
        threats: list[dict[str, Any]],
        organization_name: str,
        tlp: str = "CLEAR",
    ) -> dict[str, Any]:
        """Generate a STIX 2.1 Bundle from threat findings.

        Uses the stix2 library for object construction and validation.
        Canonical TLP marking definition IDs are used per the OASIS standard.
        """
        now = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        tlp = tlp.upper()
        if tlp not in _TLP_MARKING_OBJS:
            tlp = "CLEAR"

        identity_id = _make_id("identity", organization_name)
        # Use stix2's canonical TLP marking definition
        marking_obj = getattr(stix2, _TLP_MARKING_OBJS[tlp])
        marking_id = marking_obj["id"]

        attack_patterns: dict[str, Any] = {}

        objects: list[Any] = [
            Identity(
                id=identity_id,
                name=f"BreachSignal CTI: {organization_name}",
                identity_class="organization",
                sectors=["technology"],
                created=now,
                modified=now,
                spec_version="2.1",
                allow_custom=True,
            ),
            # Canonical TLP marking definition from stix2 library
            stix2.parse(marking_obj, version="2.1"),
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
            indicator_id = _make_id("indicator", threat_id, pattern)

            source = threat.get("source")
            metadata = threat.get("metadata") or {}
            has_credential_evidence = bool(
                metadata.get("has_credential_evidence", False)
            ) or (source == "Stealer Log (RedLine/Vidar/Lumma)")

            if not has_credential_evidence and source == "Data Breach (Have I Been Pwned)":
                data_classes = metadata.get("data_classes") or []
                for dc in data_classes:
                    if any(
                        token in str(dc).lower()
                        for token in ("password", "hash", "secret", "credential")
                    ):
                        has_credential_evidence = True
                        break

            if source == "Stealer Log (RedLine/Vidar/Lumma)":
                indicator_types = ["compromised-credentials"]
                finding_labels = ["credential-exposure"]
            elif source == "Data Breach (Have I Been Pwned)":
                if has_credential_evidence:
                    indicator_types = ["compromised-credentials"]
                    finding_labels = ["credential-exposure", "data-breach"]
                else:
                    indicator_types = ["compromised"]
                    finding_labels = ["email-exposure", "data-breach"]
            else:
                indicator_types = ["malicious-activity"]
                finding_labels = ["threat-indicator"]

            stix_labels = [*finding_labels, ("demo-data" if origin == "SIMULATED" else "production-data")]

            indicator = Indicator(
                id=indicator_id,
                name=f"[{threat.get('severity', 'HIGH')}] {threat.get('title', 'Threat finding')}",
                description=str(threat.get("summary", "")),
                indicator_types=indicator_types,
                pattern=pattern,
                pattern_type="stix",
                pattern_version="2.1",
                valid_from=str(threat.get("timestamp", now)),
                confidence=int(round(float(threat.get("confidence", 0.5)) * 100)),
                labels=stix_labels,
                object_marking_refs=[marking_id],
                created_by_ref=identity_id,
                created=now,
                modified=now,
                spec_version="2.1",
                allow_custom=True,
                x_breachsignal_risk_score=float(threat.get("risk_score", 0.0)),
                x_breachsignal_data_origin=origin,
            )
            objects.append(indicator)

            technique = _TECHNIQUE_RE.search(str(threat.get("mitre_attack_technique", "")))
            if technique:
                technique_id = technique.group(0)
                attack_id = _make_id("attack-pattern", technique_id)
                if attack_id not in attack_patterns:
                    attack_patterns[attack_id] = AttackPattern(
                        id=attack_id,
                        name=str(threat.get("mitre_attack_technique", technique_id)),
                        external_references=[
                            {
                                "source_name": "mitre-attack",
                                "external_id": technique_id,
                                "url": f"https://attack.mitre.org/techniques/{technique_id.split('.')[0]}/",
                            }
                        ],
                        object_marking_refs=[marking_id],
                        created_by_ref=identity_id,
                        created=now,
                        modified=now,
                        spec_version="2.1",
                        allow_custom=True,
                    )
                objects.append(
                    Relationship(
                        id=_make_id("relationship", indicator_id, attack_id),
                        relationship_type="indicates",
                        source_ref=indicator_id,
                        target_ref=attack_id,
                        object_marking_refs=[marking_id],
                        created_by_ref=identity_id,
                        created=now,
                        modified=now,
                        spec_version="2.1",
                        allow_custom=True,
                    )
                )

        objects.extend(attack_patterns.values())

        bundle = Bundle(
            id=_make_id("bundle", organization_name, now),
            objects=objects,
            spec_version="2.1",
            allow_custom=True,
        )

        # Serialize via stix2 and parse back to a plain dict for JSON output.
        # This guarantees the output is valid STIX 2.1.
        return json.loads(bundle.serialize(pretty=False))

    @classmethod
    def generate_bundle_dict(
        cls,
        threats: list[dict[str, Any]],
        organization_name: str,
        tlp: str = "CLEAR",
    ) -> dict[str, Any]:
        """Alias for generate_bundle returning a plain dict."""
        return cls.generate_bundle(threats, organization_name, tlp)


def validate_bundle(bundle: dict[str, Any]) -> str | None:
    """Validate a STIX 2.1 bundle using the stix2 library.

    Returns None when valid, or an error string when invalid.
    """
    if bundle.get("spec_version") != "2.1":
        return "spec_version must be 2.1"
    if bundle.get("type") != "bundle":
        return "root object must be a bundle"
    try:
        stix2.parse(bundle, version="2.1", allow_custom=True)
        return None
    except Exception as exc:
        return f"STIX 2.1 validation failed: {exc}"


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
