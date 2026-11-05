"""Deterministic normalization of existing BreachSignal collector outputs.

Phase 2 turns collector outcomes into durable observations and graph records.
It does not schedule collectors, score hypotheses, or execute planner actions.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from backend.adaptive.contracts import stable_adaptive_id
from backend.collectors.base import CollectorOutcome


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _slug(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    return cleaned or "unknown"


@dataclass(frozen=True)
class EvidenceBundle:
    run: dict[str, Any]
    entities: list[dict[str, Any]]
    relationships: list[dict[str, Any]]
    observations: list[dict[str, Any]]
    evidence_links: list[dict[str, Any]]


class ObservationNormalizer:
    """Normalize current collector contracts without inventing evidence."""

    VERSION = "phase2-v1"
    FAILURE_STATES = {
        "TIMEOUT",
        "QUERY_FAILED",
        "MALFORMED_RESPONSE",
        "ERROR",
        "FAILED",
    }

    def normalize_outcomes(
        self,
        *,
        target: str,
        run_id: str,
        outcomes: list[CollectorOutcome],
        previous_run_id: str | None = None,
        trigger: str = "SCAN",
    ) -> EvidenceBundle:
        created_at = _now()
        entities: dict[tuple[str, str], dict[str, Any]] = {}
        relationships: dict[str, dict[str, Any]] = {}
        observations: dict[str, dict[str, Any]] = {}
        evidence_links: dict[str, dict[str, Any]] = {}

        root = self._ensure_entity(
            entities,
            run_id=run_id,
            target=target,
            entity_type="DOMAIN",
            natural_key=target,
            label=target,
            attributes={"identity_key": stable_adaptive_id("entity-key", "DOMAIN", target)},
        )

        for outcome in outcomes:
            provenance = self._provenance(outcome)
            collector_key = _slug(outcome.name)
            raw_observation = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=root["id"],
                collector=outcome.name,
                observation_type="COLLECTOR_RAW",
                natural_key=f"collector:{collector_key}",
                value={
                    "status": outcome.status,
                    "data_origin": outcome.data_origin,
                    "notes": outcome.notes,
                    "layer": outcome.layer,
                    "duration_ms": round(float(outcome.duration_ms), 1),
                    "details": outcome.details,
                    "findings": outcome.findings,
                },
                confidence=1.0,
                provenance=provenance,
                observed_at=self._observed_at(outcome.details),
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=raw_observation["id"],
                entity_id=root["id"],
                evidence_type="COLLECTOR_OUTPUT",
                artifact_ref=f"collector:{collector_key}",
                provenance=provenance,
            )

            self._normalize_findings(
                target=target,
                run_id=run_id,
                root=root,
                outcome=outcome,
                entities=entities,
                relationships=relationships,
                observations=observations,
                evidence_links=evidence_links,
            )

            if outcome.name.startswith("Live Surface OSINT"):
                self._normalize_surface(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("DNS Hygiene"):
                self._normalize_dns(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("Certificate Transparency"):
                self._normalize_ct(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("urlscan.io"):
                self._normalize_urlscan(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )

        run = {
            "id": run_id,
            "target": target,
            "status": "COMPLETED",
            "trigger": trigger,
            "previous_run_id": previous_run_id,
            "started_at": created_at,
            "completed_at": _now(),
            "created_at": created_at,
            "updated_at": _now(),
            "provenance": {
                "normalizer": self.VERSION,
                "source": "existing_collectors",
                "collector_count": len(outcomes),
            },
        }
        return EvidenceBundle(
            run=run,
            entities=list(entities.values()),
            relationships=list(relationships.values()),
            observations=list(observations.values()),
            evidence_links=list(evidence_links.values()),
        )

    def normalize_manual_stealers(
        self,
        *,
        target: str,
        run_id: str,
        records: list[dict[str, Any]],
        source: str,
        previous_run_id: str | None = None,
    ) -> EvidenceBundle:
        created_at = _now()
        entities: dict[tuple[str, str], dict[str, Any]] = {}
        relationships: dict[str, dict[str, Any]] = {}
        observations: dict[str, dict[str, Any]] = {}
        evidence_links: dict[str, dict[str, Any]] = {}

        root = self._ensure_entity(
            entities,
            run_id=run_id,
            target=target,
            entity_type="DOMAIN",
            natural_key=target,
            label=target,
            attributes={"identity_key": stable_adaptive_id("entity-key", "DOMAIN", target)},
        )
        for record in records:
            if str(record.get("target_domain", "")).lower() != target.lower():
                continue
            record_id = str(record.get("id", "")).strip()
            if not record_id:
                continue
            provenance = {
                "normalizer": self.VERSION,
                "source": source,
                "data_origin": str(record.get("data_origin", "MANUAL")),
                "mode": "manual-stealer-ingest",
            }
            observation = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=root["id"],
                collector="Manual Stealer Ingest",
                observation_type="MANUAL_STEALER_RECORD",
                natural_key=f"stealer:{record_id}",
                value=dict(record),
                confidence=float(record.get("confidence", 0.75)),
                provenance=provenance,
                observed_at=str(record.get("timestamp") or created_at),
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=observation["id"],
                entity_id=root["id"],
                evidence_type="MANUAL_RECORD",
                artifact_ref=f"stealer:{record_id}",
                provenance=provenance,
            )
            observed_url = str(
                record.get("observed_url") or record.get("compromised_service_url") or ""
            ).strip()
            if observed_url:
                endpoint = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=target,
                    entity_type="ENDPOINT",
                    natural_key=observed_url,
                    label=observed_url,
                    attributes={
                        "identity_key": stable_adaptive_id("entity-key", "ENDPOINT", observed_url)
                    },
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=root["id"],
                    target_entity_id=endpoint["id"],
                    relationship_type="REFERENCES_ENDPOINT",
                    provenance=provenance,
                )

        run = {
            "id": run_id,
            "target": target,
            "status": "COMPLETED",
            "trigger": "MANUAL",
            "previous_run_id": previous_run_id,
            "started_at": created_at,
            "completed_at": _now(),
            "created_at": created_at,
            "updated_at": _now(),
            "provenance": {
                "normalizer": self.VERSION,
                "source": source,
                "mode": "manual-stealer-ingest",
            },
        }
        return EvidenceBundle(
            run=run,
            entities=list(entities.values()),
            relationships=list(relationships.values()),
            observations=list(observations.values()),
            evidence_links=list(evidence_links.values()),
        )

    def _normalize_findings(
        self,
        *,
        target: str,
        run_id: str,
        root: dict[str, Any],
        outcome: CollectorOutcome,
        entities: dict[tuple[str, str], dict[str, Any]],
        relationships: dict[str, dict[str, Any]],
        observations: dict[str, dict[str, Any]],
        evidence_links: dict[str, dict[str, Any]],
    ) -> None:
        provenance = self._provenance(outcome)
        for finding in outcome.findings:
            finding_id = str(finding.get("id", "")).strip()
            if not finding_id:
                continue
            finding_entity = self._ensure_entity(
                entities,
                run_id=run_id,
                target=target,
                entity_type="FINDING",
                natural_key=finding_id,
                label=str(finding.get("title") or finding_id),
                attributes={
                    "identity_key": stable_adaptive_id("entity-key", "FINDING", finding_id),
                    "data_origin": str(finding.get("data_origin", outcome.data_origin)),
                },
            )
            self._add_relationship(
                relationships,
                run_id=run_id,
                source_entity_id=root["id"],
                target_entity_id=finding_entity["id"],
                relationship_type="HAS_FINDING",
                provenance=provenance,
            )
            observation = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=finding_entity["id"],
                collector=outcome.name,
                observation_type="FINDING",
                natural_key=f"finding:{finding_id}",
                value=dict(finding),
                confidence=float(finding.get("confidence", 0.5)),
                provenance=provenance,
                observed_at=str(finding.get("timestamp") or self._observed_at(outcome.details)),
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=observation["id"],
                entity_id=finding_entity["id"],
                evidence_type="FINDING_RECORD",
                artifact_ref=f"finding:{finding_id}",
                provenance=provenance,
            )

    def _normalize_ct(
        self,
        target: str,
        run_id: str,
        root: dict[str, Any],
        outcome: CollectorOutcome,
        entities: dict[tuple[str, str], dict[str, Any]],
        relationships: dict[str, dict[str, Any]],
        observations: dict[str, dict[str, Any]],
        evidence_links: dict[str, dict[str, Any]],
    ) -> None:
        if outcome.status != "ok":
            return
        provenance = self._provenance(outcome)
        subdomains = outcome.details.get("subdomains", [])
        if not isinstance(subdomains, list):
            return
        for item in sorted({str(value).strip().lower() for value in subdomains if value}):
            if not item or (item != target and not item.endswith("." + target)):
                continue
            entity = self._ensure_entity(
                entities,
                run_id=run_id,
                target=target,
                entity_type="DOMAIN",
                natural_key=item,
                label=item,
                attributes={"identity_key": stable_adaptive_id("entity-key", "DOMAIN", item)},
            )
            if entity["id"] != root["id"]:
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=root["id"],
                    target_entity_id=entity["id"],
                    relationship_type="CT_DISCLOSES",
                    provenance=provenance,
                )
            observation = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=entity["id"],
                collector=outcome.name,
                observation_type="CT_DOMAIN",
                natural_key=f"ct-domain:{item}",
                value={"domain": item},
                confidence=0.95,
                provenance=provenance,
                observed_at=self._observed_at(outcome.details),
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=observation["id"],
                entity_id=entity["id"],
                evidence_type="NORMALIZED_OBSERVATION",
                artifact_ref=f"ct-domain:{item}",
                provenance=provenance,
            )

    def _normalize_dns(
        self,
        target: str,
        run_id: str,
        root: dict[str, Any],
        outcome: CollectorOutcome,
        entities: dict[tuple[str, str], dict[str, Any]],
        relationships: dict[str, dict[str, Any]],
        observations: dict[str, dict[str, Any]],
        evidence_links: dict[str, dict[str, Any]],
    ) -> None:
        details = outcome.details
        provenance = self._provenance(outcome)
        errors = details.get("query_errors", {})
        if not isinstance(errors, dict):
            errors = {}
        mapping = {
            "MX": ("mx_status", "mx_records"),
            "SPF": ("spf_status", "spf_values"),
            "DMARC": ("dmarc_status", "dmarc_values"),
            "CAA": ("caa_status", "caa_records"),
        }
        for record_type, (status_key, values_key) in mapping.items():
            state = str(details.get(status_key, "")).strip().upper()
            if not state:
                continue
            values = details.get(values_key, [])
            value = {
                "record_type": record_type,
                "state": state,
                "records": values if isinstance(values, list) else [],
                "error": errors.get(record_type.lower()),
            }
            observation = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=root["id"],
                collector=outcome.name,
                observation_type=f"DNS_{record_type}",
                natural_key=f"dns:{record_type.lower()}:{target}",
                value=value,
                confidence=1.0 if state in {"PRESENT", "ABSENT_CONFIRMED", "NOANSWER"} else 0.5,
                provenance=provenance,
                observed_at=self._observed_at(details),
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=observation["id"],
                entity_id=root["id"],
                evidence_type=(
                    "QUERY_FAILURE" if state in self.FAILURE_STATES else "DNS_QUERY_RESULT"
                ),
                artifact_ref=f"dns:{record_type.lower()}:{target}",
                provenance=provenance,
            )

            if record_type == "MX" and state == "PRESENT" and isinstance(values, list):
                for record in values:
                    if not isinstance(record, dict):
                        continue
                    exchange = str(record.get("exchange", "")).strip().lower().rstrip(".")
                    if not exchange:
                        continue
                    host = self._ensure_entity(
                        entities,
                        run_id=run_id,
                        target=target,
                        entity_type="HOST",
                        natural_key=exchange,
                        label=exchange,
                        attributes={
                            "identity_key": stable_adaptive_id("entity-key", "HOST", exchange)
                        },
                    )
                    self._add_relationship(
                        relationships,
                        run_id=run_id,
                        source_entity_id=root["id"],
                        target_entity_id=host["id"],
                        relationship_type="MAIL_EXCHANGER",
                        provenance=provenance,
                    )

    def _normalize_surface(
        self,
        target: str,
        run_id: str,
        root: dict[str, Any],
        outcome: CollectorOutcome,
        entities: dict[tuple[str, str], dict[str, Any]],
        relationships: dict[str, dict[str, Any]],
        observations: dict[str, dict[str, Any]],
        evidence_links: dict[str, dict[str, Any]],
    ) -> None:
        details = outcome.details
        provenance = self._provenance(outcome)
        dns = details.get("dns", {})
        if isinstance(dns, dict) and str(dns.get("status")) == "RESOLVED":
            addresses = dns.get("ip_addresses", [])
            if isinstance(addresses, list):
                for address in sorted({str(value).strip() for value in addresses if value}):
                    ip_entity = self._ensure_entity(
                        entities,
                        run_id=run_id,
                        target=target,
                        entity_type="IP",
                        natural_key=address,
                        label=address,
                        attributes={"identity_key": stable_adaptive_id("entity-key", "IP", address)},
                    )
                    self._add_relationship(
                        relationships,
                        run_id=run_id,
                        source_entity_id=root["id"],
                        target_entity_id=ip_entity["id"],
                        relationship_type="RESOLVES_TO",
                        provenance=provenance,
                    )

        http = details.get("http_security", {})
        if isinstance(http, dict):
            final_url = str(http.get("final_url") or "").strip()
            if final_url:
                endpoint = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=target,
                    entity_type="ENDPOINT",
                    natural_key=final_url,
                    label=final_url,
                    attributes={
                        "identity_key": stable_adaptive_id("entity-key", "ENDPOINT", final_url)
                    },
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=root["id"],
                    target_entity_id=endpoint["id"],
                    relationship_type="EXPOSES_ENDPOINT",
                    provenance=provenance,
                )
            banner = str(http.get("server_banner") or "").strip()
            if banner:
                technology = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=target,
                    entity_type="TECHNOLOGY",
                    natural_key=banner,
                    label=banner,
                    attributes={
                        "identity_key": stable_adaptive_id("entity-key", "TECHNOLOGY", banner)
                    },
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=root["id"],
                    target_entity_id=technology["id"],
                    relationship_type="USES_TECHNOLOGY",
                    provenance=provenance,
                )

        tls = details.get("ssl_tls", {})
        if isinstance(tls, dict) and str(tls.get("status")) == "ACTIVE_TLS":
            certificate_key = str(
                tls.get("serial_number")
                or tls.get("subject_common_name")
                or tls.get("valid_until")
                or ""
            ).strip()
            if certificate_key:
                cert = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=target,
                    entity_type="CERTIFICATE",
                    natural_key=certificate_key,
                    label=str(tls.get("subject_common_name") or certificate_key),
                    attributes={
                        "identity_key": stable_adaptive_id(
                            "entity-key", "CERTIFICATE", certificate_key
                        )
                    },
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=root["id"],
                    target_entity_id=cert["id"],
                    relationship_type="PRESENTS_CERTIFICATE",
                    provenance=provenance,
                )

    def _normalize_urlscan(
        self,
        target: str,
        run_id: str,
        root: dict[str, Any],
        outcome: CollectorOutcome,
        entities: dict[tuple[str, str], dict[str, Any]],
        relationships: dict[str, dict[str, Any]],
        observations: dict[str, dict[str, Any]],
        evidence_links: dict[str, dict[str, Any]],
    ) -> None:
        if outcome.status != "ok":
            return
        details = outcome.details
        provenance = self._provenance(outcome)
        ips = details.get("ips", [])
        if isinstance(ips, list):
            for address in sorted({str(value).strip() for value in ips if value}):
                ip_entity = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=target,
                    entity_type="IP",
                    natural_key=address,
                    label=address,
                    attributes={"identity_key": stable_adaptive_id("entity-key", "IP", address)},
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=root["id"],
                    target_entity_id=ip_entity["id"],
                    relationship_type="URLSCAN_OBSERVED_IP",
                    provenance=provenance,
                )
        page_url = str(details.get("page_url") or "").strip()
        if page_url:
            endpoint = self._ensure_entity(
                entities,
                run_id=run_id,
                target=target,
                entity_type="ENDPOINT",
                natural_key=page_url,
                label=page_url,
                attributes={
                    "identity_key": stable_adaptive_id("entity-key", "ENDPOINT", page_url)
                },
            )
            self._add_relationship(
                relationships,
                run_id=run_id,
                source_entity_id=root["id"],
                target_entity_id=endpoint["id"],
                relationship_type="URLSCAN_PAGE",
                provenance=provenance,
            )
        server = str(details.get("server") or "").strip()
        if server:
            technology = self._ensure_entity(
                entities,
                run_id=run_id,
                target=target,
                entity_type="TECHNOLOGY",
                natural_key=server,
                label=server,
                attributes={
                    "identity_key": stable_adaptive_id("entity-key", "TECHNOLOGY", server)
                },
            )
            self._add_relationship(
                relationships,
                run_id=run_id,
                source_entity_id=root["id"],
                target_entity_id=technology["id"],
                relationship_type="URLSCAN_SERVER",
                provenance=provenance,
            )

    def _ensure_entity(
        self,
        entities: dict[tuple[str, str], dict[str, Any]],
        *,
        run_id: str,
        target: str,
        entity_type: str,
        natural_key: str,
        label: str,
        attributes: dict[str, Any],
    ) -> dict[str, Any]:
        normalized_key = natural_key.strip()
        identity = (entity_type, normalized_key)
        existing = entities.get(identity)
        if existing:
            return existing
        now = _now()
        entity = {
            "id": stable_adaptive_id("entity", run_id, entity_type, normalized_key),
            "run_id": run_id,
            "target": target,
            "entity_type": entity_type,
            "natural_key": normalized_key,
            "label": label,
            "attributes": attributes,
            "provenance": {"normalizer": self.VERSION},
            "created_at": now,
            "updated_at": now,
        }
        entities[identity] = entity
        return entity

    def _add_relationship(
        self,
        relationships: dict[str, dict[str, Any]],
        *,
        run_id: str,
        source_entity_id: str,
        target_entity_id: str,
        relationship_type: str,
        provenance: dict[str, Any],
    ) -> dict[str, Any]:
        relationship_id = stable_adaptive_id(
            "relationship",
            run_id,
            source_entity_id,
            relationship_type,
            target_entity_id,
        )
        existing = relationships.get(relationship_id)
        if existing:
            return existing
        now = _now()
        relationship = {
            "id": relationship_id,
            "run_id": run_id,
            "source_entity_id": source_entity_id,
            "target_entity_id": target_entity_id,
            "relationship_type": relationship_type,
            "attributes": {},
            "provenance": provenance,
            "created_at": now,
            "updated_at": now,
        }
        relationships[relationship_id] = relationship
        return relationship

    def _add_observation(
        self,
        observations: dict[str, dict[str, Any]],
        *,
        run_id: str,
        entity_id: str | None,
        collector: str,
        observation_type: str,
        natural_key: str,
        value: dict[str, Any],
        confidence: float,
        provenance: dict[str, Any],
        observed_at: str,
    ) -> dict[str, Any]:
        observation_id = stable_adaptive_id(
            "observation", run_id, collector, observation_type, natural_key
        )
        existing = observations.get(observation_id)
        if existing:
            return existing
        now = _now()
        observation = {
            "id": observation_id,
            "run_id": run_id,
            "entity_id": entity_id,
            "collector": collector,
            "observation_type": observation_type,
            "natural_key": natural_key,
            "value": value,
            "confidence": max(0.0, min(1.0, float(confidence))),
            "provenance": provenance,
            "observed_at": observed_at,
            "created_at": now,
            "updated_at": now,
        }
        observations[observation_id] = observation
        return observation

    def _add_evidence(
        self,
        evidence_links: dict[str, dict[str, Any]],
        *,
        run_id: str,
        observation_id: str,
        entity_id: str | None,
        evidence_type: str,
        artifact_ref: str,
        provenance: dict[str, Any],
    ) -> dict[str, Any]:
        evidence_id = stable_adaptive_id(
            "evidence", run_id, observation_id, evidence_type, artifact_ref
        )
        existing = evidence_links.get(evidence_id)
        if existing:
            return existing
        evidence = {
            "id": evidence_id,
            "run_id": run_id,
            "observation_id": observation_id,
            "entity_id": entity_id,
            "evidence_type": evidence_type,
            "artifact_ref": artifact_ref,
            "provenance": provenance,
            "created_at": _now(),
        }
        evidence_links[evidence_id] = evidence
        return evidence

    def _provenance(self, outcome: CollectorOutcome) -> dict[str, Any]:
        return {
            "normalizer": self.VERSION,
            "collector": outcome.name,
            "layer": outcome.layer,
            "collector_status": outcome.status,
            "data_origin": outcome.data_origin,
        }

    @staticmethod
    def _observed_at(details: dict[str, Any]) -> str:
        candidate = details.get("scanned_at_utc") if isinstance(details, dict) else None
        return str(candidate or _now())


def canonical_material_value(value: dict[str, Any]) -> str:
    """Stable JSON helper used by material-delta comparison."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
