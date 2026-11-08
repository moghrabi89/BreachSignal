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

from backend.adaptive.app_contracts import normalize_app_url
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

            if outcome.name in {
                "Breach Intelligence Providers",
                "Local Web Intelligence Providers",
                "Repository Intelligence Providers",
            }:
                self._normalize_provider_results(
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
            elif outcome.name.startswith("ApplicationMapper") or outcome.name.startswith("Application Mapper"):
                self._normalize_application_mapping(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("SecurityPostureValidator") or outcome.name.startswith("Security Posture"):
                self._normalize_posture_validation(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("ApiContractValidator") or outcome.name.startswith("API Contract"):
                self._normalize_api_contract_validation(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("BolaValidator") or outcome.name.startswith("BOLA"):
                self._normalize_bola_validation(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("BflaValidator") or outcome.name.startswith("BFLA"):
                self._normalize_bfla_validation(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("TokenObserver") or outcome.name.startswith("Token"):
                self._normalize_token_observation(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("AuthenticatedApplicationMapper"):
                self._normalize_authenticated_mapping(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("AuthenticatedDifferentialValidator"):
                self._normalize_authenticated_differential(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name.startswith("BoundaryValidator"):
                self._normalize_boundary_validation(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name in (
                "SqlInjectionValidator",
                "XssValidator",
                "SstiValidator",
                "SsrfValidator",
                "LfiValidator",
                "RfiValidator",
                "CommandInjectionValidator",
                "ApiInputValidator",
                "GraphqlInputValidator",
            ):
                self._normalize_dast_validation(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name in (
                "sequence_prereq_validator",
                "replay_idempotency_validator",
                "limit_boundary_validator",
                "approval_state_validator",
            ):
                self._normalize_business_logic_validation(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name == "controlled_exploitability_prover":
                self._normalize_controlled_exploitability(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name == "targeted_retest_executor":
                self._normalize_targeted_retest(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )
            elif outcome.name == "AuthorizationMatrixManager" or outcome.name.startswith("AuthorizationMatrix"):
                self._normalize_authorization_matrix(
                    target, run_id, root, outcome, entities, relationships, observations,
                    evidence_links
                )

        mapping_metadata: dict[str, Any] | None = None
        for outcome in outcomes:
            if "mapping_completeness" in outcome.details:
                mapping_metadata = outcome.details["mapping_completeness"]
            elif "completeness" in outcome.details and "Application" in outcome.name:
                comp = str(outcome.details["completeness"]).upper()
                mapping_metadata = {
                    "status": comp,
                    "complete": comp == "COMPLETE",
                    "partial": comp == "PARTIAL",
                    "limit_reached": comp == "LIMIT_REACHED",
                    "failed": comp == "FAILED",
                }

        run_provenance: dict[str, Any] = {
            "normalizer": self.VERSION,
            "source": "existing_collectors",
            "collector_count": len(outcomes),
        }
        if mapping_metadata:
            run_provenance["mapping_completeness"] = mapping_metadata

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
            "provenance": run_provenance,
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

    def _normalize_provider_results(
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
        provider_results = outcome.details.get("provider_results", [])
        if not isinstance(provider_results, list):
            return

        legacy_names = {
            "urlscan": "urlscan.io (provider enrichment)",
            "hibp": "Have I Been Pwned (provider enrichment)",
            "github": "GitHub Code Search (provider enrichment)",
        }
        for item in provider_results:
            if not isinstance(item, dict):
                continue
            provider = str(item.get("provider") or "unknown")
            collector_name = f"provider:{provider}"
            provider_status = str(item.get("status") or "UNAVAILABLE")
            coverage = str(item.get("coverage") or "UNVERIFIED")
            origin = str(item.get("origin") or "LOCAL")
            provenance = {
                "normalizer": self.VERSION,
                "collector": collector_name,
                "provider": provider,
                "provider_status": provider_status,
                "coverage_state": coverage,
                "evidence_origin": origin,
            }
            observation = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=root["id"],
                collector=collector_name,
                observation_type="PROVIDER_COVERAGE",
                natural_key=f"provider-coverage:{provider}",
                value={
                    "provider": provider,
                    "status": provider_status,
                    "coverage": coverage,
                    "origin": origin,
                    "authoritative": bool(item.get("authoritative", False)),
                    "notes": str(item.get("notes") or "")[:1000],
                },
                confidence=1.0,
                provenance=provenance,
                observed_at=_now(),
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=observation["id"],
                entity_id=root["id"],
                evidence_type="PROVIDER_COVERAGE",
                artifact_ref=f"provider:{provider}",
                provenance=provenance,
            )

            embedded_findings: list[dict[str, Any]] = []
            evidence_rows = item.get("evidence", [])
            if isinstance(evidence_rows, list):
                for evidence in evidence_rows:
                    if not isinstance(evidence, dict):
                        continue
                    rows = evidence.get("findings")
                    if isinstance(rows, list):
                        embedded_findings.extend(
                            row for row in rows if isinstance(row, dict)
                        )
            if embedded_findings:
                nested = CollectorOutcome(
                    name=legacy_names.get(provider, collector_name),
                    layer=outcome.layer,
                    status="ok",
                    data_origin=outcome.data_origin,
                    findings=embedded_findings,
                    notes=f"Provider evidence expanded from {provider}.",
                    details={
                        "provider": provider,
                        "coverage_state": coverage,
                        "data_origin": origin,
                    },
                )
                self._normalize_findings(
                    target=target,
                    run_id=run_id,
                    root=root,
                    outcome=nested,
                    entities=entities,
                    relationships=relationships,
                    observations=observations,
                    evidence_links=evidence_links,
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

    def normalize_mapping_result(
        self,
        *,
        target: str,
        run_id: str,
        result: Any,
        previous_run_id: str | None = None,
        trigger: str = "APPLICATION_MAPPER",
    ) -> EvidenceBundle:
        outcome = result.as_collector_outcome()
        return self.normalize_outcomes(
            target=target,
            run_id=run_id,
            outcomes=[outcome],
            previous_run_id=previous_run_id,
            trigger=trigger,
        )

    def _normalize_application_mapping(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )
        self._add_relationship(
            relationships,
            run_id=run_id,
            source_entity_id=root["id"],
            target_entity_id=app_entity["id"],
            relationship_type="EXPOSES_APPLICATION",
            provenance=provenance,
        )

        observed_at = self._observed_at(details)

        topology_summary = {
            "target": clean_target,
            "completeness": details.get("completeness", "COMPLETE"),
            "pages_count": len(details.get("pages", [])),
            "endpoints_count": len(details.get("endpoints", [])),
            "forms_count": len(details.get("forms", [])),
            "scripts_count": len(details.get("scripts", [])),
            "openapi_docs_count": len(details.get("openapi_docs", [])),
            "auth_surfaces_count": len(details.get("auth_surfaces", [])),
            "failures_count": len(details.get("failures", [])),
        }
        topo_obs = self._add_observation(
            observations,
            run_id=run_id,
            entity_id=app_entity["id"],
            collector=outcome.name,
            observation_type="APPLICATION_TOPOLOGY",
            natural_key=f"topology:{clean_target}",
            value=topology_summary,
            confidence=1.0,
            provenance=provenance,
            observed_at=observed_at,
        )
        self._add_evidence(
            evidence_links,
            run_id=run_id,
            observation_id=topo_obs["id"],
            entity_id=app_entity["id"],
            evidence_type="APPLICATION_TOPOLOGY",
            artifact_ref=f"topology:{clean_target}",
            provenance=provenance,
        )

        for page in details.get("pages", []):
            page_url = str(page.get("discovered_url") or page.get("url") or "")
            norm = normalize_app_url(page_url, allowed_host=clean_target)
            if norm:
                page_key = norm.identity_url
                page_ent = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=clean_target,
                    entity_type="PAGE",
                    natural_key=page_key,
                    label=norm.path,
                    attributes={"url": norm.identity_url, "path": norm.path, "title": page.get("title", "")},
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=app_entity["id"],
                    target_entity_id=page_ent["id"],
                    relationship_type="HAS_PAGE",
                    provenance=provenance,
                )
                obs = self._add_observation(
                    observations,
                    run_id=run_id,
                    entity_id=page_ent["id"],
                    collector=outcome.name,
                    observation_type="APPLICATION_PAGE_DISCOVERED",
                    natural_key=page_key,
                    value=page,
                    confidence=float(page.get("confidence", 0.9)),
                    provenance=provenance,
                    observed_at=observed_at,
                )
                self._add_evidence(
                    evidence_links,
                    run_id=run_id,
                    observation_id=obs["id"],
                    entity_id=page_ent["id"],
                    evidence_type="HTTP_PAGE",
                    artifact_ref=page_key,
                    provenance=provenance,
                )

        for endpoint in details.get("endpoints", []):
            method = str(endpoint.get("method") or "GET").upper()
            path = str(endpoint.get("path") or "/")
            ep_key = f"{method} {path}"
            etype = "API_ENDPOINT" if endpoint.get("is_api") else "ENDPOINT"
            ep_ent = self._ensure_entity(
                entities,
                run_id=run_id,
                target=clean_target,
                entity_type=etype,
                natural_key=ep_key,
                label=ep_key,
                attributes={
                    "method": method,
                    "path": path,
                    "is_api": bool(endpoint.get("is_api", False)),
                    "content_type": endpoint.get("content_type", ""),
                },
            )
            self._add_relationship(
                relationships,
                run_id=run_id,
                source_entity_id=app_entity["id"],
                target_entity_id=ep_ent["id"],
                relationship_type="EXPOSES_ENDPOINT",
                provenance=provenance,
            )
            disc_from = str(endpoint.get("discovered_from") or "")
            norm_disc = normalize_app_url(disc_from, allowed_host=clean_target) if disc_from else None
            if norm_disc:
                disc_page_ent = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=clean_target,
                    entity_type="PAGE",
                    natural_key=norm_disc.identity_url,
                    label=norm_disc.path,
                    attributes={"url": norm_disc.identity_url, "path": norm_disc.path},
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=disc_page_ent["id"],
                    target_entity_id=ep_ent["id"],
                    relationship_type="REFERENCES_ENDPOINT",
                    provenance=provenance,
                )
            obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=ep_ent["id"],
                collector=outcome.name,
                observation_type="APPLICATION_ENDPOINT_DISCOVERED",
                natural_key=ep_key,
                value=endpoint,
                confidence=float(endpoint.get("confidence", 0.8)),
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=obs["id"],
                entity_id=ep_ent["id"],
                evidence_type="HTTP_ENDPOINT",
                artifact_ref=ep_key,
                provenance=provenance,
            )

        for form in details.get("forms", []):
            action = str(form.get("action_url") or "/")
            f_method = str(form.get("method") or "GET").upper()
            src_url = str(form.get("source_url") or "")
            norm_src = normalize_app_url(src_url, allowed_host=clean_target)
            norm_act = normalize_app_url(action, base_url=src_url, allowed_host=clean_target)
            form_key = f"{norm_src.path if norm_src else src_url} -> {f_method} {norm_act.path if norm_act else action}"
            form_ent = self._ensure_entity(
                entities,
                run_id=run_id,
                target=clean_target,
                entity_type="FORM",
                natural_key=form_key,
                label=f"Form [{f_method} {norm_act.path if norm_act else action}]",
                attributes={
                    "action": norm_act.sanitized_url if norm_act else action,
                    "method": f_method,
                    "has_password": bool(form.get("has_password_field", False)),
                    "is_auth": bool(form.get("is_auth_surface", False)),
                },
            )
            if norm_src:
                parent_page_ent = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=clean_target,
                    entity_type="PAGE",
                    natural_key=norm_src.identity_url,
                    label=norm_src.path,
                    attributes={"url": norm_src.identity_url, "path": norm_src.path},
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=parent_page_ent["id"],
                    target_entity_id=form_ent["id"],
                    relationship_type="HAS_FORM",
                    provenance=provenance,
                )
            if norm_act:
                target_ep_ent = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=clean_target,
                    entity_type="ENDPOINT",
                    natural_key=f"{f_method} {norm_act.path}",
                    label=f"{f_method} {norm_act.path}",
                    attributes={"method": f_method, "path": norm_act.path},
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=form_ent["id"],
                    target_entity_id=target_ep_ent["id"],
                    relationship_type="SUBMITS_TO",
                    provenance=provenance,
                )
            obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=form_ent["id"],
                collector=outcome.name,
                observation_type="APPLICATION_FORM_DISCOVERED",
                natural_key=form_key,
                value=form,
                confidence=float(form.get("confidence", 0.8)),
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=obs["id"],
                entity_id=form_ent["id"],
                evidence_type="HTML_FORM",
                artifact_ref=form_key,
                provenance=provenance,
            )

        for script in details.get("scripts", []):
            script_url = str(script.get("script_url") or "")
            norm_script = normalize_app_url(script_url, allowed_host=clean_target)
            script_key = norm_script.identity_url if norm_script else script_url
            script_ent = self._ensure_entity(
                entities,
                run_id=run_id,
                target=clean_target,
                entity_type="SCRIPT",
                natural_key=script_key,
                label=norm_script.path if norm_script else script_url,
                attributes={
                    "url": script_key,
                    "is_external": bool(script.get("is_external", False)),
                },
            )
            src_page_url = str(script.get("source_url") or "")
            norm_src_page = normalize_app_url(src_page_url, allowed_host=clean_target)
            if norm_src_page:
                parent_p = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=clean_target,
                    entity_type="PAGE",
                    natural_key=norm_src_page.identity_url,
                    label=norm_src_page.path,
                    attributes={"url": norm_src_page.identity_url, "path": norm_src_page.path},
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=parent_p["id"],
                    target_entity_id=script_ent["id"],
                    relationship_type="LOADS_SCRIPT",
                    provenance=provenance,
                )
            for ref_ep in script.get("endpoints_referenced", []):
                parts = str(ref_ep).split(" ", 1)
                r_method = parts[0] if len(parts) == 2 else "GET"
                r_path = parts[1] if len(parts) == 2 else parts[0]
                ref_ent = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=clean_target,
                    entity_type="API_ENDPOINT",
                    natural_key=f"{r_method} {r_path}",
                    label=f"{r_method} {r_path}",
                    attributes={"method": r_method, "path": r_path, "is_api": True},
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=script_ent["id"],
                    target_entity_id=ref_ent["id"],
                    relationship_type="REFERENCES_ENDPOINT",
                    provenance=provenance,
                )
            obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=script_ent["id"],
                collector=outcome.name,
                observation_type="APPLICATION_SCRIPT_DISCOVERED",
                natural_key=script_key,
                value=script,
                confidence=float(script.get("confidence", 0.8)),
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=obs["id"],
                entity_id=script_ent["id"],
                evidence_type="SCRIPT_TAG",
                artifact_ref=script_key,
                provenance=provenance,
            )

        for doc in details.get("openapi_docs", []):
            schema_url = str(doc.get("schema_url") or "")
            norm_doc = normalize_app_url(schema_url, allowed_host=clean_target)
            doc_key = norm_doc.identity_url if norm_doc else schema_url
            openapi_ent = self._ensure_entity(
                entities,
                run_id=run_id,
                target=clean_target,
                entity_type="OPENAPI_DOCUMENT",
                natural_key=doc_key,
                label=str(doc.get("title") or "OpenAPI Spec"),
                attributes={
                    "url": doc_key,
                    "spec_version": str(doc.get("spec_version") or "3.0.0"),
                    "title": str(doc.get("title") or ""),
                    "endpoints_count": int(doc.get("endpoints_count", 0)),
                },
            )
            self._add_relationship(
                relationships,
                run_id=run_id,
                source_entity_id=app_entity["id"],
                target_entity_id=openapi_ent["id"],
                relationship_type="DEFINES_ENDPOINT",
                provenance=provenance,
            )
            obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=openapi_ent["id"],
                collector=outcome.name,
                observation_type="APPLICATION_OPENAPI_DISCOVERED",
                natural_key=doc_key,
                value=doc,
                confidence=float(doc.get("confidence", 0.9)),
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=obs["id"],
                entity_id=openapi_ent["id"],
                evidence_type="OPENAPI_SCHEMA",
                artifact_ref=doc_key,
                provenance=provenance,
            )

        for auth in details.get("auth_surfaces", []):
            login_url = str(auth.get("login_url") or "")
            auth_type = str(auth.get("auth_type") or "LOGIN_FORM")
            auth_key = f"{auth_type}:{login_url}"
            auth_ent = self._ensure_entity(
                entities,
                run_id=run_id,
                target=clean_target,
                entity_type="AUTH_SURFACE",
                natural_key=auth_key,
                label=f"AuthSurface [{auth_type}]",
                attributes={
                    "auth_type": auth_type,
                    "login_url": login_url,
                    "form_action": str(auth.get("form_action") or ""),
                    "indicators": auth.get("indicators", []),
                },
            )
            norm_login = normalize_app_url(login_url, allowed_host=clean_target)
            if norm_login:
                login_page_ent = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=clean_target,
                    entity_type="PAGE",
                    natural_key=norm_login.identity_url,
                    label=norm_login.path,
                    attributes={"url": norm_login.identity_url, "path": norm_login.path},
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=login_page_ent["id"],
                    target_entity_id=auth_ent["id"],
                    relationship_type="REQUIRES_AUTH_HINT",
                    provenance=provenance,
                )
            obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=auth_ent["id"],
                collector=outcome.name,
                observation_type="APPLICATION_AUTH_SURFACE",
                natural_key=auth_key,
                value=auth,
                confidence=float(auth.get("confidence", 0.9)),
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=obs["id"],
                entity_id=auth_ent["id"],
                evidence_type="AUTH_SURFACE",
                artifact_ref=auth_key,
                provenance=provenance,
            )

        for failure in details.get("failures", []):
            fail_key = f"{failure.get('error_type', 'UNKNOWN')}:{failure.get('source_url', '')}"
            self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="APPLICATION_MAPPING_FAILURE",
                natural_key=fail_key,
                value=failure,
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )

    def _normalize_posture_validation(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )
        self._add_relationship(
            relationships,
            run_id=run_id,
            source_entity_id=root["id"],
            target_entity_id=app_entity["id"],
            relationship_type="EXPOSES_APPLICATION",
            provenance=provenance,
        )

        observed_at = self._observed_at(details)
        total_inspected = int(details.get("total_inspected", 0))
        findings_list = details.get("findings") or outcome.findings or []

        assessment_val = {
            "target": clean_target,
            "total_inspected": total_inspected,
            "findings_count": len(findings_list),
            "completeness": details.get("completeness", "COMPLETE"),
            "stats": details.get("stats", {}),
        }
        obs = self._add_observation(
            observations,
            run_id=run_id,
            entity_id=app_entity["id"],
            collector=outcome.name,
            observation_type="SECURITY_POSTURE_ASSESSMENT",
            natural_key=f"posture:{clean_target}",
            value=assessment_val,
            confidence=1.0,
            provenance=provenance,
            observed_at=observed_at,
        )
        self._add_evidence(
            evidence_links,
            run_id=run_id,
            observation_id=obs["id"],
            entity_id=app_entity["id"],
            evidence_type="POSTURE_ASSESSMENT",
            artifact_ref=f"posture:{clean_target}",
            provenance=provenance,
        )

        for ep in details.get("endpoint_results", []):
            ep_url = str(ep.get("url") or "")
            norm_ep = normalize_app_url(ep_url, allowed_host=clean_target)
            if norm_ep:
                ep_ent = self._ensure_entity(
                    entities,
                    run_id=run_id,
                    target=clean_target,
                    entity_type="ENDPOINT",
                    natural_key=f"{ep.get('method', 'GET')} {norm_ep.path}",
                    label=f"{ep.get('method', 'GET')} {norm_ep.path}",
                    attributes={
                        "url": norm_ep.identity_url,
                        "path": norm_ep.path,
                        "method": ep.get("method", "GET"),
                        "status_code": ep.get("status_code", 200),
                        "is_api": bool(ep.get("is_api", False)),
                    },
                )
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=app_entity["id"],
                    target_entity_id=ep_ent["id"],
                    relationship_type="EXPOSES_ENDPOINT",
                    provenance=provenance,
                )

        for finding in findings_list:
            rule_id = str(finding.get("rule_id", "UNKNOWN"))
            t_url = str(finding.get("target_url", clean_target))
            finding_key = f"posture-finding:{rule_id}:{t_url}"
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="POSTURE_FINDING",
                natural_key=finding_key,
                value=dict(finding),
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="SECURITY_FINDING",
                artifact_ref=finding_key,
                provenance=provenance,
            )

    def _normalize_api_contract_validation(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )
        self._add_relationship(
            relationships,
            run_id=run_id,
            source_entity_id=root["id"],
            target_entity_id=app_entity["id"],
            relationship_type="EXPOSES_APPLICATION",
            provenance=provenance,
        )

        observed_at = self._observed_at(details)
        schema_url = str(details.get("schema_url", ""))
        spec_version = str(details.get("spec_version", ""))
        title = str(details.get("title", ""))

        openapi_entity: dict[str, Any] | None = None
        if schema_url or spec_version:
            openapi_key = schema_url or f"openapi:{clean_target}"
            openapi_entity = self._ensure_entity(
                entities,
                run_id=run_id,
                target=clean_target,
                entity_type="OPENAPI_DOCUMENT",
                natural_key=openapi_key,
                label=f"OpenAPI Spec ({spec_version or '3.0'})",
                attributes={
                    "schema_url": schema_url,
                    "spec_version": spec_version,
                    "title": title,
                    "total_operations": int(details.get("total_operations", 0)),
                },
            )
            self._add_relationship(
                relationships,
                run_id=run_id,
                source_entity_id=app_entity["id"],
                target_entity_id=openapi_entity["id"],
                relationship_type="DEFINES_ENDPOINT",
                provenance=provenance,
            )

        # Record overall API contract assessment observation
        assessment_val = {
            "target": clean_target,
            "schema_url": schema_url,
            "spec_version": spec_version,
            "title": title,
            "total_operations": int(details.get("total_operations", 0)),
            "documented_paths_count": len(details.get("documented_paths", [])),
            "observed_paths_count": len(details.get("observed_paths", [])),
            "undocumented_endpoints_count": len(details.get("undocumented_endpoints", [])),
            "unobserved_endpoints_count": len(details.get("unobserved_endpoints", [])),
            "deprecated_endpoints_count": len(details.get("deprecated_endpoints", [])),
            "findings_count": len(details.get("findings", [])),
            "completeness": str(details.get("completeness", "COMPLETE")).upper(),
            "notes": outcome.notes,
        }
        assessment_obs = self._add_observation(
            observations,
            run_id=run_id,
            entity_id=app_entity["id"],
            collector=outcome.name,
            observation_type="API_CONTRACT_ASSESSMENT",
            natural_key=f"api_contract_assessment:{clean_target}",
            value=assessment_val,
            confidence=0.95,
            provenance=provenance,
            observed_at=observed_at,
        )
        self._add_evidence(
            evidence_links,
            run_id=run_id,
            observation_id=assessment_obs["id"],
            entity_id=app_entity["id"],
            evidence_type="API_CONTRACT_METRICS",
            artifact_ref="api_contract_summary",
            provenance=provenance,
        )
        if openapi_entity:
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=assessment_obs["id"],
                entity_id=openapi_entity["id"],
                evidence_type="OPENAPI_SCHEMA_EVIDENCE",
                artifact_ref=schema_url or "openapi.json",
                provenance=provenance,
            )

        # Normalize operations as API_ENDPOINT entities
        for op in details.get("operations", []):
            if not isinstance(op, dict):
                continue
            op_path = str(op.get("path", "")).strip()
            op_method = str(op.get("method", "GET")).upper()
            if not op_path:
                continue
            ep_key = f"{clean_target}:{op_method}:{op_path}"
            ep_entity = self._ensure_entity(
                entities,
                run_id=run_id,
                target=clean_target,
                entity_type="API_ENDPOINT",
                natural_key=ep_key,
                label=f"{op_method} {op_path}",
                attributes={
                    "path": op_path,
                    "method": op_method,
                    "requires_auth": bool(op.get("requires_auth", False)),
                    "deprecated": bool(op.get("deprecated", False)),
                    "summary": str(op.get("summary", "")),
                },
            )
            self._add_relationship(
                relationships,
                run_id=run_id,
                source_entity_id=app_entity["id"],
                target_entity_id=ep_entity["id"],
                relationship_type="EXPOSES_ENDPOINT",
                provenance=provenance,
            )
            if openapi_entity:
                self._add_relationship(
                    relationships,
                    run_id=run_id,
                    source_entity_id=openapi_entity["id"],
                    target_entity_id=ep_entity["id"],
                    relationship_type="DEFINES_ENDPOINT",
                    provenance=provenance,
                )

        # Normalize undocumented endpoints as API_ENDPOINT entities + observations
        for undoc_path in details.get("undocumented_endpoints", []):
            clean_undoc = str(undoc_path).strip()
            if not clean_undoc:
                continue
            undoc_ep_key = f"{clean_target}:undoc:{clean_undoc}"
            undoc_entity = self._ensure_entity(
                entities,
                run_id=run_id,
                target=clean_target,
                entity_type="API_ENDPOINT",
                natural_key=undoc_ep_key,
                label=f"[Undocumented] {clean_undoc}",
                attributes={
                    "path": clean_undoc,
                    "is_api": True,
                    "documented": False,
                    "status": "OBSERVED_NOT_DOCUMENTED",
                },
            )
            self._add_relationship(
                relationships,
                run_id=run_id,
                source_entity_id=app_entity["id"],
                target_entity_id=undoc_entity["id"],
                relationship_type="EXPOSES_ENDPOINT",
                provenance=provenance,
            )
            undoc_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=undoc_entity["id"],
                collector=outcome.name,
                observation_type="UNDOCUMENTED_API_ENDPOINT",
                natural_key=f"undoc_api:{clean_target}:{clean_undoc}",
                value={
                    "target": clean_target,
                    "path": clean_undoc,
                    "status": "OBSERVED_NOT_DOCUMENTED",
                    "review_required": True,
                },
                confidence=0.85,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=undoc_obs["id"],
                entity_id=undoc_entity["id"],
                evidence_type="SHADOW_API_EXPOSURE",
                artifact_ref=clean_undoc,
                provenance=provenance,
            )

        # Normalize findings as API_CONTRACT_FINDING observations
        findings_list = details.get("findings") or outcome.findings or []
        for finding in findings_list:
            if not isinstance(finding, dict):
                continue
            rule_id = str(finding.get("rule_id", "API_CONTRACT_FINDING"))
            f_path = str(finding.get("path", ""))
            f_method = str(finding.get("method", ""))
            finding_key = f"{rule_id}:{f_path}:{f_method}".rstrip(":")
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="API_CONTRACT_FINDING",
                natural_key=f"api_finding:{clean_target}:{finding_key}",
                value=finding,
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="SECURITY_FINDING",
                artifact_ref=finding_key,
                provenance=provenance,
            )

    def _normalize_bola_validation(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )
        self._add_relationship(
            relationships,
            run_id=run_id,
            source_entity_id=root["id"],
            target_entity_id=app_entity["id"],
            relationship_type="EXPOSES_APPLICATION",
            provenance=provenance,
        )

        obj_id = str(details.get("object_id") or "unknown")
        ep_url = str(details.get("endpoint_url") or "")
        verdict = str(details.get("verdict") or "INCONCLUSIVE")

        assessment_obs = self._add_observation(
            observations,
            run_id=run_id,
            entity_id=app_entity["id"],
            collector=outcome.name,
            observation_type="BOLA_ASSESSMENT",
            natural_key=f"bola_assessment:{clean_target}:{obj_id}",
            value={
                "target": clean_target,
                "endpoint_url": ep_url,
                "object_id": obj_id,
                "verdict": verdict,
                "rationale": details.get("rationale", ""),
                "has_violations": bool(details.get("has_violations", False)),
                "total_comparisons": int(details.get("total_comparisons", 0)),
                "stats": details.get("stats", {}),
            },
            confidence=1.0,
            provenance=provenance,
            observed_at=observed_at,
        )
        self._add_evidence(
            evidence_links,
            run_id=run_id,
            observation_id=assessment_obs["id"],
            entity_id=app_entity["id"],
            evidence_type="BOLA_ASSESSMENT",
            artifact_ref=f"bola:{clean_target}:{obj_id}",
            provenance=provenance,
        )

        for comp in details.get("comparisons", []):
            if not isinstance(comp, dict):
                continue
            is_violation = bool(comp.get("is_violation", False))
            challenger_role = str(comp.get("challenger_role", ""))
            comp_key = f"bola_diff:{clean_target}:{obj_id}:{challenger_role}"
            obs_type = "AUTHORIZATION_VALIDATION_FAILURE" if is_violation else "AUTHORIZATION_DIFFERENTIAL"
            ev_type = "BOLA_VIOLATION" if is_violation else "AUTHORIZATION_ENFORCED"
            diff_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type=obs_type,
                natural_key=comp_key,
                value=comp,
                confidence=1.0 if is_violation else 0.9,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=diff_obs["id"],
                entity_id=app_entity["id"],
                evidence_type=ev_type,
                artifact_ref=comp_key,
                provenance=provenance,
            )

        for finding in details.get("findings", []) or outcome.findings:
            if not isinstance(finding, dict):
                continue
            rule_id = str(finding.get("rule_id", "BOLA_UNAUTHORIZED_OBJECT_ACCESS"))
            f_key = f"finding:{rule_id}:{clean_target}:{obj_id}"
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="AUTHORIZATION_VALIDATION_FAILURE",
                natural_key=f_key,
                value=finding,
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="SECURITY_FINDING",
                artifact_ref=f_key,
                provenance=provenance,
            )

    def _normalize_bfla_validation(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )
        self._add_relationship(
            relationships,
            run_id=run_id,
            source_entity_id=root["id"],
            target_entity_id=app_entity["id"],
            relationship_type="EXPOSES_APPLICATION",
            provenance=provenance,
        )

        ep_path = str(details.get("endpoint_path") or "/api")
        http_method = str(details.get("http_method") or "GET").upper()
        verdict = str(details.get("verdict") or "INCONCLUSIVE")

        assessment_obs = self._add_observation(
            observations,
            run_id=run_id,
            entity_id=app_entity["id"],
            collector=outcome.name,
            observation_type="BFLA_ASSESSMENT",
            natural_key=f"bfla_assessment:{clean_target}:{http_method}:{ep_path}",
            value={
                "target": clean_target,
                "endpoint_path": ep_path,
                "http_method": http_method,
                "verdict": verdict,
                "rationale": details.get("rationale", ""),
                "has_violations": bool(details.get("has_violations", False)),
                "total_comparisons": int(details.get("total_comparisons", 0)),
                "stats": details.get("stats", {}),
            },
            confidence=1.0,
            provenance=provenance,
            observed_at=observed_at,
        )
        self._add_evidence(
            evidence_links,
            run_id=run_id,
            observation_id=assessment_obs["id"],
            entity_id=app_entity["id"],
            evidence_type="BFLA_ASSESSMENT",
            artifact_ref=f"bfla:{clean_target}:{http_method}:{ep_path}",
            provenance=provenance,
        )

        for comp in details.get("comparisons", []):
            if not isinstance(comp, dict):
                continue
            is_violation = bool(comp.get("is_violation", False))
            tested_role = str(comp.get("tested_role", ""))
            comp_key = f"bfla_diff:{clean_target}:{http_method}:{ep_path}:{tested_role}"
            obs_type = "AUTHORIZATION_VALIDATION_FAILURE" if is_violation else "AUTHORIZATION_DIFFERENTIAL"
            ev_type = "BFLA_VIOLATION" if is_violation else "FUNCTION_AUTHORIZATION_ENFORCED"
            diff_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type=obs_type,
                natural_key=comp_key,
                value=comp,
                confidence=1.0 if is_violation else 0.9,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=diff_obs["id"],
                entity_id=app_entity["id"],
                evidence_type=ev_type,
                artifact_ref=comp_key,
                provenance=provenance,
            )

        for finding in details.get("findings", []) or outcome.findings:
            if not isinstance(finding, dict):
                continue
            rule_id = str(finding.get("rule_id", "BFLA_UNAUTHORIZED_FUNCTION_ACCESS"))
            f_key = f"finding:{rule_id}:{clean_target}:{http_method}:{ep_path}"
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="AUTHORIZATION_VALIDATION_FAILURE",
                natural_key=f_key,
                value=finding,
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="SECURITY_FINDING",
                artifact_ref=f_key,
                provenance=provenance,
            )

    def _normalize_token_observation(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )
        self._add_relationship(
            relationships,
            run_id=run_id,
            source_entity_id=root["id"],
            target_entity_id=app_entity["id"],
            relationship_type="EXPOSES_APPLICATION",
            provenance=provenance,
        )

        assessment_obs = self._add_observation(
            observations,
            run_id=run_id,
            entity_id=app_entity["id"],
            collector=outcome.name,
            observation_type="TOKEN_HYGIENE_ASSESSMENT",
            natural_key=f"token_hygiene:{clean_target}",
            value={
                "target": clean_target,
                "jwts_analyzed": len(details.get("jwt_results", [])),
                "cookies_analyzed": len(details.get("cookie_results", [])),
                "graphql_endpoints": len(details.get("graphql_results", [])),
                "findings_count": len(details.get("findings", [])),
                "stats": details.get("stats", {}),
            },
            confidence=1.0,
            provenance=provenance,
            observed_at=observed_at,
        )
        self._add_evidence(
            evidence_links,
            run_id=run_id,
            observation_id=assessment_obs["id"],
            entity_id=app_entity["id"],
            evidence_type="TOKEN_ASSESSMENT",
            artifact_ref=f"token_assessment:{clean_target}",
            provenance=provenance,
        )

        for finding in details.get("findings", []) or outcome.findings:
            if not isinstance(finding, dict):
                continue
            rule_id = str(finding.get("rule_id", "TOKEN_HYGIENE_FINDING"))
            f_key = f"token_finding:{rule_id}:{clean_target}"
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="TOKEN_HYGIENE_FINDING",
                natural_key=f_key,
                value=finding,
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="SECURITY_FINDING",
                artifact_ref=f_key,
                provenance=provenance,
            )

    def _normalize_authenticated_mapping(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)
        persona_id = str(details.get("persona_id") or "default")
        persona_role = str(details.get("persona_role") or "ANONYMOUS")

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )
        self._add_relationship(
            relationships,
            run_id=run_id,
            source_entity_id=root["id"],
            target_entity_id=app_entity["id"],
            relationship_type="EXPOSES_APPLICATION",
            provenance=provenance,
        )

        for route in details.get("routes", []):
            if not isinstance(route, dict):
                continue
            r_path = str(route.get("path") or route.get("url") or "/")
            r_method = str(route.get("method") or "GET").upper()
            r_key = f"auth_route:{clean_target}:{persona_id}:{r_method}:{r_path}"
            r_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="AUTHENTICATED_ROUTE_OBSERVED",
                natural_key=r_key,
                value={
                    "target": clean_target,
                    "path": r_path,
                    "method": r_method,
                    "persona_id": persona_id,
                    "persona_role": persona_role,
                    "status_code": route.get("status_code", 200),
                    "fingerprint": route.get("fingerprint", ""),
                },
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=r_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="AUTHENTICATED_ROUTE",
                artifact_ref=r_key,
                provenance=provenance,
            )

        for form in details.get("forms", []):
            if not isinstance(form, dict):
                continue
            f_action = str(form.get("action") or "/")
            f_key = f"mut_action:{clean_target}:{f_action}"
            m_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="MUTATION_CAPABLE_ACTION_OBSERVED",
                natural_key=f_key,
                value=form,
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=m_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="MUTATION_ACTION",
                artifact_ref=f_key,
                provenance=provenance,
            )

        for elem in details.get("role_elements", []):
            e_key = f"role_elem:{clean_target}:{persona_role}:{elem}"
            e_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="ROLE_VISIBLE_RESOURCE",
                natural_key=e_key,
                value={"target": clean_target, "element": elem, "role": persona_role},
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=e_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="ROLE_ELEMENT",
                artifact_ref=e_key,
                provenance=provenance,
            )

    def _normalize_authenticated_differential(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)
        route = str(details.get("route") or "/api")

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )

        for comp in details.get("comparisons", []):
            if not isinstance(comp, dict):
                continue
            is_violation = bool(comp.get("is_violation", False))
            comp_key = f"auth_diff:{clean_target}:{route}:{comp.get('persona_b_id', 'unknown')}"
            diff_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="AUTHENTICATED_DIFFERENTIAL",
                natural_key=comp_key,
                value=comp,
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=diff_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="SECURITY_FINDING" if is_violation else "AUTHENTICATED_DIFFERENTIAL",
                artifact_ref=comp_key,
                provenance=provenance,
            )

        for finding in outcome.findings:
            if not isinstance(finding, dict):
                continue
            f_key = f"finding:auth_diff:{clean_target}:{route}:{finding.get('id', '1')}"
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="AUTHORIZATION_VALIDATION_FAILURE",
                natural_key=f_key,
                value=finding,
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="SECURITY_FINDING",
                artifact_ref=f_key,
                provenance=provenance,
            )

    def _normalize_boundary_validation(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)

        self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )

        for finding in outcome.findings:
            if not isinstance(finding, dict):
                continue
            f_id = str(finding.get("id", "finding"))
            f_key = f"boundary_finding:{clean_target}:{f_id}"
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=root["id"],
                collector=outcome.name,
                observation_type="AUTHORIZATION_VALIDATION_FAILURE",
                natural_key=f_key,
                value=finding,
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=root["id"],
                evidence_type="SECURITY_FINDING",
                artifact_ref=f_key,
                provenance=provenance,
            )

    def _normalize_dast_validation(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )

        for finding in outcome.findings:
            if not isinstance(finding, dict):
                continue
            f_title = str(finding.get("title", "Injection Finding"))
            f_param = str(finding.get("parameter", "unknown"))
            f_verdict = str(finding.get("verdict", "CONFIRMED"))
            f_key = f"dast_finding:{outcome.name}:{clean_target}:{f_param}"
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="INJECTION_SIGNAL_OBSERVED",
                natural_key=f_key,
                value={
                    "title": f_title,
                    "parameter": f_param,
                    "verdict": f_verdict,
                    "proof_summary": finding.get("proof_summary", ""),
                    "confidence": finding.get("confidence", 0.8),
                    "evidence_id": finding.get("evidence_id", ""),
                },
                confidence=float(finding.get("confidence", 0.8)),
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="DAST_EXPLOITABILITY_EVIDENCE",
                artifact_ref=f_key,
                provenance=provenance,
            )

    def _normalize_business_logic_validation(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )

        for finding in outcome.findings:
            if not isinstance(finding, dict):
                continue
            f_title = str(finding.get("title", "Business Logic Finding"))
            f_meta = finding.get("metadata", {})
            f_inv = str(f_meta.get("invariant_id", "unknown"))
            f_rule = str(f_meta.get("rule_type", "BUSINESS_RULE"))
            f_key = f"bl_finding:{outcome.name}:{clean_target}:{f_inv}"
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="BUSINESS_LOGIC_SIGNAL_OBSERVED",
                natural_key=f_key,
                value={
                    "title": f_title,
                    "invariant_id": f_inv,
                    "rule_type": f_rule,
                    "summary": finding.get("summary", ""),
                    "confidence": finding.get("confidence", 0.9),
                    "status_code": f_meta.get("status_code", 200),
                },
                confidence=float(finding.get("confidence", 0.9)),
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="BUSINESS_LOGIC_EVIDENCE",
                artifact_ref=f_key,
                provenance=provenance,
            )

    def _normalize_controlled_exploitability(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )

        for finding in outcome.findings:
            if not isinstance(finding, dict):
                continue
            f_title = str(finding.get("title", "Exploitability Proof Finding"))
            f_meta = finding.get("metadata", {})
            f_hypo = str(f_meta.get("hypothesis_id", "unknown"))
            f_impact = str(f_meta.get("impact_class", "INTEGRITY"))
            f_verdict = str(f_meta.get("verdict", "CONFIRMED_EXPLOITABLE"))
            f_key = f"exp_finding:{clean_target}:{f_hypo}:{f_impact}"
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="EXPLOITABILITY_SIGNAL_OBSERVED",
                natural_key=f_key,
                value={
                    "title": f_title,
                    "hypothesis_id": f_hypo,
                    "impact_class": f_impact,
                    "verdict": f_verdict,
                    "summary": finding.get("summary", ""),
                    "confidence": finding.get("confidence", 0.95),
                },
                confidence=float(finding.get("confidence", 0.95)),
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="EXPLOITABILITY_EVIDENCE",
                artifact_ref=f_key,
                provenance=provenance,
            )

    def _normalize_targeted_retest(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)

        app_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="APPLICATION",
            natural_key=clean_target,
            label=f"Application [{clean_target}]",
            attributes={"identity_key": stable_adaptive_id("app-entity", "APPLICATION", clean_target)},
        )

        for verdict in details.get("retest_verdicts", []):
            if not isinstance(verdict, dict):
                continue
            f_id = str(verdict.get("finding_id", "unknown"))
            v_val = str(verdict.get("verdict", "UNKNOWN"))
            init_state = str(verdict.get("initial_lifecycle_state", ""))
            new_state = str(verdict.get("new_lifecycle_state", ""))
            v_key = f"retest_verdict:{clean_target}:{f_id}:{v_val}"
            v_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="RETEST_VERDICT_OBSERVED",
                natural_key=v_key,
                value={
                    "finding_id": f_id,
                    "verdict": v_val,
                    "initial_lifecycle_state": init_state,
                    "new_lifecycle_state": new_state,
                    "reasoning": verdict.get("reasoning", ""),
                    "confidence": verdict.get("confidence", 0.95),
                    "status_code": verdict.get("status_code", 0),
                    "endpoint": verdict.get("endpoint", ""),
                    "evidence_id": verdict.get("evidence_id", ""),
                },
                confidence=float(verdict.get("confidence", 0.95)),
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=v_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="RETEST_EVIDENCE",
                artifact_ref=v_key,
                provenance=provenance,
            )

        for event in details.get("regression_events", []):
            if not isinstance(event, dict):
                continue
            ev_id = str(event.get("event_id") or event.get("regression_id") or "unknown")
            f_id = str(event.get("finding_id", "unknown"))
            reg_key = f"regression_alert:{clean_target}:{f_id}:{ev_id}"
            reg_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="REGRESSION_ALERT_OBSERVED",
                natural_key=reg_key,
                value={
                    "event_id": ev_id,
                    "finding_id": f_id,
                    "previous_state": event.get("previous_state", "CLOSED_VERIFIED"),
                    "trigger_surface_change": event.get("trigger_surface_change", ""),
                    "evidence_summary": event.get("evidence_summary", ""),
                },
                confidence=1.0,
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=reg_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="REGRESSION_EVIDENCE",
                artifact_ref=reg_key,
                provenance=provenance,
            )

        for finding in outcome.findings:
            if not isinstance(finding, dict):
                continue
            f_title = str(finding.get("title", "Retest Finding"))
            f_meta = finding.get("metadata", {})
            f_id = str(f_meta.get("finding_id", "unknown"))
            f_key = f"retest_finding:{clean_target}:{f_id}"
            f_obs = self._add_observation(
                observations,
                run_id=run_id,
                entity_id=app_entity["id"],
                collector=outcome.name,
                observation_type="RETEST_SIGNAL_OBSERVED",
                natural_key=f_key,
                value={
                    "title": f_title,
                    "summary": finding.get("summary", ""),
                    "confidence": finding.get("confidence", 0.95),
                    "metadata": f_meta,
                },
                confidence=float(finding.get("confidence", 0.95)),
                provenance=provenance,
                observed_at=observed_at,
            )
            self._add_evidence(
                evidence_links,
                run_id=run_id,
                observation_id=f_obs["id"],
                entity_id=app_entity["id"],
                evidence_type="RETEST_SIGNAL_EVIDENCE",
                artifact_ref=f_key,
                provenance=provenance,
            )

    def _normalize_authorization_matrix(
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
        details = outcome.details or {}
        provenance = self._provenance(outcome)
        clean_target = target.strip().lower()
        observed_at = self._observed_at(details)
        summary = details.get("summary") or {}
        mat_dict = details.get("matrix") or {}
        mat_id = str(mat_dict.get("id") or stable_adaptive_id("auth-mat", run_id, clean_target))

        matrix_entity = self._ensure_entity(
            entities,
            run_id=run_id,
            target=clean_target,
            entity_type="AUTHORIZATION_MATRIX",
            natural_key=f"matrix:{mat_id}",
            label=f"Authorization Matrix [{clean_target}] ({summary.get('total_entries', 0)} cells)",
            attributes={**summary, "matrix_id": mat_id},
        )
        self._add_relationship(
            relationships,
            run_id=run_id,
            source_entity_id=root["id"],
            target_entity_id=matrix_entity["id"],
            relationship_type="HAS_AUTHORIZATION_MATRIX",
            provenance=provenance,
        )
        obs = self._add_observation(
            observations,
            run_id=run_id,
            entity_id=matrix_entity["id"],
            collector=outcome.name,
            observation_type="AUTHORIZATION_MATRIX_COMPILED",
            natural_key=f"auth_matrix:{mat_id}",
            value=summary,
            confidence=1.0,
            provenance=provenance,
            observed_at=observed_at,
        )
        self._add_evidence(
            evidence_links,
            run_id=run_id,
            observation_id=obs["id"],
            entity_id=matrix_entity["id"],
            evidence_type="AUTHORIZATION_MATRIX_EVIDENCE",
            artifact_ref=f"matrix://{mat_id}",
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
