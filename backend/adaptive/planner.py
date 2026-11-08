"""Deterministic Adaptive Planner for BreachSignal Phase 4.

The planner chooses and persists candidate next actions. It never executes a
collector in this phase.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from backend.adaptive.contracts import (
    AdaptiveExecutionContext,
    PlannerDecisionType,
    stable_adaptive_id,
)
from backend.adaptive.execution_semantics import (
    ADVANCED_EXECUTION_SEMANTICS,
    ADVANCED_POLICY_PROFILES,
    MUTATION_METHODS,
    validate_declared_execution_semantics,
)
from backend.adaptive.workers.api_validator import NAME as API_VALIDATOR_COLLECTOR
from backend.adaptive.workers.app_mapper import NAME as APP_MAPPER_COLLECTOR
from backend.adaptive.workers.posture_validator import NAME as POSTURE_VALIDATOR_COLLECTOR
from backend.collectors.cert_transparency import NAME as CT_COLLECTOR
from backend.collectors.dns_hygiene import NAME as DNS_COLLECTOR
from backend.collectors.github_live import NAME as GITHUB_COLLECTOR
from backend.collectors.hibp import NAME as HIBP_COLLECTOR
from backend.collectors.surface_osint import NAME as SURFACE_COLLECTOR
from backend.collectors.urlscan import NAME as URLSCAN_COLLECTOR
from backend.database import Database

BOLA_VALIDATOR_COLLECTOR = "BolaValidator"
BFLA_VALIDATOR_COLLECTOR = "BflaValidator"
TOKEN_OBSERVER_COLLECTOR = "TokenObserver"
AUTH_MATRIX_COLLECTOR = "AuthorizationMatrixManager"
AUTH_APP_MAPPER_COLLECTOR = "AuthenticatedApplicationMapper"
AUTH_DIFF_VALIDATOR_COLLECTOR = "AuthenticatedDifferentialValidator"
BOUNDARY_VALIDATOR_COLLECTOR = "BoundaryValidator"
SQLI_VALIDATOR_COLLECTOR = "SqlInjectionValidator"
XSS_VALIDATOR_COLLECTOR = "XssValidator"
SSTI_VALIDATOR_COLLECTOR = "SstiValidator"
SSRF_VALIDATOR_COLLECTOR = "SsrfValidator"
LFI_VALIDATOR_COLLECTOR = "LfiValidator"
RFI_VALIDATOR_COLLECTOR = "RfiValidator"
CMD_VALIDATOR_COLLECTOR = "CommandInjectionValidator"
API_INPUT_VALIDATOR_COLLECTOR = "ApiInputValidator"
GQL_VALIDATOR_COLLECTOR = "GraphqlInputValidator"
SEQUENCE_PREREQ_VALIDATOR_COLLECTOR = "sequence_prereq_validator"
REPLAY_IDEMPOTENCY_VALIDATOR_COLLECTOR = "replay_idempotency_validator"
LIMIT_BOUNDARY_VALIDATOR_COLLECTOR = "limit_boundary_validator"
APPROVAL_STATE_VALIDATOR_COLLECTOR = "approval_state_validator"
EXPLOITABILITY_PROVER_COLLECTOR = "controlled_exploitability_prover"
RETEST_EXECUTOR_COLLECTOR = "targeted_retest_executor"
CCI_ROADMAP_WORKER = "CciRoadmapCandidateWorker"


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class RuleCandidate:
    rule_id: str
    trigger: str
    action_type: str
    collector_name: str
    target: str
    hypothesis_id: str | None
    target_entity_id: str | None
    evidence_strength: float
    novelty: float
    expected_information_gain: float
    execution_cost: float
    policy_risk: float
    policy_class: str = "LOCAL_SAFE"
    endpoint_path: str = ""
    http_method: str = "GET"
    operation_methods: tuple[str, ...] = ()
    auth_context_id: str | None = None
    is_mutation: bool = False
    resource_type: str | None = None
    input_parameter_ids: tuple[str, ...] = ()
    object_identity_ids: tuple[str, ...] = ()
    invariant_ids: tuple[str, ...] = ()
    lifecycle_record_ids: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_execution_context(self, run_id: str) -> AdaptiveExecutionContext:
        return AdaptiveExecutionContext(
            run_id=run_id,
            target=self.target,
            action_type=self.action_type,
            collector_name=self.collector_name,
            policy_class=self.policy_class,
            hypothesis_id=self.hypothesis_id,
            target_entity_id=self.target_entity_id,
            endpoint_path=self.endpoint_path,
            http_method=self.http_method,
            operation_methods=self.operation_methods,
            is_mutation=self.is_mutation,
            auth_context_id=self.auth_context_id,
            resource_type=self.resource_type,
            input_parameter_ids=self.input_parameter_ids,
            object_identity_ids=self.object_identity_ids,
            invariant_ids=self.invariant_ids,
            lifecycle_record_ids=self.lifecycle_record_ids,
            metadata=dict(self.metadata),
        )



class RuleRegistry:
    """Small, inspectable Phase 4 registry. Rules generate candidates only."""

    RULE_IDS = (
        "CT_NEW_SUBDOMAIN",
        "TECHNOLOGY_NEW",
        "DNS_QUERY_FAILURE",
        "DNS_HYGIENE_GAP",
        "EXTERNAL_SCAN_SIGNAL",
        "SURFACE_CHANGE",
        "REPEATED_NO_YIELD",
        "BREACH_INTELLIGENCE",
        "APPLICATION_MAPPING",
        "POSTURE_VALIDATION",
        "API_CONTRACT_VALIDATION",
        "BUILD_AUTHORIZATION_MATRIX",
        "VALIDATE_OBJECT_AUTHORIZATION",
        "VALIDATE_FUNCTION_AUTHORIZATION",
        "VALIDATE_API_AUTH_DECLARATION",
        "MAP_AUTHENTICATED_SURFACE",
        "COMPARE_ROLE_VISIBILITY",
        "VALIDATE_SESSION_BOUNDARY",
        "VALIDATE_STATE_TRANSITION",
        "VALIDATE_CSRF_BOUNDARY",
        "RETEST_AUTHENTICATED_DELTA",
        "VALIDATE_SQL_INJECTION",
        "VALIDATE_XSS",
        "VALIDATE_SSTI",
        "VALIDATE_SSRF",
        "VALIDATE_FILE_INCLUSION",
        "VALIDATE_REMOTE_FILE_INCLUSION",
        "VALIDATE_COMMAND_INJECTION",
        "VALIDATE_API_INPUT",
        "VALIDATE_GRAPHQL_INPUT",
        "RETEST_INJECTION_FINDING",
        "VALIDATE_SEQUENCE_INVARIANT",
        "VALIDATE_PREREQUISITE",
        "VALIDATE_REPLAY",
        "VALIDATE_IDEMPOTENCY",
        "VALIDATE_LIMIT_INVARIANT",
        "VALIDATE_ROLE_INVARIANT",
        "VALIDATE_STATE_INVARIANT",
        "VALIDATE_APPROVAL_CHAIN",
        "RETEST_BUSINESS_LOGIC_DELTA",
        "PROVE_CONTROLLED_EXPLOITABILITY",
        "CORRELATE_ATTACK_PATH",
        "RETEST_TARGETED_FINDING",
    )
    CCI_ANALYSIS_RULE_IDS = (
        "CCI_RESOLVE_MATERIAL_CONTRADICTION",
        "CCI_CLOSE_UNKNOWN_DIMENSION",
        "CCI_REVALIDATE_STALE_OR_UNKNOWN",
        "CCI_NEGATIVE_SPACE_VALIDATION",
        "CCI_REQUIRE_REPRODUCIBLE_BENCHMARK",
        "CCI_REFRESH_SOURCE",
        "CCI_RECALCULATE_SCORE",
        "CCI_CREATE_ROADMAP_CANDIDATE",
        "CCI_CLOSE_STALE_CANDIDATE",
    )
    CCI_ROADMAP_RULE_IDS = (
        "CCI_CREATE_ROADMAP_CANDIDATE",
        "CCI_CLOSE_STALE_CANDIDATE",
    )
    DNS_FAILURES = {"TIMEOUT", "QUERY_FAILED", "MALFORMED_RESPONSE"}

    def __init__(self, db: Database):
        self.db = db

    def candidates(
        self,
        *,
        run_id: str,
        target: str,
        material_delta: dict[str, Any],
        previous_signatures: set[str],
    ) -> list[RuleCandidate]:
        hypotheses = self.db.list_hypotheses_for_run(run_id)
        snapshot = self.db.adaptive_graph_snapshot(run_id)
        evidence_rows = self.db.adaptive_evidence_for_run(run_id)
        no_delta = self._no_material_delta(material_delta)
        generated: list[RuleCandidate] = []

        for hypothesis in hypotheses:
            state = str(hypothesis["status"])
            if state in {"REJECTED", "SATURATED"}:
                continue
            hypothesis_type = str(hypothesis["hypothesis_type"])
            natural_key = str(hypothesis["natural_key"])
            confidence = float(hypothesis["confidence"])

            if hypothesis_type == "NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW":
                entity_id = self._entity_id(snapshot, "DOMAIN", natural_key)
                for action, collector, info_gain, cost in (
                    ("SURFACE_RECHECK", SURFACE_COLLECTOR, 20.0, 8.0),
                    ("DNS_RECHECK", DNS_COLLECTOR, 18.0, 5.0),
                ):
                    generated.append(
                        RuleCandidate(
                            rule_id="CT_NEW_SUBDOMAIN",
                            trigger="new CT subdomain observed",
                            action_type=action,
                            collector_name=collector,
                            target=natural_key,
                            hypothesis_id=str(hypothesis["id"]),
                            target_entity_id=entity_id,
                            evidence_strength=confidence * 25.0,
                            novelty=20.0 if not no_delta else 2.0,
                            expected_information_gain=info_gain,
                            execution_cost=cost,
                            policy_risk=0.0,
                        )
                    )

            elif hypothesis_type == "TECHNOLOGY_EXPOSURE_REQUIRES_CONTEXT":
                entity_id = self._entity_id(snapshot, "TECHNOLOGY", natural_key)
                generated.append(
                    RuleCandidate(
                        rule_id="TECHNOLOGY_NEW",
                        trigger="technology evidence observed",
                        action_type="SURFACE_RECHECK",
                        collector_name=SURFACE_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=entity_id,
                        evidence_strength=confidence * 25.0,
                        novelty=16.0 if not no_delta else 2.0,
                        expected_information_gain=12.0,
                        execution_cost=8.0,
                        policy_risk=0.0,
                    )
                )

            elif hypothesis_type == "DNS_HYGIENE_GAP":
                generated.append(
                    RuleCandidate(
                        rule_id="DNS_HYGIENE_GAP",
                        trigger="confirmed DNS hygiene gap",
                        action_type="DNS_RECHECK",
                        collector_name=DNS_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=15.0,
                        execution_cost=5.0,
                        policy_risk=0.0,
                    )
                )

            elif hypothesis_type == "EXTERNAL_SCAN_SIGNAL_REQUIRES_CORRELATION":
                generated.append(
                    RuleCandidate(
                        rule_id="EXTERNAL_SCAN_SIGNAL",
                        trigger="live external scan signal requires bounded correlation",
                        action_type="EXTERNAL_SCAN_RECHECK",
                        collector_name=URLSCAN_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=12.0 if not no_delta else 2.0,
                        expected_information_gain=12.0,
                        execution_cost=15.0,
                        policy_risk=25.0,
                    )
                )

            elif hypothesis_type == "SURFACE_CHANGE_REQUIRES_RETEST":
                generated.append(
                    RuleCandidate(
                        rule_id="SURFACE_CHANGE",
                        trigger="material surface delta",
                        action_type="SURFACE_RECHECK",
                        collector_name=SURFACE_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0,
                        expected_information_gain=18.0,
                        execution_cost=8.0,
                        policy_risk=0.0,
                    )
                )

            elif hypothesis_type == "APPLICATION_SURFACE_UNKNOWN":
                generated.append(
                    RuleCandidate(
                        rule_id="APPLICATION_MAPPING",
                        trigger="web surface observed without application topology mapping",
                        action_type="MAP_APPLICATION",
                        collector_name=APP_MAPPER_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=18.0,
                        execution_cost=8.0,
                        policy_risk=0.0,
                        policy_class="LOCAL_SAFE",
                    )
                )

            elif hypothesis_type == "APPLICATION_MAPPING_STALE":
                generated.append(
                    RuleCandidate(
                        rule_id="APPLICATION_MAPPING",
                        trigger="stale or incomplete application mapping with material delta",
                        action_type="MAP_APPLICATION",
                        collector_name=APP_MAPPER_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=18.0 if not no_delta else 2.0,
                        expected_information_gain=16.0,
                        execution_cost=8.0,
                        policy_risk=0.0,
                        policy_class="LOCAL_SAFE",
                    )
                )

            elif hypothesis_type == "UNDOCUMENTED_API_SURFACE_REQUIRES_REVIEW":
                generated.append(
                    RuleCandidate(
                        rule_id="API_CONTRACT_VALIDATION",
                        trigger="undocumented API surface detected, contract verification required",
                        action_type="VALIDATE_API_CONTRACT",
                        collector_name=API_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "OPENAPI_DOCUMENT", target)
                        or self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=18.0 if not no_delta else 2.0,
                        expected_information_gain=18.0,
                        execution_cost=5.0,
                        policy_risk=0.0,
                        policy_class="LOCAL_SAFE",
                    )
                )

            elif hypothesis_type == "OBJECT_AUTHORIZATION_REQUIRES_VALIDATION":
                target_ep = natural_key.split(":")[-1] if ":" in natural_key else ""
                obj_ids: list[str] = []
                for obs in snapshot.get("observations", []):
                    if obs.get("observation_type") == "OBJECT_REFERENCE_OBSERVED":
                        v = obs.get("value_json") or {}
                        if isinstance(v, str):
                            try:
                                v = json.loads(v)
                            except (TypeError, ValueError):
                                v = {}
                        if v.get("object_id"):
                            obj_ids.append(str(v["object_id"]))
                auth_id: str | None = None
                for ent in snapshot.get("entities", []):
                    if ent.get("entity_type") == "AUTH_CONTEXT":
                        auth_id = str(ent.get("id"))
                        break
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_OBJECT_AUTHORIZATION",
                        trigger="object reference and multi-persona topology requires BOLA validation",
                        action_type="VALIDATE_OBJECT_AUTHORIZATION",
                        collector_name=BOLA_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "AUTH_CONTEXT", target)
                        or self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=18.0 if not no_delta else 2.0,
                        expected_information_gain=18.0 if not no_delta else 4.0,
                        execution_cost=7.0,
                        policy_risk=5.0,
                        policy_class="AUTHORIZED_VALIDATION",
                        endpoint_path=target_ep,
                        object_identity_ids=tuple(obj_ids),
                        auth_context_id=auth_id,
                    )
                )

            elif hypothesis_type in {
                "FUNCTION_AUTHORIZATION_REQUIRES_VALIDATION",
                "ROLE_BOUNDARY_REQUIRES_VALIDATION",
            }:
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_FUNCTION_AUTHORIZATION",
                        trigger="role boundary or privileged endpoint requires BFLA validation",
                        action_type="VALIDATE_FUNCTION_AUTHORIZATION",
                        collector_name=BFLA_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=18.0 if not no_delta else 2.0,
                        expected_information_gain=18.0 if not no_delta else 4.0,
                        execution_cost=6.0,
                        policy_risk=5.0,
                        policy_class="AUTHORIZED_VALIDATION",
                        endpoint_path=natural_key.split(":")[-1] if ":" in natural_key else "",
                    )
                )

            elif hypothesis_type == "API_AUTH_DECLARATION_MISMATCH":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_API_AUTH_DECLARATION",
                        trigger="declared auth requirement contradicts observed unauthenticated response",
                        action_type="VALIDATE_API_AUTH_DECLARATION",
                        collector_name=API_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "OPENAPI_DOCUMENT", target)
                        or self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=18.0 if not no_delta else 2.0,
                        expected_information_gain=18.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=0.0,
                        policy_class="LOCAL_SAFE",
                    )
                )

            elif hypothesis_type == "API_CONTRACT_UNVERIFIED":
                generated.append(
                    RuleCandidate(
                        rule_id="API_CONTRACT_VALIDATION",
                        trigger="discovered OpenAPI document or API surface requires contract verification",
                        action_type="VALIDATE_API_CONTRACT",
                        collector_name=API_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "OPENAPI_DOCUMENT", target)
                        or self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=18.0 if not no_delta else 2.0,
                        expected_information_gain=18.0,
                        execution_cost=5.0,
                        policy_risk=0.0,
                        policy_class="LOCAL_SAFE",
                    )
                )

            elif hypothesis_type == "ROLE_VISIBILITY_REQUIRES_VALIDATION":
                generated.append(
                    RuleCandidate(
                        rule_id="COMPARE_ROLE_VISIBILITY",
                        trigger="authenticated routes or role-visible resources warrant comparative validation",
                        action_type="COMPARE_ROLE_VISIBILITY",
                        collector_name=AUTH_DIFF_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=18.0 if not no_delta else 2.0,
                        expected_information_gain=18.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="AUTHENTICATED_APP_VALIDATION",
                    )
                )

            elif hypothesis_type == "WORKFLOW_TRANSITION_REQUIRES_VALIDATION":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_STATE_TRANSITION",
                        trigger="workflow state transitions observed requiring expectation verification",
                        action_type="VALIDATE_STATE_TRANSITION",
                        collector_name=BOUNDARY_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=18.0 if not no_delta else 2.0,
                        expected_information_gain=18.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="AUTHENTICATED_APP_VALIDATION",
                    )
                )

            elif hypothesis_type == "SESSION_BOUNDARY_REQUIRES_VALIDATION":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_SESSION_BOUNDARY",
                        trigger="session boundary attributes observed requiring continuity/isolation verification",
                        action_type="VALIDATE_SESSION_BOUNDARY",
                        collector_name=BOUNDARY_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=18.0 if not no_delta else 2.0,
                        expected_information_gain=18.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="AUTHENTICATED_APP_VALIDATION",
                    )
                )

            elif hypothesis_type == "CSRF_BOUNDARY_REQUIRES_VALIDATION":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_CSRF_BOUNDARY",
                        trigger="mutation-capable actions or CSRF controls require protection tier validation",
                        action_type="VALIDATE_CSRF_BOUNDARY",
                        collector_name=BOUNDARY_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=18.0 if not no_delta else 2.0,
                        expected_information_gain=18.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="AUTHENTICATED_APP_VALIDATION",
                    )
                )

            elif hypothesis_type == "AUTHENTICATED_SURFACE_CHANGED":
                generated.append(
                    RuleCandidate(
                        rule_id="RETEST_AUTHENTICATED_DELTA",
                        trigger="material authenticated delta warrants targeted revalidation",
                        action_type="RETEST_AUTHENTICATED_DELTA",
                        collector_name=AUTH_APP_MAPPER_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0,
                        expected_information_gain=20.0,
                        execution_cost=6.0,
                        policy_risk=2.0,
                        policy_class="AUTHENTICATED_APP_VALIDATION",
                    )
                )

            elif hypothesis_type == "SQL_INJECTION_SUSPECTED":
                parts = natural_key.split(":")
                ep = parts[3] if len(parts) >= 4 else "/api/v1/users/1"
                pname = parts[4] if len(parts) >= 5 else "id"
                param_ids = [pname]
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_SQL_INJECTION",
                        trigger="SQL injection indicators or relevant input parameters observed",
                        action_type="VALIDATE_SQL_INJECTION",
                        collector_name=SQLI_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="DAST_INJECTION_VALIDATION",
                        endpoint_path=ep,
                        input_parameter_ids=tuple(param_ids),
                    )
                )

            elif hypothesis_type == "XSS_SUSPECTED":
                parts = natural_key.split(":")
                ep = parts[3] if len(parts) >= 4 else "/search"
                pname = parts[4] if len(parts) >= 5 else "q"
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_XSS",
                        trigger="Reflected parameter or XSS indicators warrant context verification",
                        action_type="VALIDATE_XSS",
                        collector_name=XSS_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="DAST_INJECTION_VALIDATION",
                        endpoint_path=ep,
                        input_parameter_ids=(pname,),
                    )
                )

            elif hypothesis_type == "SSTI_SUSPECTED":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_SSTI",
                        trigger="Template rendering parameter observed requiring expression verification",
                        action_type="VALIDATE_SSTI",
                        collector_name=SSTI_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="DAST_INJECTION_VALIDATION",
                    )
                )

            elif hypothesis_type == "SSRF_SUSPECTED":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_SSRF",
                        trigger="URL/URI parameter observed requiring loopback/callback boundary verification",
                        action_type="VALIDATE_SSRF",
                        collector_name=SSRF_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="DAST_INJECTION_VALIDATION",
                    )
                )

            elif hypothesis_type == "FILE_INCLUSION_SUSPECTED":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_FILE_INCLUSION",
                        trigger="File or document path parameter observed requiring traversal verification",
                        action_type="VALIDATE_FILE_INCLUSION",
                        collector_name=LFI_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="DAST_INJECTION_VALIDATION",
                    )
                )
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_REMOTE_FILE_INCLUSION",
                        trigger=(
                            "File/include parameter observed; execute only when a controlled "
                            "remote canary is present in ephemeral runtime context"
                        ),
                        action_type="VALIDATE_REMOTE_FILE_INCLUSION",
                        collector_name=RFI_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=22.0 if not no_delta else 2.0,
                        expected_information_gain=24.0 if not no_delta else 4.0,
                        execution_cost=6.0,
                        policy_risk=3.0,
                        policy_class="DAST_INJECTION_VALIDATION",
                    )
                )

            elif hypothesis_type == "COMMAND_INJECTION_SUSPECTED":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_COMMAND_INJECTION",
                        trigger="Host/system tool parameter observed requiring command separator verification",
                        action_type="VALIDATE_COMMAND_INJECTION",
                        collector_name=CMD_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="DAST_INJECTION_VALIDATION",
                    )
                )

            elif hypothesis_type == "API_INPUT_VALIDATION_SUSPECTED":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_API_INPUT",
                        trigger="Typed API input surface requiring schema constraint verification",
                        action_type="VALIDATE_API_INPUT",
                        collector_name=API_INPUT_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="DAST_INJECTION_VALIDATION",
                    )
                )

            elif hypothesis_type == "GRAPHQL_INPUT_SUSPECTED":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_GRAPHQL_INPUT",
                        trigger="GraphQL endpoint discovered with mapped operations/arguments",
                        action_type="VALIDATE_GRAPHQL_INPUT",
                        collector_name=GQL_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="DAST_INJECTION_VALIDATION",
                    )
                )

            elif hypothesis_type == "INJECTION_FINDING_RETEST_REQUIRED":
                generated.append(
                    RuleCandidate(
                        rule_id="RETEST_INJECTION_FINDING",
                        trigger="Material change or delta warrants retesting injection finding",
                        action_type="RETEST_INJECTION_FINDING",
                        collector_name=SQLI_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=22.0,
                        expected_information_gain=22.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="DAST_INJECTION_VALIDATION",
                    )
                )

            elif hypothesis_type in ("SEQUENCE_INVARIANT_SUSPECTED", "PREREQUISITE_SUSPECTED"):
                inv_ids: list[str] = []
                for obs in snapshot.get("observations", []):
                    if obs.get("observation_type") == "WORKFLOW_INVARIANT_OBSERVED":
                        v = obs.get("value_json") or {}
                        if isinstance(v, str):
                            try:
                                v = json.loads(v)
                            except (TypeError, ValueError):
                                v = {}
                        if v.get("id"):
                            inv_ids.append(str(v["id"]))
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_SEQUENCE_INVARIANT" if hypothesis_type == "SEQUENCE_INVARIANT_SUSPECTED" else "VALIDATE_PREREQUISITE",
                        trigger="Workflow sequence or prerequisite invariant requiring enforcement verification",
                        action_type="VALIDATE_SEQUENCE_INVARIANT" if hypothesis_type == "SEQUENCE_INVARIANT_SUSPECTED" else "VALIDATE_PREREQUISITE",
                        collector_name=SEQUENCE_PREREQ_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=4.0,
                        policy_risk=1.0,
                        policy_class="BUSINESS_LOGIC_VALIDATION",
                        endpoint_path="/api/checkout/confirm",
                        http_method="POST",
                        operation_methods=("POST",),
                        is_mutation=True,
                        invariant_ids=tuple(inv_ids),
                    )
                )

            elif hypothesis_type in ("REPLAY_SUSPECTED", "IDEMPOTENCY_SUSPECTED"):
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_REPLAY" if hypothesis_type == "REPLAY_SUSPECTED" else "VALIDATE_IDEMPOTENCY",
                        trigger="Single-use token or idempotency guarantee requiring duplicate submission validation",
                        action_type="VALIDATE_REPLAY" if hypothesis_type == "REPLAY_SUSPECTED" else "VALIDATE_IDEMPOTENCY",
                        collector_name=REPLAY_IDEMPOTENCY_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=4.0,
                        policy_risk=1.0,
                        policy_class="BUSINESS_LOGIC_VALIDATION",
                        endpoint_path="/api/promotions/redeem",
                        http_method="POST",
                        operation_methods=("POST",),
                        is_mutation=True,
                        invariant_ids=(),
                    )
                )

            elif hypothesis_type == "LIMIT_INVARIANT_SUSPECTED":
                generated.append(
                    RuleCandidate(
                        rule_id="VALIDATE_LIMIT_INVARIANT",
                        trigger="Quantity or numeric threshold parameter requiring boundary validation",
                        action_type="VALIDATE_LIMIT_INVARIANT",
                        collector_name=LIMIT_BOUNDARY_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=4.0,
                        policy_risk=1.0,
                        policy_class="BUSINESS_LOGIC_VALIDATION",
                        endpoint_path="/api/cart/items",
                        http_method="POST",
                        operation_methods=("POST",),
                        is_mutation=True,
                        invariant_ids=(),
                    )
                )

            elif hypothesis_type in ("ROLE_INVARIANT_SUSPECTED", "STATE_INVARIANT_SUSPECTED", "APPROVAL_CHAIN_SUSPECTED"):
                action = (
                    "VALIDATE_ROLE_INVARIANT"
                    if hypothesis_type == "ROLE_INVARIANT_SUSPECTED"
                    else ("VALIDATE_STATE_INVARIANT" if hypothesis_type == "STATE_INVARIANT_SUSPECTED" else "VALIDATE_APPROVAL_CHAIN")
                )
                generated.append(
                    RuleCandidate(
                        rule_id=action,
                        trigger="Multi-party approval, state lock, or role constraint requiring separation verification",
                        action_type=action,
                        collector_name=APPROVAL_STATE_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=20.0 if not no_delta else 2.0,
                        expected_information_gain=20.0 if not no_delta else 4.0,
                        execution_cost=4.0,
                        policy_risk=1.0,
                        policy_class="BUSINESS_LOGIC_VALIDATION",
                        endpoint_path="/api/purchase_orders/approve",
                        http_method="POST",
                        operation_methods=("POST",),
                        is_mutation=True,
                        invariant_ids=(),
                    )
                )

            elif hypothesis_type == "BUSINESS_LOGIC_RETEST_REQUIRED":
                generated.append(
                    RuleCandidate(
                        rule_id="RETEST_BUSINESS_LOGIC_DELTA",
                        trigger="Workflow or invariant delta warrants retesting business logic flaw",
                        action_type="RETEST_BUSINESS_LOGIC_DELTA",
                        collector_name=SEQUENCE_PREREQ_VALIDATOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=22.0,
                        expected_information_gain=22.0,
                        execution_cost=4.0,
                        policy_risk=1.0,
                        policy_class="BUSINESS_LOGIC_VALIDATION",
                        endpoint_path="/api/checkout/confirm",
                        http_method="POST",
                        operation_methods=("POST",),
                        is_mutation=True,
                        invariant_ids=(),
                    )
                )

            elif hypothesis_type in ("EXPLOITABILITY_SUSPECTED", "ATTACK_PATH_EXPLOITABLE"):
                generated.append(
                    RuleCandidate(
                        rule_id="PROVE_CONTROLLED_EXPLOITABILITY",
                        trigger="Confirmed vulnerability or weakness requires bounded exploitability proof",
                        action_type="PROVE_CONTROLLED_EXPLOITABILITY",
                        collector_name=EXPLOITABILITY_PROVER_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=22.0 if not no_delta else 2.0,
                        expected_information_gain=22.0 if not no_delta else 4.0,
                        execution_cost=5.0,
                        policy_risk=2.0,
                        policy_class="CONTROLLED_EXPLOITABILITY",
                        endpoint_path="/api/v1/users/1",
                        http_method="POST",
                        operation_methods=("GET", "POST", "DELETE"),
                        is_mutation=True,
                        metadata={}
                    )
                )

            elif hypothesis_type in ("RETEST_PENDING_REQUIRES_VALIDATION", "REMEDIATION_CLAIM_UNVERIFIED"):
                rec_ids: list[str] = []
                for obs in snapshot.get("observations", []):
                    if obs.get("observation_type") in ("FINDING_LIFECYCLE_RECORD", "REMEDIATION_CLAIM_RECORD"):
                        v = obs.get("value_json") or {}
                        if isinstance(v, str):
                            try:
                                v = json.loads(v)
                            except (TypeError, ValueError):
                                v = {}
                        if v.get("finding_id"):
                            rec_ids.append(str(v["finding_id"]))
                generated.append(
                    RuleCandidate(
                        rule_id="RETEST_TARGETED_FINDING",
                        trigger="Reported remediation or retest pending requires authoritative validation",
                        action_type="RETEST_TARGETED_FINDING",
                        collector_name=RETEST_EXECUTOR_COLLECTOR,
                        target=target,
                        hypothesis_id=str(hypothesis["id"]),
                        target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                        or self._entity_id(snapshot, "DOMAIN", target),
                        evidence_strength=confidence * 25.0,
                        novelty=22.0 if not no_delta else 2.0,
                        expected_information_gain=22.0 if not no_delta else 4.0,
                        execution_cost=4.0,
                        policy_risk=1.0,
                        policy_class="CONTINUOUS_RETEST",
                        http_method="POST",
                        operation_methods=("GET", "POST"),
                        is_mutation=True,
                        lifecycle_record_ids=tuple(rec_ids),
                        metadata={"finding_id": rec_ids[0]} if rec_ids else {},
                    )
                )

        # Retest delta trigger
        retest_requested = bool(
            material_delta.get("retest_requested")
            or material_delta.get("trigger") in {"RETEST", "CONTINUOUS_RETEST"}
            or any(
                "remediation" in str(item).lower() or "retest" in str(item).lower()
                for item in material_delta.get("added_observations", [])
            )
        )
        if retest_requested:
            generated.append(
                RuleCandidate(
                    rule_id="RETEST_TARGETED_FINDING",
                    trigger="retest requested or remediation claim observed in delta",
                    action_type="RETEST_TARGETED_FINDING",
                    collector_name=RETEST_EXECUTOR_COLLECTOR,
                    target=target,
                    hypothesis_id=None,
                    target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                    or self._entity_id(snapshot, "DOMAIN", target),
                    evidence_strength=25.0 if not no_delta else 10.0,
                    novelty=22.0 if not no_delta else 2.0,
                    expected_information_gain=22.0 if not no_delta else 4.0,
                    execution_cost=4.0,
                    policy_risk=1.0,
                    policy_class="CONTINUOUS_RETEST",
                    http_method="POST",
                    operation_methods=("GET", "POST"),
                    is_mutation=True,
                )
            )

        for evidence in evidence_rows:
            observation_type = str(evidence.get("observation_type", ""))
            if not observation_type.startswith("DNS_"):
                continue
            try:
                value = json.loads(str(evidence.get("observation_value_json") or "{}"))
            except (TypeError, ValueError):
                continue
            if not isinstance(value, dict):
                continue
            state = str(value.get("state", "")).upper()
            if state not in self.DNS_FAILURES:
                continue
            generated.append(
                RuleCandidate(
                    rule_id="DNS_QUERY_FAILURE",
                    trigger=f"DNS query failure state={state}",
                    action_type="BOUNDED_DNS_RETRY",
                    collector_name=DNS_COLLECTOR,
                    target=target,
                    hypothesis_id=None,
                    target_entity_id=self._entity_id(snapshot, "DOMAIN", target),
                    evidence_strength=12.5,
                    novelty=20.0 if not no_delta else 2.0,
                    expected_information_gain=18.0,
                    execution_cost=5.0,
                    policy_risk=0.0,
                )
            )

        has_breach_delta = False
        hibp_stale_or_failed = False
        hibp_recent_authoritative = False

        for item in material_delta.get("added_entities", []):
            if "breach" in str(item).lower():
                has_breach_delta = True
        for item in material_delta.get("added_observations", []):
            if "breach" in str(item).lower() or "hibp" in str(item).lower():
                has_breach_delta = True
        if material_delta.get("breach_delta") or material_delta.get("trigger") == "HIBP":
            has_breach_delta = True

        for evidence in evidence_rows:
            collector = str(evidence.get("collector", ""))
            if collector == HIBP_COLLECTOR or "hibp" in collector.lower():
                try:
                    val = json.loads(str(evidence.get("observation_value_json") or "{}"))
                    details = val.get("details", {}) if isinstance(val, dict) else {}
                    if details.get("breaches_authoritative") is True:
                        hibp_recent_authoritative = True
                    b_status = str(details.get("breaches_status", "")).upper()
                    ds_status = str(details.get("domain_search_status", "")).upper()
                    if (
                        b_status in {"RATE_LIMITED", "QUERY_FAILED", "SERVICE_UNAVAILABLE"}
                        or ds_status in {"RATE_LIMITED", "QUERY_FAILED", "SERVICE_UNAVAILABLE"}
                    ):
                        hibp_stale_or_failed = True
                except (TypeError, ValueError):
                    pass

        if has_breach_delta or hibp_stale_or_failed:
            is_redundant = hibp_recent_authoritative and no_delta
            generated.append(
                RuleCandidate(
                    rule_id="BREACH_INTELLIGENCE",
                    trigger=(
                        "stale or failed HIBP state requires bounded refresh"
                        if hibp_stale_or_failed
                        else "material breach delta observed"
                    ),
                    action_type="BREACH_CHECK",
                    collector_name=HIBP_COLLECTOR,
                    target=target,
                    hypothesis_id=None,
                    target_entity_id=self._entity_id(snapshot, "DOMAIN", target),
                    evidence_strength=20.0 if not is_redundant else 5.0,
                    novelty=18.0 if not is_redundant else 2.0,
                    expected_information_gain=16.0 if not is_redundant else 4.0,
                    execution_cost=5.0,
                    policy_risk=0.0,
                    policy_class="LOCAL_SAFE",
                )
            )

        has_app_delta = False
        app_stale_or_failed = False
        app_recent_authoritative = False

        for item in material_delta.get("added_entities", []):
            item_str = str(item).lower()
            if any(k in item_str for k in ("page:", "form:", "script:", "application:", "openapi_document:", "auth_surface:")):
                has_app_delta = True
        for item in material_delta.get("added_observations", []):
            item_str = str(item).lower()
            if "application" in item_str:
                has_app_delta = True
        if (
            material_delta.get("app_delta")
            or material_delta.get("app_surface")
            or material_delta.get("trigger") in {"APP_MAPPER", "APPLICATION_MAPPING"}
        ):
            has_app_delta = True

        for evidence in evidence_rows:
            obs_type = str(evidence.get("observation_type", ""))
            collector = str(evidence.get("collector", ""))
            if "application" in collector.lower() or obs_type.startswith("APPLICATION_"):
                try:
                    val = json.loads(str(evidence.get("observation_value_json") or "{}"))
                    details = val.get("details", {}) if isinstance(val, dict) else {}
                    if not details and isinstance(val, dict):
                        details = val
                    comp = str(details.get("completeness", "")).upper()
                    if comp == "COMPLETE":
                        app_recent_authoritative = True
                    elif comp in {"FAILED", "PARTIAL", "LIMIT_REACHED"}:
                        app_stale_or_failed = True
                except (TypeError, ValueError):
                    pass

        if has_app_delta or app_stale_or_failed:
            is_redundant = app_recent_authoritative and no_delta
            generated.append(
                RuleCandidate(
                    rule_id="APPLICATION_MAPPING",
                    trigger=(
                        "stale or failed application mapping requires refresh"
                        if app_stale_or_failed
                        else "material application delta observed"
                    ),
                    action_type="MAP_APPLICATION",
                    collector_name=APP_MAPPER_COLLECTOR,
                    target=target,
                    hypothesis_id=None,
                    target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                    or self._entity_id(snapshot, "DOMAIN", target),
                    evidence_strength=20.0 if not is_redundant else 5.0,
                    novelty=18.0 if not is_redundant else 2.0,
                    expected_information_gain=16.0 if not is_redundant else 4.0,
                    execution_cost=8.0,
                    policy_risk=0.0,
                    policy_class="LOCAL_SAFE",
                )
            )

        # Security Posture Validator Governance
        has_posture_trigger = (
            bool(material_delta.get("posture_check"))
            or str(material_delta.get("trigger", "")) in {"POSTURE", "POSTURE_VALIDATOR"}
            or any("posture" in str(item).lower() for item in material_delta.get("added_observations", []))
        )
        has_app_topology = any(
            str(e.get("entity_type")) in {"APPLICATION", "PAGE"}
            for e in snapshot.get("entities", [])
        )
        posture_recent_authoritative = False
        for evidence in evidence_rows:
            obs_type = str(evidence.get("observation_type", ""))
            collector = str(evidence.get("collector", ""))
            if "posture" in collector.lower() or obs_type == "SECURITY_POSTURE_ASSESSMENT":
                posture_recent_authoritative = True

        if (has_app_topology and (has_posture_trigger or not posture_recent_authoritative)) or (has_posture_trigger and not no_delta):
            is_posture_redundant = posture_recent_authoritative and no_delta
            generated.append(
                RuleCandidate(
                    rule_id="POSTURE_VALIDATION",
                    trigger=(
                        "discovered application surface requires security posture validation"
                        if not posture_recent_authoritative
                        else "application delta requires security posture re-assessment"
                    ),
                    action_type="VALIDATE_POSTURE",
                    collector_name=POSTURE_VALIDATOR_COLLECTOR,
                    target=target,
                    hypothesis_id=None,
                    target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                    or self._entity_id(snapshot, "DOMAIN", target),
                    evidence_strength=20.0 if not is_posture_redundant else 5.0,
                    novelty=18.0 if not is_posture_redundant else 2.0,
                    expected_information_gain=18.0 if not is_posture_redundant else 4.0,
                    execution_cost=5.0,
                    policy_risk=0.0,
                    policy_class="LOCAL_SAFE",
                )
            )

        # API Contract Validator Governance
        has_api_trigger = (
            bool(material_delta.get("api_check"))
            or bool(material_delta.get("api_delta"))
            or str(material_delta.get("trigger", "")) in {"API_VALIDATOR", "API_CONTRACT", "OPENAPI"}
            or any(
                str(item).startswith("APPLICATION_OPENAPI")
                or "openapi" in str(item).lower()
                or "undocumented_api" in str(item).lower()
                for item in material_delta.get("added_observations", [])
            )
        )
        has_api_topology = any(
            str(e.get("entity_type")) == "OPENAPI_DOCUMENT"
            for e in snapshot.get("entities", [])
        ) or any(
            str(o.get("observation_type")) in {"APPLICATION_OPENAPI_DISCOVERED", "UNDOCUMENTED_API_ENDPOINT"}
            for o in snapshot.get("observations", [])
        )
        api_recent_authoritative = False
        for evidence in evidence_rows:
            obs_type = str(evidence.get("observation_type", ""))
            collector = str(evidence.get("collector", ""))
            if collector == API_VALIDATOR_COLLECTOR or obs_type == "API_CONTRACT_ASSESSMENT":
                api_recent_authoritative = True

        if (has_api_topology and (has_api_trigger or not api_recent_authoritative)) or (has_api_trigger and not no_delta):
            is_api_redundant = api_recent_authoritative and no_delta
            generated.append(
                RuleCandidate(
                    rule_id="API_CONTRACT_VALIDATION",
                    trigger=(
                        "discovered OpenAPI specification requires contract verification"
                        if not api_recent_authoritative
                        else "API surface delta requires contract re-validation"
                    ),
                    action_type="VALIDATE_API_CONTRACT",
                    collector_name=API_VALIDATOR_COLLECTOR,
                    target=target,
                    hypothesis_id=None,
                    target_entity_id=self._entity_id(snapshot, "OPENAPI_DOCUMENT", target)
                    or self._entity_id(snapshot, "APPLICATION", target)
                    or self._entity_id(snapshot, "DOMAIN", target),
                    evidence_strength=20.0 if not is_api_redundant else 5.0,
                    novelty=18.0 if not is_api_redundant else 2.0,
                    expected_information_gain=18.0 if not is_api_redundant else 4.0,
                    execution_cost=5.0,
                    policy_risk=0.0,
                    policy_class="LOCAL_SAFE",
                )
            )

        # Authorization Matrix Builder Governance
        has_auth_contexts = any(
            str(e.get("entity_type")) == "AUTH_CONTEXT"
            for e in snapshot.get("entities", [])
        ) or any(
            str(o.get("observation_type")) == "AUTH_CONTEXT_OBSERVED"
            for o in snapshot.get("observations", [])
        )
        has_matrix = any(
            str(e.get("entity_type")) == "AUTHORIZATION_MATRIX"
            for e in snapshot.get("entities", [])
        ) or any(
            str(o.get("observation_type")) == "AUTHORIZATION_MATRIX_COMPILED"
            for o in snapshot.get("observations", [])
        )
        if has_auth_contexts and not has_matrix:
            generated.append(
                RuleCandidate(
                    rule_id="BUILD_AUTHORIZATION_MATRIX",
                    trigger="registered test personas available to compile authorization matrix",
                    action_type="BUILD_AUTHORIZATION_MATRIX",
                    collector_name=AUTH_MATRIX_COLLECTOR,
                    target=target,
                    hypothesis_id=None,
                    target_entity_id=self._entity_id(snapshot, "APPLICATION", target)
                    or self._entity_id(snapshot, "DOMAIN", target),
                    evidence_strength=20.0,
                    novelty=20.0,
                    expected_information_gain=20.0,
                    execution_cost=2.0,
                    policy_risk=0.0,
                    policy_class="LOCAL_SAFE",
                )
            )

        if no_delta and self._has_repeated_candidate(generated, previous_signatures):
            generated.append(
                RuleCandidate(
                    rule_id="REPEATED_NO_YIELD",
                    trigger="same material state and repeated candidate signature",
                    action_type="SATURATION_REVIEW",
                    collector_name="INTERNAL",
                    target=target,
                    hypothesis_id=None,
                    target_entity_id=self._entity_id(snapshot, "DOMAIN", target),
                    evidence_strength=10.0,
                    novelty=0.0,
                    expected_information_gain=0.0,
                    execution_cost=0.0,
                    policy_risk=0.0,
                )
            )

        return self._dedupe(generated)

    @staticmethod
    def _entity_id(
        snapshot: dict[str, Any], entity_type: str, natural_key: str
    ) -> str | None:
        for row in snapshot.get("entities", []):
            if (
                str(row.get("entity_type")) == entity_type
                and str(row.get("natural_key")) == natural_key
            ):
                return str(row["id"])
        return None

    @staticmethod
    def _no_material_delta(delta: dict[str, Any]) -> bool:
        if not delta or bool(delta.get("is_first_run", False)):
            return False
        keys = (
            "added_entities",
            "removed_entities",
            "added_relationships",
            "removed_relationships",
            "added_observations",
            "removed_observations",
            "changed_observations",
        )
        return not any(delta.get(key) for key in keys)

    @staticmethod
    def _signature(candidate: RuleCandidate) -> str:
        return (
            f"{candidate.action_type}|{candidate.collector_name}|{candidate.target}"
        )

    def _has_repeated_candidate(
        self,
        candidates: list[RuleCandidate],
        previous_signatures: set[str],
    ) -> bool:
        return any(self._signature(candidate) in previous_signatures for candidate in candidates)

    @staticmethod
    def _dedupe(candidates: list[RuleCandidate]) -> list[RuleCandidate]:
        unique: dict[str, RuleCandidate] = {}
        for candidate in candidates:
            key = (
                f"{candidate.rule_id}|{candidate.action_type}|"
                f"{candidate.collector_name}|{candidate.target}|"
                f"{candidate.hypothesis_id or '-'}"
            )
            unique.setdefault(key, candidate)
        return list(unique.values())


class PlannerScoring:
    """Bounded and inspectable priority scoring."""

    CRITICALITY = {
        "LOW": 5.0,
        "MEDIUM": 10.0,
        "HIGH": 15.0,
        "CRITICAL": 20.0,
    }

    def score(
        self,
        candidate: RuleCandidate,
        *,
        criticality: str,
        no_material_delta: bool,
    ) -> tuple[float, dict[str, float]]:
        components = {
            "evidence_strength": self._bounded(candidate.evidence_strength, 0.0, 25.0),
            "novelty": self._bounded(candidate.novelty, 0.0, 20.0),
            "target_criticality": self.CRITICALITY.get(criticality.upper(), 10.0),
            "expected_information_gain": self._bounded(
                candidate.expected_information_gain, 0.0, 20.0
            ),
            "execution_cost": self._bounded(candidate.execution_cost, 0.0, 15.0),
            "repetition_penalty": 20.0 if no_material_delta else 0.0,
            "policy_risk": self._bounded(candidate.policy_risk, 0.0, 25.0),
        }
        score = (
            components["evidence_strength"]
            + components["novelty"]
            + components["target_criticality"]
            + components["expected_information_gain"]
            - components["execution_cost"]
            - components["repetition_penalty"]
            - components["policy_risk"]
        )
        return round(self._bounded(score, 0.0, 100.0), 2), components

    @staticmethod
    def _bounded(value: float, minimum: float, maximum: float) -> float:
        return max(minimum, min(maximum, float(value)))


class PolicyGate:
    """LOCAL_SAFE and AUTHORIZED_VALIDATION policy gate. It cannot execute anything."""

    DEFAULT_ALLOWED = (
        SURFACE_COLLECTOR,
        DNS_COLLECTOR,
        CT_COLLECTOR,
        GITHUB_COLLECTOR,
        HIBP_COLLECTOR,
        APP_MAPPER_COLLECTOR,
        POSTURE_VALIDATOR_COLLECTOR,
        API_VALIDATOR_COLLECTOR,
        AUTH_MATRIX_COLLECTOR,
    )

    AUTHORIZED_COLLECTORS = (
        SURFACE_COLLECTOR,
        DNS_COLLECTOR,
        CT_COLLECTOR,
        GITHUB_COLLECTOR,
        HIBP_COLLECTOR,
        APP_MAPPER_COLLECTOR,
        POSTURE_VALIDATOR_COLLECTOR,
        API_VALIDATOR_COLLECTOR,
        AUTH_MATRIX_COLLECTOR,
        BOLA_VALIDATOR_COLLECTOR,
        BFLA_VALIDATOR_COLLECTOR,
        TOKEN_OBSERVER_COLLECTOR,
        AUTH_APP_MAPPER_COLLECTOR,
        AUTH_DIFF_VALIDATOR_COLLECTOR,
        BOUNDARY_VALIDATOR_COLLECTOR,
    )

    AUTHENTICATED_APP_COLLECTORS = (
        *AUTHORIZED_COLLECTORS,
        AUTH_APP_MAPPER_COLLECTOR,
        AUTH_DIFF_VALIDATOR_COLLECTOR,
        BOUNDARY_VALIDATOR_COLLECTOR,
    )

    DAST_COLLECTORS = (
        *AUTHENTICATED_APP_COLLECTORS,
        SQLI_VALIDATOR_COLLECTOR,
        XSS_VALIDATOR_COLLECTOR,
        SSTI_VALIDATOR_COLLECTOR,
        SSRF_VALIDATOR_COLLECTOR,
        LFI_VALIDATOR_COLLECTOR,
        CMD_VALIDATOR_COLLECTOR,
        API_INPUT_VALIDATOR_COLLECTOR,
        GQL_VALIDATOR_COLLECTOR,
    )

    BUSINESS_LOGIC_COLLECTORS = (
        *DAST_COLLECTORS,
        SEQUENCE_PREREQ_VALIDATOR_COLLECTOR,
        REPLAY_IDEMPOTENCY_VALIDATOR_COLLECTOR,
        LIMIT_BOUNDARY_VALIDATOR_COLLECTOR,
        APPROVAL_STATE_VALIDATOR_COLLECTOR,
    )

    CONTROLLED_EXPLOITABILITY_COLLECTORS = (
        *BUSINESS_LOGIC_COLLECTORS,
        EXPLOITABILITY_PROVER_COLLECTOR,
    )

    CONTINUOUS_RETEST_COLLECTORS = (
        *CONTROLLED_EXPLOITABILITY_COLLECTORS,
        RETEST_EXECUTOR_COLLECTOR,
    )

    def policy_for_run(
        self,
        run_id: str,
        profile: str = "LOCAL_SAFE",
        *,
        authorized_validation_allowed: bool = False,
        mutation_allowed: bool = False,
        max_auth_validations: int = 10,
        execution_grant_id: str | None = None,
    ) -> dict[str, Any]:
        now = _now()
        is_retest = profile == "CONTINUOUS_RETEST"
        is_exp = is_retest or profile == "CONTROLLED_EXPLOITABILITY"
        is_bl = is_exp or profile == "BUSINESS_LOGIC_VALIDATION"
        is_dast = is_bl or profile == "DAST_INJECTION_VALIDATION"
        is_auth_app = is_dast or profile == "AUTHENTICATED_APP_VALIDATION"
        is_auth = is_auth_app or profile == "AUTHORIZED_VALIDATION" or authorized_validation_allowed
        if is_retest:
            allowed = list(self.CONTINUOUS_RETEST_COLLECTORS)
            active_profile = "CONTINUOUS_RETEST"
        elif is_exp:
            allowed = list(self.CONTROLLED_EXPLOITABILITY_COLLECTORS)
            active_profile = "CONTROLLED_EXPLOITABILITY"
        elif is_bl:
            allowed = list(self.BUSINESS_LOGIC_COLLECTORS)
            active_profile = "BUSINESS_LOGIC_VALIDATION"
        elif is_dast:
            allowed = list(self.DAST_COLLECTORS)
            active_profile = "DAST_INJECTION_VALIDATION"
        elif is_auth_app:
            allowed = list(self.AUTHENTICATED_APP_COLLECTORS)
            active_profile = "AUTHENTICATED_APP_VALIDATION"
        elif is_auth:
            allowed = list(self.AUTHORIZED_COLLECTORS)
            active_profile = "AUTHORIZED_VALIDATION"
        else:
            allowed = list(self.DEFAULT_ALLOWED)
            active_profile = profile

        return {
            "id": stable_adaptive_id("policy", run_id, f"policy-{profile.lower()}"),
            "run_id": run_id,
            "name": f"policy-{profile.lower()}",
            "profile": active_profile,
            "allowed_collectors": allowed,
            "max_concurrency": 1,
            "external_submission_allowed": False,
            "authorized_validation_allowed": is_auth,
            "mutation_allowed": mutation_allowed,
            "execution_grant_id": execution_grant_id,
            "max_auth_validations": max_auth_validations,
            "created_at": now,
            "updated_at": now,
        }

    def evaluate(
        self,
        candidate: RuleCandidate,
        policy: dict[str, Any],
    ) -> tuple[bool, str]:
        if (
            candidate.policy_class == "ANALYSIS_ONLY"
            and candidate.collector_name == CCI_ROADMAP_WORKER
            and candidate.rule_id in RuleRegistry.CCI_ROADMAP_RULE_IDS
            and candidate.action_type == candidate.rule_id
        ):
            return (
                True,
                "CCI roadmap action is analysis-only; PolicyGate permits proposal/closure "
                "metadata but grants no engineering execution authority.",
            )

        if candidate.action_type == "SATURATION_REVIEW" and candidate.collector_name == "INTERNAL":
            return True, "Internal saturation review is non-executing and LOCAL_SAFE."

        if candidate.collector_name == AUTH_MATRIX_COLLECTOR:
            return True, "Authorization matrix compilation is analytical and LOCAL_SAFE."

        if candidate.policy_class in ("AUTHORIZED_VALIDATION", "AUTHENTICATED_APP_VALIDATION", "DAST_INJECTION_VALIDATION", "BUSINESS_LOGIC_VALIDATION", "CONTROLLED_EXPLOITABILITY", "CONTINUOUS_RETEST"):
            profile_allowed = (
                policy.get("profile") in ("AUTHORIZED_VALIDATION", "AUTHENTICATED_APP_VALIDATION", "DAST_INJECTION_VALIDATION", "BUSINESS_LOGIC_VALIDATION", "CONTROLLED_EXPLOITABILITY", "CONTINUOUS_RETEST")
                or bool(policy.get("authorized_validation_allowed", False))
            )
            if not profile_allowed:
                return False, f"Candidate requires {candidate.policy_class} policy profile, which is not permitted by current policy."

            semantics_ok, semantics_reason = validate_declared_execution_semantics(
                candidate.collector_name, candidate.operation_methods, candidate.is_mutation
            )
            if not semantics_ok:
                return False, semantics_reason
            declared_methods = {m.upper() for m in candidate.operation_methods} or {candidate.http_method.upper()}
            mutation_declared = candidate.is_mutation or bool(declared_methods.intersection(MUTATION_METHODS))
            if mutation_declared and not bool(policy.get("mutation_allowed", False)):
                return False, "State-modifying operation is blocked by default safety policy."
            if (
                candidate.collector_name in ADVANCED_EXECUTION_SEMANTICS
                and mutation_declared
                and not str(policy.get("execution_grant_id") or "").strip()
            ):
                return False, "Mutation-capable advanced action requires an authoritative execution grant."

            if not candidate.target or not candidate.target.strip():
                return False, f"Target must be non-empty for {candidate.collector_name}."

            allowed = {str(value) for value in policy.get("allowed_collectors", [])}
            if candidate.collector_name not in allowed:
                return False, f"Collector '{candidate.collector_name}' is not in the policy allowlist."

            return True, f"Candidate satisfies {candidate.policy_class} policy."

        if candidate.policy_class != "LOCAL_SAFE":
            return False, f"Candidate policy class '{candidate.policy_class}' is outside LOCAL_SAFE."

        if candidate.collector_name == URLSCAN_COLLECTOR:
            if not bool(policy.get("external_submission_allowed", False)):
                return False, "External submission is disabled by LOCAL_SAFE policy."

        if candidate.collector_name in {APP_MAPPER_COLLECTOR, POSTURE_VALIDATOR_COLLECTOR, API_VALIDATOR_COLLECTOR}:
            if not candidate.target or not candidate.target.strip():
                return False, f"Target must be non-empty for {candidate.collector_name}."

        allowed = {str(value) for value in policy.get("allowed_collectors", [])}
        if candidate.collector_name not in allowed:
            return False, "Collector is not present in the LOCAL_SAFE allowlist."

        return True, "Candidate satisfies LOCAL_SAFE policy."


class DeterministicPlanner:
    SELECT_THRESHOLD = 50.0
    DEFER_THRESHOLD = 30.0

    def __init__(
        self,
        db: Database,
        actor: str = "SOC_AUTOMATION",
        *,
        authorized_validation_allowed: bool = False,
        policy_profile: str = "LOCAL_SAFE",
        mutation_allowed: bool = False,
        execution_grant_id: str | None = None,
    ):
        self.db = db
        self.actor = actor
        self.authorized_validation_allowed = authorized_validation_allowed
        self.policy_profile = (
            policy_profile if policy_profile in ADVANCED_POLICY_PROFILES or policy_profile == "LOCAL_SAFE"
            else "LOCAL_SAFE"
        )
        self.mutation_allowed = bool(mutation_allowed)
        self.execution_grant_id = execution_grant_id
        self.registry = RuleRegistry(db)
        self.scoring = PlannerScoring()
        self.policy_gate = PolicyGate()

    def plan_run(
        self,
        *,
        run_id: str,
        target: str,
        criticality: str,
        material_delta: dict[str, Any],
        iteration: int = 0,
    ) -> list[dict[str, Any]]:
        run = self.db.adaptive_graph_snapshot(run_id).get("run")
        if not run:
            raise ValueError("Unknown adaptive run")

        previous_run_id = str(run.get("previous_run_id") or "")
        previous_signatures = (
            self.db.planner_candidate_signatures_for_run(previous_run_id)
            if previous_run_id
            else set()
        )
        no_delta = RuleRegistry._no_material_delta(material_delta)
        candidates = self.registry.candidates(
            run_id=run_id,
            target=target,
            material_delta=material_delta,
            previous_signatures=previous_signatures,
        )

        provenance = run.get("provenance_json", "{}")
        if isinstance(provenance, str):
            try:
                provenance = json.loads(provenance)
            except (TypeError, ValueError):
                provenance = {}
        if not isinstance(provenance, dict):
            provenance = run.get("provenance", {})
            if not isinstance(provenance, dict):
                provenance = {}

        policy_profile = self.policy_profile
        auth_val_requested = bool(
            self.authorized_validation_allowed and policy_profile != "LOCAL_SAFE"
        )

        policy = self.policy_gate.policy_for_run(
            run_id,
            profile=policy_profile,
            authorized_validation_allowed=auth_val_requested,
            mutation_allowed=self.mutation_allowed,
            execution_grant_id=self.execution_grant_id,
        )

        persisted_candidates: list[dict[str, Any]] = []
        decisions: list[dict[str, Any]] = []
        traces: list[dict[str, Any]] = []

        for sequence, candidate in enumerate(candidates):
            score, components = self.scoring.score(
                candidate,
                criticality=criticality,
                no_material_delta=no_delta,
            )
            allowed, policy_reason = self.policy_gate.evaluate(candidate, policy)
            decision, reason = self._decision(
                candidate,
                score=score,
                policy_allowed=allowed,
                policy_reason=policy_reason,
            )
            candidate_key = (
                f"{candidate.rule_id}:{candidate.action_type}:"
                f"{candidate.collector_name}:i{iteration}:{candidate.target}"
            )
            candidate_id = stable_adaptive_id("planner-candidate", run_id, candidate_key)
            decision_id = stable_adaptive_id("planner-decision", run_id, candidate_id)
            rationale = self._rationale(
                candidate=candidate,
                components=components,
                score=score,
                policy_reason=policy_reason,
            )
            now = _now()
            persisted_candidates.append(
                {
                    "id": candidate_id,
                    "run_id": run_id,
                    "hypothesis_id": candidate.hypothesis_id,
                    "target_entity_id": candidate.target_entity_id,
                    "candidate_key": candidate_key,
                    "action_type": candidate.action_type,
                    "collector_name": candidate.collector_name,
                    "priority": score,
                    "rationale": rationale,
                    "policy_class": candidate.policy_class,
                    "status": "CANDIDATE",
                    "created_at": now,
                    "updated_at": now,
                }
            )
            decisions.append(
                {
                    "id": decision_id,
                    "run_id": run_id,
                    "candidate_id": candidate_id,
                    "policy_id": policy["id"],
                    "decision": decision.value,
                    "reason": reason,
                    "score": score,
                    "decided_at": now,
                }
            )
            traces.append(
                {
                    "id": stable_adaptive_id(
                        "planner-trace", run_id, str(iteration), str(sequence)
                    ),
                    "run_id": run_id,
                    "decision_id": decision_id,
                    "event_type": "PLANNER_DECISION",
                    "sequence_no": (iteration * 1000) + sequence,
                    "input_state": {
                        "rule_id": candidate.rule_id,
                        "iteration": iteration,
                        "trigger": candidate.trigger,
                        "target": candidate.target,
                        "hypothesis_id": candidate.hypothesis_id,
                        "criticality": criticality,
                        "no_material_delta": no_delta,
                        "score_components": components,
                        "endpoint_path": candidate.endpoint_path,
                        "http_method": candidate.http_method,
                        "operation_methods": list(candidate.operation_methods),
                        "is_mutation": candidate.is_mutation,
                        "auth_context_id": candidate.auth_context_id,
                        "resource_type": candidate.resource_type,
                        "target_entity_id": candidate.target_entity_id,
                        "input_parameter_ids": list(candidate.input_parameter_ids),
                        "object_identity_ids": list(candidate.object_identity_ids),
                        "invariant_ids": list(candidate.invariant_ids),
                        "lifecycle_record_ids": list(candidate.lifecycle_record_ids),
                        "metadata": candidate.metadata,
                        "policy": {
                            "profile": policy["profile"],
                            "external_submission_allowed": policy[
                                "external_submission_allowed"
                            ],
                            "allowed_collectors": policy["allowed_collectors"],
                            "authorized_validation_allowed": policy["authorized_validation_allowed"],
                            "mutation_allowed": policy["mutation_allowed"],
                            "execution_grant_id": policy.get("execution_grant_id"),
                        },
                    },
                    "output_state": {
                        "decision": decision.value,
                        "priority": score,
                        "policy_allowed": allowed,
                        "collector_executed": False,
                    },
                    "rationale": rationale,
                    "created_at": now,
                }
            )

        self.db.persist_planner_plan(
            {
                "policy": policy,
                "candidates": persisted_candidates,
                "decisions": decisions,
                "traces": traces,
            }
        )
        for persisted_candidate, persisted_decision, persisted_trace in zip(
            persisted_candidates, decisions, traces, strict=True
        ):
            input_state = persisted_trace["input_state"]
            self.db.add_audit_log(
                event_type="PLANNER_DECISION",
                target_id=str(persisted_decision["id"]),
                action_details=(
                    f"run_id={run_id}; decision={persisted_decision['decision']}; "
                    f"action={persisted_candidate['action_type']}; "
                    f"collector={persisted_candidate['collector_name']}; "
                    f"rule={input_state.get('rule_id', '')}; "
                    f"score={float(persisted_decision['score']):.2f}; "
                    f"policy={persisted_candidate['policy_class']}."
                ),
                analyst_id=self.actor,
            )
            if persisted_decision["decision"] == PlannerDecisionType.BLOCKED.value:
                self.db.add_audit_log(
                    event_type="POLICY_BLOCK",
                    target_id=str(persisted_decision["id"]),
                    action_details=(
                        f"run_id={run_id}; action={persisted_candidate['action_type']}; "
                        f"collector={persisted_candidate['collector_name']}; "
                        f"policy={persisted_candidate['policy_class']}; "
                        f"reason={persisted_decision['reason']}."
                    ),
                    analyst_id=self.actor,
                )
        current_ids = {str(item["id"]) for item in decisions}
        return [
            item
            for item in self.summaries_for_run(run_id)
            if str(item["id"]) in current_ids
        ]

    def summaries_for_run(self, run_id: str) -> list[dict[str, Any]]:
        summaries: list[dict[str, Any]] = []
        for row in self.db.planner_decisions_for_run(run_id):
            raw_input = row.get("input_state_json", "{}")
            try:
                input_state = json.loads(raw_input) if isinstance(raw_input, str) else raw_input
            except (TypeError, ValueError):
                input_state = {}
            if not isinstance(input_state, dict):
                input_state = {}
            summaries.append(
                {
                    "id": row["id"],
                    "decision": row["decision"],
                    "action": row["action_type"],
                    "collector": row["collector_name"],
                    "priority": round(float(row["priority"]), 2),
                    "trigger": input_state.get("trigger", ""),
                    "rule_id": input_state.get("rule_id", ""),
                    "reason": row["reason"],
                    "policy_result": (
                        "PASS"
                        if row["decision"] != PlannerDecisionType.BLOCKED.value
                        else "BLOCKED"
                    ),
                    "status": row["candidate_status"],
                }
            )
        return summaries

    def _decision(
        self,
        candidate: RuleCandidate,
        *,
        score: float,
        policy_allowed: bool,
        policy_reason: str,
    ) -> tuple[PlannerDecisionType, str]:
        if not policy_allowed:
            return PlannerDecisionType.BLOCKED, policy_reason
        if candidate.action_type == "SATURATION_REVIEW":
            return (
                PlannerDecisionType.DEFERRED,
                "Saturation is only a candidate in Phase 4; Phase 5 owns branch closure.",
            )
        if score >= self.SELECT_THRESHOLD:
            return (
                PlannerDecisionType.SELECTED,
                "Priority meets the deterministic selection threshold; execution is deferred to Phase 5.",
            )
        if score >= self.DEFER_THRESHOLD:
            return (
                PlannerDecisionType.DEFERRED,
                "Priority is below selection threshold but retains information value.",
            )
        return (
            PlannerDecisionType.SKIPPED,
            "Priority is below the deterministic defer threshold.",
        )

    @staticmethod
    def _rationale(
        *,
        candidate: RuleCandidate,
        components: dict[str, float],
        score: float,
        policy_reason: str,
    ) -> str:
        return (
            f"rule={candidate.rule_id}; trigger={candidate.trigger}; "
            f"score={score:.2f}; evidence_strength={components['evidence_strength']:.2f}; "
            f"novelty={components['novelty']:.2f}; "
            f"target_criticality={components['target_criticality']:.2f}; "
            f"information_gain={components['expected_information_gain']:.2f}; "
            f"execution_cost=-{components['execution_cost']:.2f}; "
            f"repetition_penalty=-{components['repetition_penalty']:.2f}; "
            f"policy_risk=-{components['policy_risk']:.2f}; "
            f"policy={policy_reason}"
        )
