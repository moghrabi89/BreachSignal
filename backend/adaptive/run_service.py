"""Bounded adaptive execution loop for BreachSignal Phase 5."""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from backend.adaptive.auth_context import (
    AuthContext,
    AuthContextStatus,
    AuthContextType,
    PersonaRole,
)
from backend.adaptive.auth_matrix import create_object_identity
from backend.adaptive.business_logic_contracts import BusinessRuleType, WorkflowInvariant
from backend.adaptive.contracts import (
    AdaptiveExecutionContext,
    stable_adaptive_id,
    utc_now_iso,
)
from backend.adaptive.exploitability_contracts import (
    ExploitabilityHypothesis,
    ImpactClass,
    ProofClass,
)
from backend.adaptive.graph import EvidenceGraphService
from backend.adaptive.hypotheses import HypothesisEngine
from backend.adaptive.input_surface import InputLocation, InputParameter, InputType
from backend.adaptive.normalizer import EvidenceBundle, ObservationNormalizer
from backend.adaptive.planner import DeterministicPlanner
from backend.adaptive.retest_contracts import (
    FindingLifecycleRecord,
    FindingLifecycleState,
    RemediationClaim,
)
from backend.collectors.base import CollectorOutcome
from backend.collectors.registry import run_adaptive_collector
from backend.config import Settings
from backend.database import Database
from backend.models import ScanRequest

CollectorRunner = Callable[..., Awaitable[CollectorOutcome]]
CancelCheck = Callable[[], bool]


@dataclass(frozen=True)
class AdaptiveRunLimits:
    max_planner_iterations: int = 3
    max_collector_executions: int = 4
    max_retries_per_collector: int = 1
    run_timeout_seconds: float = 45.0
    action_timeout_seconds: float = 10.0

    @classmethod
    def from_settings(cls, settings: Settings) -> AdaptiveRunLimits:
        return cls(
            max_planner_iterations=int(
                getattr(settings, "adaptive_max_planner_iterations", 3)
            ),
            max_collector_executions=int(
                getattr(settings, "adaptive_max_collector_executions", 4)
            ),
            max_retries_per_collector=int(
                getattr(settings, "adaptive_max_retries_per_collector", 1)
            ),
            run_timeout_seconds=float(
                getattr(settings, "adaptive_run_timeout_seconds", 45.0)
            ),
            action_timeout_seconds=float(
                getattr(settings, "adaptive_action_timeout_seconds", 10.0)
            ),
        )


class AdaptiveRunService:
    """Execute selected LOCAL_SAFE actions until evidence saturates or bounds fire."""

    VERSION = "phase5-v1"
    CLOSED_HYPOTHESIS_STATES = {"REJECTED", "SATURATED"}

    def __init__(
        self,
        db: Database,
        settings: Settings,
        *,
        limits: AdaptiveRunLimits | None = None,
        collector_runner: CollectorRunner | None = None,
        actor: str = "SOC_AUTOMATION",
        authorized_validation_allowed: bool = False,
        policy_profile: str = "LOCAL_SAFE",
        runtime_context: dict[str, Any] | None = None,
    ):
        self.db = db
        self.settings = settings
        self.actor = actor
        self.limits = limits or AdaptiveRunLimits.from_settings(settings)
        self.collector_runner = collector_runner or run_adaptive_collector
        self.graph = EvidenceGraphService(db)
        self.normalizer = ObservationNormalizer()
        self.hypotheses = HypothesisEngine(db, actor=actor)
        self.authorized_validation_allowed = authorized_validation_allowed
        self.policy_profile = policy_profile
        # Authorized execution material is ephemeral: never persist or serialize it.
        self.runtime_context = dict(runtime_context or {})
        self.planner = DeterministicPlanner(
            db,
            actor=actor,
            authorized_validation_allowed=authorized_validation_allowed,
            policy_profile=policy_profile,
        )

    async def continue_run(
        self,
        *,
        run_id: str,
        target: str,
        criticality: str,
        request: ScanRequest,
        material_delta: dict[str, Any] | None = None,
        is_cancelled: CancelCheck | None = None,
    ) -> dict[str, Any]:
        del request
        snapshot = self.db.adaptive_graph_snapshot(run_id)
        run = snapshot.get("run")
        if not run:
            raise ValueError("Unknown adaptive run")
        if str(run.get("target", "")).lower() != target.lower():
            raise ValueError("Adaptive run target does not match requested target")

        previous_run_id = str(run.get("previous_run_id") or "") or None
        run_prov = run.get("provenance_json", "{}")
        try:
            prov_dict = json.loads(run_prov) if isinstance(run_prov, str) else run_prov
        except Exception:
            prov_dict = {}
        if not isinstance(prov_dict, dict):
            prov_dict = {}

        is_retest = (
            self.policy_profile == "CONTINUOUS_RETEST"
            or str(run.get("scope_preset", "")).upper() == "CONTINUOUS_RETEST"
            or str(prov_dict.get("scope_preset", "")).upper() == "CONTINUOUS_RETEST"
            or bool(run.get("continuous_retest"))
            or bool(prov_dict.get("continuous_retest"))
            or (isinstance(material_delta, dict) and bool(material_delta.get("continuous_retest")))
        )
        is_exploitability = (
            is_retest
            or self.policy_profile == "CONTROLLED_EXPLOITABILITY"
            or str(run.get("scope_preset", "")).upper() == "CONTROLLED_EXPLOITABILITY"
            or str(prov_dict.get("scope_preset", "")).upper() == "CONTROLLED_EXPLOITABILITY"
            or bool(run.get("controlled_exploitability"))
            or bool(prov_dict.get("controlled_exploitability"))
            or (isinstance(material_delta, dict) and bool(material_delta.get("controlled_exploitability")))
        )
        is_business_logic = (
            is_exploitability
            or self.policy_profile == "BUSINESS_LOGIC_VALIDATION"
            or str(run.get("scope_preset", "")).upper() == "BUSINESS_LOGIC_VALIDATION"
            or str(prov_dict.get("scope_preset", "")).upper() == "BUSINESS_LOGIC_VALIDATION"
            or bool(run.get("business_logic_validation"))
            or bool(prov_dict.get("business_logic_validation"))
            or (isinstance(material_delta, dict) and bool(material_delta.get("business_logic_validation")))
        )
        is_dast = (
            is_business_logic
            or self.policy_profile == "DAST_INJECTION_VALIDATION"
            or str(run.get("scope_preset", "")).upper() == "DAST_INJECTION_VALIDATION"
            or str(prov_dict.get("scope_preset", "")).upper() == "DAST_INJECTION_VALIDATION"
            or bool(run.get("dast_injection_validation"))
            or bool(prov_dict.get("dast_injection_validation"))
            or (isinstance(material_delta, dict) and bool(material_delta.get("dast_injection_validation")))
        )
        is_auth_app = (
            is_dast
            or self.policy_profile == "AUTHENTICATED_APP_VALIDATION"
            or str(run.get("scope_preset", "")).upper() == "AUTHENTICATED_APP_VALIDATION"
            or str(prov_dict.get("scope_preset", "")).upper() == "AUTHENTICATED_APP_VALIDATION"
            or bool(run.get("authenticated_app_validation"))
            or bool(prov_dict.get("authenticated_app_validation"))
            or (isinstance(material_delta, dict) and bool(material_delta.get("authenticated_app_validation")))
        )
        auth_allowed = (
            is_auth_app
            or self.authorized_validation_allowed
            or str(run.get("scope_preset", "")).upper() == "AUTHORIZED_VALIDATION"
            or str(prov_dict.get("scope_preset", "")).upper() == "AUTHORIZED_VALIDATION"
            or bool(run.get("authorized_validation"))
            or bool(prov_dict.get("authorized_validation"))
            or (isinstance(material_delta, dict) and bool(material_delta.get("authorized_validation")))
        )
        if is_retest:
            selected_profile = "CONTINUOUS_RETEST"
        elif is_exploitability:
            selected_profile = "CONTROLLED_EXPLOITABILITY"
        elif is_business_logic:
            selected_profile = "BUSINESS_LOGIC_VALIDATION"
        elif is_dast:
            selected_profile = "DAST_INJECTION_VALIDATION"
        elif is_auth_app:
            selected_profile = "AUTHENTICATED_APP_VALIDATION"
        elif auth_allowed:
            selected_profile = "AUTHORIZED_VALIDATION"
        else:
            selected_profile = "LOCAL_SAFE"

        if selected_profile != "LOCAL_SAFE":
            self.planner = DeterministicPlanner(
                self.db,
                actor=self.actor,
                authorized_validation_allowed=True,
                policy_profile=selected_profile,
            )
        bounds = {
            "max_planner_iterations": self.limits.max_planner_iterations,
            "max_collector_executions": self.limits.max_collector_executions,
            "max_retries_per_collector": self.limits.max_retries_per_collector,
            "run_timeout_seconds": self.limits.run_timeout_seconds,
            "action_timeout_seconds": self.limits.action_timeout_seconds,
        }
        self.db.update_adaptive_run_state(
            run_id,
            status="RUNNING",
            provenance_update={
                "policy_profile": selected_profile,
                "adaptive_loop": {
                    "version": self.VERSION,
                    "bounds": bounds,
                },
            },
        )
        self.db.add_audit_log(
            event_type="ADAPTIVE_RUN_STARTED",
            target_id=run_id,
            action_details=(
                f"target={target}; max_iterations={self.limits.max_planner_iterations}; "
                f"max_executions={self.limits.max_collector_executions}; "
                f"max_retries={self.limits.max_retries_per_collector}."
            ),
            analyst_id=self.actor,
        )

        started = time.monotonic()
        executions = 0
        iterations = 0
        retry_counts: dict[str, int] = {}
        executed_signatures: set[str] = set()
        execution_records: list[dict[str, Any]] = []
        stop_reason = ""
        terminal_status = "COMPLETED"
        delta = material_delta or self.graph.material_delta_since_prior_run(target, run_id)

        try:
            for iteration in range(self.limits.max_planner_iterations):
                iterations = iteration + 1
                if is_cancelled and is_cancelled():
                    stop_reason, terminal_status = "CANCELLED", "FAILED"
                    break
                if time.monotonic() - started >= self.limits.run_timeout_seconds:
                    stop_reason = "RUN_TIMEOUT"
                    break

                self.hypotheses.generate_for_run(
                    run_id=run_id,
                    target=target,
                    material_delta=delta,
                )
                decisions = self.planner.plan_run(
                    run_id=run_id,
                    target=target,
                    criticality=criticality,
                    material_delta=delta,
                    iteration=iteration,
                )
                selected = [row for row in decisions if row["decision"] == "SELECTED"]
                saturation_candidate = any(
                    row["action"] == "SATURATION_REVIEW" for row in decisions
                )
                if not selected:
                    if saturation_candidate or self._no_material_delta(delta):
                        stop_reason = (
                            "REPEATED_NO_YIELD"
                            if saturation_candidate
                            else "NO_MATERIAL_DELTA"
                        )
                        terminal_status = "SATURATED"
                    elif self._all_hypotheses_closed(run_id):
                        stop_reason, terminal_status = "HYPOTHESES_CLOSED", "SATURATED"
                    else:
                        stop_reason = "NO_SELECTED_ACTION"
                    break

                rows = {
                    str(row["id"]): row
                    for row in self.db.planner_decisions_for_run(run_id)
                }
                executed_this_iteration = 0
                yielded_this_iteration = 0
                context_skips_this_iteration = 0
                bound_reached = False

                for decision in selected:
                    if executions >= self.limits.max_collector_executions:
                        stop_reason, bound_reached = "MAX_COLLECTOR_EXECUTIONS", True
                        break
                    if is_cancelled and is_cancelled():
                        stop_reason, terminal_status, bound_reached = "CANCELLED", "FAILED", True
                        break
                    if time.monotonic() - started >= self.limits.run_timeout_seconds:
                        stop_reason, bound_reached = "RUN_TIMEOUT", True
                        break

                    row = rows.get(str(decision["id"]))
                    if not row:
                        continue
                    input_state = self._json_dict(row.get("input_state_json"))
                    action_target = str(input_state.get("target") or target).lower()
                    if not self._target_in_scope(target, action_target):
                        self._record_execution(
                            run_id, row, iteration, "BLOCKED_SCOPE", action_target,
                            {
                                "collector_executed": False,
                                "reason": "candidate target is outside authorized root scope",
                            },
                        )
                        continue

                    signature = (
                        f"{row['action_type']}|{row['collector_name']}|{action_target}"
                    )
                    is_retry = str(row["action_type"]) == "BOUNDED_DNS_RETRY"
                    if signature in executed_signatures and not is_retry:
                        self._record_execution(
                            run_id, row, iteration, "SKIPPED_DUPLICATE", action_target,
                            {"collector_executed": False, "duplicate_suppressed": True},
                        )
                        continue
                    if is_retry and retry_counts.get(str(row["collector_name"]), 0) >= (
                        self.limits.max_retries_per_collector
                    ):
                        self._record_execution(
                            run_id, row, iteration, "SATURATED", action_target,
                            {"collector_executed": False, "retry_bound_reached": True},
                        )
                        continue

                    before = self.graph.material_fingerprint(run_id)
                    before_snapshot = self.db.adaptive_graph_snapshot(run_id)
                    dispatch_ctx = self._build_dispatch_context(
                        run_id, row, input_state, before_snapshot
                    )
                    if self.runtime_context:
                        dispatch_ctx.update(self.runtime_context)
                    missing_context = self._missing_required_context(
                        str(row["collector_name"]), dispatch_ctx
                    )
                    if missing_context:
                        context_skips_this_iteration += 1
                        self._record_execution(
                            run_id,
                            row,
                            iteration,
                            "SKIPPED_CONTEXT",
                            action_target,
                            {
                                "collector_executed": False,
                                "reason": "required execution context is unavailable",
                                "missing_context": missing_context,
                            },
                        )
                        execution_records.append(
                            {
                                "decision_id": row["id"],
                                "action": row["action_type"],
                                "collector": row["collector_name"],
                                "target": action_target,
                                "status": "SKIPPED_CONTEXT",
                                "collector_status": "NOT_EXECUTED",
                                "material_yield": False,
                                "missing_context": missing_context,
                            }
                        )
                        continue
                    try:
                        outcome = await self.collector_runner(
                            str(row["collector_name"]),
                            action_target,
                            self.settings,
                            timeout_seconds=self.limits.action_timeout_seconds,
                            context=dispatch_ctx,
                        )
                    except TypeError:
                        outcome = await self.collector_runner(
                            str(row["collector_name"]),
                            action_target,
                            self.settings,
                            timeout_seconds=self.limits.action_timeout_seconds,
                        )
                    bundle = self.normalizer.normalize_outcomes(
                        target=action_target,
                        run_id=run_id,
                        outcomes=[outcome],
                        previous_run_id=previous_run_id,
                        trigger="RETEST",
                    )
                    self._prepare_action_bundle(
                        bundle, target, action_target, iteration, before_snapshot
                    )
                    self.graph.commit(bundle)
                    material_yield = before != self.graph.material_fingerprint(run_id)

                    executions += 1
                    executed_this_iteration += 1
                    executed_signatures.add(signature)
                    if is_retry:
                        retry_counts[str(row["collector_name"])] = (
                            retry_counts.get(str(row["collector_name"]), 0) + 1
                        )
                    if material_yield:
                        yielded_this_iteration += 1

                    candidate_status = (
                        "EXECUTED_YIELD" if material_yield else "EXECUTED_NO_YIELD"
                    )
                    result_ref = (
                        f"adaptive:{run_id}:iteration:{iteration}:{row['candidate_id']}"
                    )
                    self._record_execution(
                        run_id, row, iteration, candidate_status, action_target,
                        {
                            "collector_executed": True,
                            "collector_status": outcome.status,
                            "material_yield": material_yield,
                            "result_ref": result_ref,
                            "observation_count": len(bundle.observations),
                        },
                    )
                    execution_records.append(
                        {
                            "decision_id": row["id"],
                            "action": row["action_type"],
                            "collector": row["collector_name"],
                            "target": action_target,
                            "status": candidate_status,
                            "collector_status": outcome.status,
                            "material_yield": material_yield,
                            "result_ref": result_ref,
                        }
                    )
                    delta = self.graph.material_delta_since_prior_run(target, run_id)

                if bound_reached:
                    break
                if executed_this_iteration == 0:
                    if context_skips_this_iteration:
                        stop_reason, terminal_status = "MISSING_EXECUTION_CONTEXT", "SATURATED"
                    else:
                        stop_reason, terminal_status = "DUPLICATE_OR_RETRY_SATURATION", "SATURATED"
                    break
                if yielded_this_iteration == 0:
                    stop_reason, terminal_status = "REPEATED_NO_YIELD", "SATURATED"
                    break
            else:
                stop_reason = "MAX_PLANNER_ITERATIONS"

            if not stop_reason:
                stop_reason = "COMPLETED"
            final_delta = self.graph.material_delta_since_prior_run(target, run_id)
            final_hypotheses = self.hypotheses.summaries_for_run(run_id)
            final_decisions = self.planner.summaries_for_run(run_id)
            self.db.update_adaptive_run_state(
                run_id,
                status=terminal_status,
                provenance_update={
                    "adaptive_loop": {
                        "version": self.VERSION,
                        "bounds": bounds,
                    },
                    "adaptive_loop_result": {
                        "iterations": iterations,
                        "collector_executions": executions,
                        "stop_reason": stop_reason,
                        "last_material_change": utc_now_iso() if (final_delta.get("added_entities") or final_delta.get("added_observations")) else None,
                        "last_authoritative_at": utc_now_iso() if terminal_status in {"COMPLETED", "SATURATED"} else None,
                        "yield_history": {
                            "iterations": iterations,
                            "executions": executions,
                            "has_material_yield": bool(final_delta.get("added_entities") or final_delta.get("added_observations")),
                        },
                    }
                },
            )
            readback = self.db.adaptive_readback(run_id)
            if readback["foreign_key_issues"]:
                raise RuntimeError("Adaptive readback failed foreign-key integrity")
            event_type = (
                "ADAPTIVE_RUN_SATURATED"
                if terminal_status == "SATURATED"
                else (
                    "ADAPTIVE_RUN_FAILED"
                    if terminal_status == "FAILED"
                    else "ADAPTIVE_RUN_COMPLETED"
                )
            )
            self.db.add_audit_log(
                event_type=event_type,
                target_id=run_id,
                action_details=(
                    f"target={target}; status={terminal_status}; "
                    f"iterations={iterations}; executions={executions}; "
                    f"stop_reason={stop_reason}."
                ),
                analyst_id=self.actor,
            )

            return {
                "run_id": run_id,
                "status": terminal_status,
                "iterations": iterations,
                "collector_executions": executions,
                "new_observations": len(final_delta.get("added_observations", []))
                + len(final_delta.get("changed_observations", [])),
                "material_delta": final_delta,
                "open_hypotheses": sum(
                    1 for item in final_hypotheses
                    if item["state"] not in self.CLOSED_HYPOTHESIS_STATES
                ),
                "selected_actions": execution_records,
                "skipped_or_blocked_actions": sum(
                    1 for item in final_decisions
                    if item["decision"] in {"SKIPPED", "BLOCKED", "DEFERRED"}
                ),
                "saturation_reason": stop_reason if terminal_status == "SATURATED" else "",
                "stop_reason": stop_reason,
                "hypotheses": final_hypotheses,
                "planner_decisions": final_decisions,
                "readback": readback,
            }
        except Exception as exc:
            self.db.update_adaptive_run_state(
                run_id,
                status="FAILED",
                provenance_update={
                    "adaptive_loop_result": {
                        "iterations": iterations,
                        "collector_executions": executions,
                        "stop_reason": f"FAILED:{type(exc).__name__}",
                    }
                },
            )
            self.db.add_audit_log(
                event_type="ADAPTIVE_RUN_FAILED",
                target_id=run_id,
                action_details=(
                    f"target={target}; iterations={iterations}; "
                    f"executions={executions}; error={type(exc).__name__}."
                ),
                analyst_id=self.actor,
            )
            raise

    def _prepare_action_bundle(
        self,
        bundle: EvidenceBundle,
        owner_target: str,
        action_target: str,
        iteration: int,
        before_snapshot: dict[str, Any],
    ) -> None:
        existing_entities = {str(row["id"]): row for row in before_snapshot.get("entities", [])}
        existing_relationships = {
            str(row["id"]): row for row in before_snapshot.get("relationships", [])
        }
        existing_observations = {
            str(row["id"]): row for row in before_snapshot.get("observations", [])
        }
        bundle.run["target"] = owner_target
        bundle.run["status"] = "RUNNING"
        bundle.run["completed_at"] = None
        bundle.run["provenance"] = {
            **dict(bundle.run.get("provenance", {})),
            "adaptive_loop": self.VERSION,
            "action_target": action_target,
            "iteration": iteration,
        }
        for entity in bundle.entities:
            entity["target"] = owner_target
            self._mark_or_preserve_provenance(
                entity, existing_entities.get(str(entity["id"]))
            )
        for relationship in bundle.relationships:
            self._mark_or_preserve_provenance(
                relationship, existing_relationships.get(str(relationship["id"]))
            )
        for observation in bundle.observations:
            self._mark_or_preserve_provenance(
                observation, existing_observations.get(str(observation["id"]))
            )
        for evidence in bundle.evidence_links:
            evidence["provenance"] = {
                **dict(evidence.get("provenance", {})),
                "adaptive_action": True,
                "action_target": action_target,
                "iteration": iteration,
            }

    @classmethod
    def _mark_or_preserve_provenance(
        cls, record: dict[str, Any], existing: dict[str, Any] | None
    ) -> None:
        if existing:
            prior = cls._json_dict(existing.get("provenance_json"))
            record["provenance"] = prior or dict(record.get("provenance", {}))
            return
        record["provenance"] = {
            **dict(record.get("provenance", {})),
            "adaptive_action": True,
        }

    def _record_execution(
        self,
        run_id: str,
        row: dict[str, Any],
        iteration: int,
        candidate_status: str,
        action_target: str,
        output_state: dict[str, Any],
    ) -> None:
        self.db.record_planner_execution(
            run_id=run_id,
            decision_id=str(row["id"]),
            candidate_id=str(row["candidate_id"]),
            trace_id=stable_adaptive_id(
                "planner-execution", run_id, str(row["id"]), candidate_status
            ),
            candidate_status=candidate_status,
            input_state={
                "iteration": iteration,
                "action": row["action_type"],
                "collector": row["collector_name"],
                "target": action_target,
            },
            output_state=output_state,
            rationale=(
                f"Phase 5 execution result for {row['action_type']} on {action_target}: "
                f"{candidate_status}."
            ),
        )

    def _all_hypotheses_closed(self, run_id: str) -> bool:
        hypotheses = self.hypotheses.summaries_for_run(run_id)
        return bool(hypotheses) and all(
            item["state"] in self.CLOSED_HYPOTHESIS_STATES for item in hypotheses
        )

    @staticmethod
    def _target_in_scope(root: str, candidate: str) -> bool:
        root = root.lower().strip(".")
        candidate = candidate.lower().strip(".")
        return candidate == root or candidate.endswith("." + root)

    @staticmethod
    def _no_material_delta(delta: dict[str, Any]) -> bool:
        if not delta or bool(delta.get("is_first_run", False)):
            return False
        return not any(
            delta.get(key)
            for key in (
                "added_entities",
                "removed_entities",
                "added_relationships",
                "removed_relationships",
                "added_observations",
                "removed_observations",
                "changed_observations",
            )
        )

    @staticmethod
    def _json_dict(raw: Any) -> dict[str, Any]:
        try:
            value = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            value = {}
        return value if isinstance(value, dict) else {}

    @staticmethod
    def _observation_value(row: dict[str, Any]) -> dict[str, Any]:
        raw = row.get("value_json")
        if raw is None:
            raw = row.get("observation_value_json")
        if raw is None:
            raw = row.get("value")
        return AdaptiveRunService._json_dict(raw)

    @staticmethod
    def _runtime_auth_ready(context: Any) -> bool:
        if not isinstance(context, AuthContext) or not context.is_usable():
            return False
        if context.context_type == AuthContextType.ANONYMOUS:
            return True
        return getattr(context, "_credential", None) is not None

    @classmethod
    def _missing_required_context(
        cls,
        collector_name: str,
        context: dict[str, Any],
    ) -> list[str]:
        requirements: dict[str, tuple[str, ...]] = {
            "AuthorizationMatrixManager": ("personas", "endpoints"),
            "collect_authorization_matrix": ("personas", "endpoints"),
            "BolaValidator": (
                "object_identity",
                "owner_context",
                "challenger_contexts",
                "endpoint_template",
            ),
            "BflaValidator": ("unauthorized_contexts", "endpoint_path"),
            "AuthenticatedApplicationMapper": ("owner_context",),
            "AuthenticatedDifferentialValidator": (
                "owner_context",
                "challenger_contexts",
            ),
            "BoundaryValidator": ("owner_context",),
            "SqlInjectionValidator": ("parameters",),
            "XssValidator": ("parameters",),
            "SstiValidator": ("parameters",),
            "SsrfValidator": ("parameters",),
            "LfiValidator": ("parameters",),
            "CommandInjectionValidator": ("parameters",),
            "ApiInputValidator": ("parameters",),
            "GraphqlInputValidator": ("parameters",),
            "sequence_prereq_validator": ("invariants",),
            "replay_idempotency_validator": ("invariants",),
            "limit_boundary_validator": ("invariants",),
            "approval_state_validator": ("invariants",),
            "controlled_exploitability_prover": ("hypotheses",),
            "targeted_retest_executor": ("lifecycle_records",),
        }
        missing = [
            key
            for key in requirements.get(collector_name, ())
            if context.get(key) in (None, "", [], (), {})
        ]

        credentialed_collectors = {
            "BolaValidator",
            "BflaValidator",
            "AuthenticatedApplicationMapper",
            "AuthenticatedDifferentialValidator",
            "BoundaryValidator",
        }
        if collector_name in credentialed_collectors:
            candidates: list[Any] = []
            owner = context.get("owner_context")
            if owner is not None:
                candidates.append(owner)
            candidates.extend(context.get("challenger_contexts") or [])
            candidates.extend(context.get("unauthorized_contexts") or [])
            if not candidates or not any(
                cls._runtime_auth_ready(item) for item in candidates
            ):
                missing.append("runtime_credentials")

        return sorted(set(missing))

    def _build_dispatch_context(
        self,
        run_id: str,
        row: dict[str, Any],
        input_state: dict[str, Any],
        snapshot: dict[str, Any],
    ) -> dict[str, Any]:
        """Resolve worker context only from persisted evidence and explicit metadata."""
        target = str(
            input_state.get("target")
            or snapshot.get("run", {}).get("target", "")
        ).lower()
        action_type = str(row.get("action_type") or input_state.get("rule_id") or "")
        collector_name = str(row.get("collector_name") or "")
        endpoint_path = str(input_state.get("endpoint_path") or "")

        ctx_obj = AdaptiveExecutionContext(
            run_id=run_id,
            target=target,
            action_type=action_type,
            collector_name=collector_name,
            policy_class=str(row.get("policy_class") or "LOCAL_SAFE"),
            hypothesis_id=row.get("hypothesis_id") or input_state.get("hypothesis_id"),
            target_entity_id=row.get("target_entity_id")
            or input_state.get("target_entity_id"),
            endpoint_path=endpoint_path,
            http_method=str(input_state.get("http_method") or "GET"),
            auth_context_id=input_state.get("auth_context_id"),
            resource_type=input_state.get("resource_type"),
            input_parameter_ids=tuple(
                input_state.get("input_parameter_ids") or ()
            ),
            object_identity_ids=tuple(
                input_state.get("object_identity_ids") or ()
            ),
            invariant_ids=tuple(input_state.get("invariant_ids") or ()),
            lifecycle_record_ids=tuple(
                input_state.get("lifecycle_record_ids") or ()
            ),
            metadata=dict(input_state.get("metadata") or {}),
        )
        dispatch_dict = ctx_obj.to_dispatch_context()
        observations = list(snapshot.get("observations", []))

        endpoints: list[dict[str, Any]] = []
        for observation in observations:
            if observation.get("observation_type") != "APPLICATION_ENDPOINT_DISCOVERED":
                continue
            value = self._observation_value(observation)
            if value.get("path") or value.get("url"):
                endpoints.append(value)
        if endpoints:
            dispatch_dict["endpoints"] = endpoints

        auth_contexts: list[AuthContext] = []
        for observation in observations:
            if observation.get("observation_type") != "AUTH_CONTEXT_OBSERVED":
                continue
            value = self._observation_value(observation)
            required = (
                value.get("context_id"),
                value.get("name"),
                value.get("context_type"),
                value.get("persona_role"),
                value.get("target_domain"),
                value.get("status"),
            )
            if not all(required):
                continue
            try:
                context_type = AuthContextType(str(value["context_type"]))
                persona_role = PersonaRole(str(value["persona_role"]))
                status = AuthContextStatus(str(value["status"]))
            except ValueError:
                continue
            auth_contexts.append(
                AuthContext(
                    id=str(value["context_id"]),
                    name=str(value["name"]),
                    context_type=context_type,
                    persona_role=persona_role,
                    role_hint=str(value.get("role_hint") or ""),
                    target_domain=str(value["target_domain"]).lower(),
                    status=status,
                    expires_at=value.get("expires_at"),
                    credential_fingerprint=str(
                        value.get("credential_fingerprint") or "none"
                    ),
                    credential_preview=str(
                        value.get("credential_preview") or "[REDACTED]"
                    ),
                    header_name=str(value.get("header_name") or "Authorization"),
                    cookie_name=str(value.get("cookie_name") or ""),
                    provenance={
                        "system": "AdaptiveRunService",
                        "source": "PERSISTED_REDACTED_AUTH_CONTEXT",
                    },
                )
            )

        if auth_contexts:
            dispatch_dict["auth_observations"] = [
                observation
                for observation in observations
                if observation.get("observation_type") == "AUTH_CONTEXT_OBSERVED"
            ]
            dispatch_dict["personas"] = auth_contexts
            dispatch_dict["auth_contexts"] = auth_contexts

            auth_hint = str(input_state.get("auth_context_id") or "")
            owner = next(
                (item for item in auth_contexts if item.id == auth_hint),
                None,
            )
            if owner is None:
                owner = next(
                    (
                        item
                        for item in auth_contexts
                        if item.persona_role == PersonaRole.ADMINISTRATOR
                    ),
                    auth_contexts[0],
                )
            challengers = [item for item in auth_contexts if item.id != owner.id]
            dispatch_dict["owner_context"] = owner
            dispatch_dict["auth_context"] = owner
            dispatch_dict["challenger_contexts"] = challengers
            dispatch_dict["unauthorized_contexts"] = [
                item
                for item in challengers
                if item.persona_role != PersonaRole.ADMINISTRATOR
            ]

        object_hints = {
            str(item) for item in input_state.get("object_identity_ids") or ()
        }
        for observation in observations:
            if observation.get("observation_type") != "OBJECT_REFERENCE_OBSERVED":
                continue
            value = self._observation_value(observation)
            object_id = str(value.get("object_id") or "")
            if not object_id:
                continue
            if object_hints and object_id not in object_hints:
                continue
            dispatch_dict["object_identity"] = create_object_identity(
                target_domain=target,
                resource_type=str(value.get("resource_type") or "resource"),
                object_id=object_id,
                owner_persona_id=(
                    str(value["owner_persona_id"])
                    if value.get("owner_persona_id")
                    else None
                ),
                owner_role_hint=(
                    str(value["owner_role_hint"])
                    if value.get("owner_role_hint")
                    else None
                ),
                canonical_uri=str(value.get("canonical_uri") or ""),
            )
            break

        if endpoint_path:
            dispatch_dict["endpoint_template"] = endpoint_path

        parameter_hints = {
            str(item) for item in input_state.get("input_parameter_ids") or ()
        }
        resolved_parameters: list[InputParameter] = []
        for observation in observations:
            observation_type = str(observation.get("observation_type") or "")
            value = self._observation_value(observation)

            if observation_type in {"PARAMETER_OBSERVED", "INPUT_PARAMETER_OBSERVED"}:
                name = str(value.get("name") or "")
                if not name:
                    continue
                parameter_id = str(
                    value.get("parameter_id") or value.get("id") or name
                )
                if parameter_hints and (
                    parameter_id not in parameter_hints
                    and name not in parameter_hints
                ):
                    continue
                try:
                    location = InputLocation(str(value.get("location") or "QUERY"))
                    input_type = InputType(
                        str(value.get("input_type") or "STRING")
                    )
                except ValueError:
                    continue
                resolved_parameters.append(
                    InputParameter.create(
                        endpoint_url=str(
                            value.get("endpoint_url")
                            or value.get("url")
                            or f"https://{target}{endpoint_path}"
                        ),
                        name=name,
                        location=location,
                        input_type=input_type,
                        sample_value=str(value.get("sample_value") or ""),
                    )
                )
                continue

            if observation_type == "APPLICATION_FORM_DISCOVERED":
                action_url = str(value.get("action_url") or "")
                if not action_url:
                    continue
                for field in value.get("fields") or value.get("inputs") or []:
                    name = (
                        str(field.get("name") or "")
                        if isinstance(field, dict)
                        else str(field)
                    )
                    if not name:
                        continue
                    if parameter_hints and name not in parameter_hints:
                        continue
                    resolved_parameters.append(
                        InputParameter.create(
                            endpoint_url=action_url,
                            name=name,
                            location=InputLocation.FORM_BODY,
                            input_type=InputType.STRING,
                            sample_value=(
                                str(field.get("value") or "")
                                if isinstance(field, dict)
                                else ""
                            ),
                        )
                    )
                continue

            if observation_type == "APPLICATION_ENDPOINT_DISCOVERED":
                endpoint_url = str(
                    value.get("url")
                    or (
                        f"https://{target}{value.get('path')}"
                        if value.get("path")
                        else ""
                    )
                )
                if not endpoint_url:
                    continue
                for parameter in value.get("parameters") or []:
                    name = (
                        str(parameter.get("name") or "")
                        if isinstance(parameter, dict)
                        else str(parameter)
                    )
                    if not name:
                        continue
                    parameter_id = (
                        str(parameter.get("parameter_id") or name)
                        if isinstance(parameter, dict)
                        else name
                    )
                    if parameter_hints and (
                        parameter_id not in parameter_hints
                        and name not in parameter_hints
                    ):
                        continue
                    resolved_parameters.append(
                        InputParameter.create(
                            endpoint_url=endpoint_url,
                            name=name,
                            location=InputLocation.QUERY,
                            input_type=InputType.STRING,
                            sample_value=(
                                str(parameter.get("sample_value") or "")
                                if isinstance(parameter, dict)
                                else ""
                            ),
                        )
                    )
        dispatch_dict["parameters"] = resolved_parameters

        invariant_hints = {
            str(item) for item in input_state.get("invariant_ids") or ()
        }
        resolved_invariants: list[WorkflowInvariant] = []
        for observation in observations:
            if observation.get("observation_type") != "WORKFLOW_INVARIANT_OBSERVED":
                continue
            value = self._observation_value(observation)
            invariant_id = str(
                value.get("invariant_id") or value.get("id") or ""
            )
            if invariant_hints and invariant_id not in invariant_hints:
                continue
            target_operation = str(value.get("target_operation") or "")
            rule_type = str(value.get("rule_type") or "")
            if not target_operation or not rule_type:
                continue
            try:
                business_rule_type = BusinessRuleType(rule_type)
            except ValueError:
                continue
            resolved_invariants.append(
                WorkflowInvariant.create(
                    rule_type=business_rule_type,
                    target_operation=target_operation,
                    description=str(
                        value.get("description")
                        or f"Observed {business_rule_type.value} invariant"
                    ),
                    prerequisite_operation=value.get("prerequisite_operation"),
                    is_single_use=bool(value.get("is_single_use", False)),
                    min_value=(
                        float(value["min_value"])
                        if value.get("min_value") is not None
                        else None
                    ),
                    max_value=(
                        float(value["max_value"])
                        if value.get("max_value") is not None
                        else None
                    ),
                    allowed_roles=list(
                        value.get("allowed_roles")
                        or value.get("required_roles")
                        or []
                    ),
                )
            )
        dispatch_dict["invariants"] = resolved_invariants

        lifecycle_hints = {
            str(item) for item in input_state.get("lifecycle_record_ids") or ()
        }
        resolved_records: list[FindingLifecycleRecord] = []
        for observation in observations:
            if observation.get("observation_type") not in {
                "FINDING_LIFECYCLE_RECORD",
                "REMEDIATION_CLAIM_RECORD",
            }:
                continue
            value = self._observation_value(observation)
            finding_id = str(value.get("finding_id") or "")
            finding_type = str(value.get("finding_type") or "")
            if not finding_id or not finding_type:
                continue
            if lifecycle_hints and finding_id not in lifecycle_hints:
                continue
            record = FindingLifecycleRecord.create(
                finding_id=finding_id,
                target=target,
                finding_type=finding_type,
                initial_state=FindingLifecycleState.OPEN,
            )
            claim_data = value.get("remediation_claim")
            if isinstance(claim_data, dict):
                note = str(claim_data.get("note") or "")
                code_ref = str(claim_data.get("code_ref") or "")
                if note and code_ref:
                    claim = RemediationClaim.create(
                        finding_id=finding_id,
                        note=note,
                        code_ref=code_ref,
                        affected_version=str(
                            claim_data.get("affected_version") or "1.8.0"
                        ),
                    )
                    record = record.transition_to(
                        FindingLifecycleState.REMEDIATION_REPORTED,
                        actor="security-engineer",
                        reason="Persisted remediation claim",
                        remediation_claim=claim,
                    )
                    dispatch_dict["remediation_claim"] = claim
            resolved_records.append(record)
        dispatch_dict["lifecycle_records"] = resolved_records
        if resolved_records:
            dispatch_dict["lifecycle_record"] = resolved_records[0]

        resolved_hypotheses: list[ExploitabilityHypothesis] = []
        for observation in observations:
            if observation.get("observation_type") not in {
                "EXPLOITABILITY_HYPOTHESIS",
                "EXPLOITABLE_FINDING",
            }:
                continue
            value = self._observation_value(observation)
            finding_id = str(value.get("finding_id") or "")
            finding_type = str(value.get("finding_type") or "")
            target_endpoint = str(value.get("target_endpoint") or "")
            claimed_weakness = str(value.get("claimed_weakness") or "")
            if not all(
                (finding_id, finding_type, target_endpoint, claimed_weakness)
            ):
                continue
            try:
                impact = ImpactClass(
                    str(value.get("expected_impact") or "INTEGRITY")
                )
            except ValueError:
                impact = ImpactClass.INTEGRITY
            resolved_hypotheses.append(
                ExploitabilityHypothesis.create(
                    finding_id=finding_id,
                    finding_type=finding_type,
                    target_endpoint=target_endpoint,
                    claimed_weakness=claimed_weakness,
                    expected_impact=impact,
                    proposed_proof_class=ProofClass.READ_ONLY_PROOF,
                )
            )
        dispatch_dict["hypotheses"] = resolved_hypotheses
        if resolved_hypotheses:
            dispatch_dict["hypothesis"] = resolved_hypotheses[0]

        endpoint_entities = [
            entity
            for entity in snapshot.get("entities", [])
            if entity.get("entity_type") in ("ENDPOINT", "APPLICATION")
        ]
        if endpoint_entities:
            dispatch_dict["endpoint_entities"] = endpoint_entities

        return dispatch_dict
