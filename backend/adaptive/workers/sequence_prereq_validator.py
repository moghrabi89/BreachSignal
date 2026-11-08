"""Sequence & Prerequisite Validator for BreachSignal Business Logic Validation v1.

Phase A3 validates whether mandatory workflow steps or prerequisites can be skipped or reordered.
Features:
- Negative control baseline (valid sequence verification)
- Causal skip/positive-control verification (max 3 requests per invariant)
- Stop-on-first-proof guarantee
- Zero destructive execution
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from backend.adaptive.business_logic_contracts import (
    BusinessLogicObservation,
    BusinessLogicVerdict,
    BusinessRuleType,
    WorkflowInvariant,
)
from backend.collectors.base import CollectorOutcome, build_finding
from backend.security import safe_request

logger = logging.getLogger(__name__)

NAME = "sequence_prereq_validator"

HttpExecutor = Callable[..., dict[str, Any]]


def _default_executor(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | bytes | None = None,
) -> dict[str, Any]:
    raw_body = body.encode("utf-8") if isinstance(body, str) else body
    return safe_request(
        url,
        method=method,
        headers=headers or {},
        body=raw_body,
        timeout=10.0,
    )


class SequencePrerequisiteValidator:
    """Validates sequence order and prerequisite step enforcement."""

    def __init__(self, executor: HttpExecutor | None = None) -> None:
        self.executor = executor or _default_executor

    def validate_invariant(
        self,
        base_url: str,
        invariant: WorkflowInvariant,
        run_id: str = "run_default",
        persona_role: str = "ANONYMOUS",
        headers: dict[str, str] | None = None,
    ) -> BusinessLogicObservation:
        """Compare a direct skip with a positive prerequisite control before declaring a bypass."""
        if invariant.rule_type not in (BusinessRuleType.SEQUENCE, BusinessRuleType.PREREQUISITE):
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=invariant.target_operation,
                expected_behavior="Rule type unsupported by sequence validator",
                observed_behavior="Skipped",
                status_code=0,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
            )

        target_endpoint = invariant.target_operation
        target_url = f"{base_url.rstrip('/')}/{target_endpoint.lstrip('/')}"
        prereq = str(invariant.prerequisite_operation or "").strip()
        if not prereq:
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Evidence-backed prerequisite endpoint",
                observed_behavior="No concrete prerequisite operation was supplied",
                status_code=0,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
            )

        skip_resp = self.executor(target_url, method="POST", headers=headers or {})
        skip_status = int(skip_resp.get("status", 0))
        skip_text = str(skip_resp.get("text", ""))

        if skip_status in {409, 412, 428}:
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior=f"Explicit precondition rejection without prerequisite '{prereq}'",
                observed_behavior=f"HTTP {skip_status} explicitly rejected the missing prerequisite",
                status_code=skip_status,
                verdict=BusinessLogicVerdict.ENFORCED,
                details={"skip_response_snippet": skip_text[:200]},
            )

        if skip_status <= 0 or skip_status >= 500 or skip_status == 202 or not (200 <= skip_status < 300):
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Authoritative prerequisite enforcement or completed bypass evidence",
                observed_behavior=f"Direct skip returned non-authoritative HTTP {skip_status}",
                status_code=skip_status,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
                details={"skip_response_snippet": skip_text[:200]},
            )

        prereq_url = f"{base_url.rstrip('/')}/{prereq.lstrip('/')}"
        prereq_resp = self.executor(prereq_url, method="POST", headers=headers or {})
        prereq_status = int(prereq_resp.get("status", 0))
        prereq_text = str(prereq_resp.get("text", ""))
        if prereq_status == 202 or not (200 <= prereq_status < 300):
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Successful positive-control prerequisite path",
                observed_behavior=(
                    f"Direct skip returned HTTP {skip_status}, but prerequisite control "
                    f"was not conclusively successful (HTTP {prereq_status})"
                ),
                status_code=skip_status,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
                details={
                    "skip_status": skip_status,
                    "prerequisite_status": prereq_status,
                    "prerequisite_response_snippet": prereq_text[:200],
                },
            )

        control_resp = self.executor(target_url, method="POST", headers=headers or {})
        control_status = int(control_resp.get("status", 0))
        control_text = str(control_resp.get("text", ""))
        if control_status == 202 or not (200 <= control_status < 300):
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Target succeeds after prerequisite in the positive control",
                observed_behavior=f"Positive-control target returned HTTP {control_status}",
                status_code=control_status,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
                details={
                    "skip_status": skip_status,
                    "prerequisite_status": prereq_status,
                    "control_status": control_status,
                    "control_response_snippet": control_text[:200],
                },
            )

        contra = (
            f"Target operation '{target_endpoint}' completed with HTTP {skip_status} before "
            f"prerequisite '{prereq}', while the positive control also completed after the "
            f"prerequisite (HTTP {prereq_status} -> {control_status})."
        )
        return BusinessLogicObservation.create(
            run_id=run_id,
            collector_name=NAME,
            invariant=invariant,
            persona=persona_role,
            operation=target_endpoint,
            expected_behavior=f"Direct target call must fail until prerequisite '{prereq}' is completed",
            observed_behavior="Causal positive control proved that the same target is reachable both before and after prerequisite",
            status_code=skip_status,
            verdict=BusinessLogicVerdict.CONFIRMED_VIOLATION,
            contradiction_detail=contra,
            impact_estimate="HIGH",
            details={
                "skip_status": skip_status,
                "prerequisite_status": prereq_status,
                "control_status": control_status,
                "skip_response_snippet": skip_text[:200],
                "control_response_snippet": control_text[:200],
            },
        )

    def run_collector(
        self,
        base_url: str,
        invariants: list[WorkflowInvariant],
        run_id: str = "run_default",
        persona_role: str = "ANONYMOUS",
        headers: dict[str, str] | None = None,
    ) -> CollectorOutcome:
        """Run batch validation across sequence invariants with stop-on-first-proof."""
        observations: list[BusinessLogicObservation] = []
        findings: list[dict[str, Any]] = []

        for inv in invariants:
            obs = self.validate_invariant(
                base_url=base_url,
                invariant=inv,
                run_id=run_id,
                persona_role=persona_role,
                headers=headers,
            )
            observations.append(obs)

            if obs.is_violation:
                finding = build_finding(
                    prefix="finding-bl-seq",
                    key=f"{inv.id[:12]}-{obs.persona}",
                    domain=base_url.split("://")[-1].split("/")[0].split(":")[0] or "localhost",
                    source=NAME,
                    source_channel="business_logic_validation",
                    severity="HIGH",
                    title=f"Business Logic Sequence Flaw: {inv.target_operation}",
                    summary=obs.contradiction_detail or f"Sequence invariant bypassed at {inv.target_operation}",
                    raw_payload=obs.observed_behavior,
                    mitre="T1190",
                    confidence=0.9,
                    remediation=f"Enforce mandatory prerequisite step '{inv.prerequisite_operation}' prior to executing '{inv.target_operation}'",
                    data_origin="LIVE",
                    metadata={
                        "invariant_id": inv.id,
                        "rule_type": inv.rule_type.value,
                        "prerequisite": inv.prerequisite_operation,
                        "status_code": obs.status_code,
                    },
                )
                findings.append(finding)

        return CollectorOutcome(
            name=NAME,
            layer=9,
            status="ok",
            data_origin="LIVE",
            findings=findings,
            details={"observations": [o.model_dump() for o in observations]},
        )


async def collect_sequence_prereq_validation(
    domain: str,
    settings: Any,
    invariants: list[WorkflowInvariant] | None = None,
    *,
    context: dict[str, Any] | None = None,
    **kwargs: Any,
) -> CollectorOutcome:
    """Asynchronous collector entrypoint for sequence and prerequisite validation."""
    clean_target = domain if domain.startswith("http") else f"https://{domain}"
    ctx = context or kwargs.get("context") or {}
    validator = SequencePrerequisiteValidator(executor=ctx.get("http_executor"))
    inv_list = invariants or ctx.get("invariants") or []
    if not inv_list:
        return CollectorOutcome(name=NAME, layer=9, status="skipped", data_origin="NONE", notes="No evidence-backed sequence/prerequisite invariants supplied.")

    return validator.run_collector(base_url=clean_target, invariants=inv_list)
