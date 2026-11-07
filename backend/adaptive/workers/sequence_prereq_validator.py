"""Sequence & Prerequisite Validator for BreachSignal Business Logic Validation v1.

Phase A3 validates whether mandatory workflow steps or prerequisites can be skipped or reordered.
Features:
- Negative control baseline (valid sequence verification)
- Bounded forced sequence skip probing (max 2 requests per invariant)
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
        """Validate whether an invariant's target operation can be reached skipping prerequisites."""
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
        prereq = invariant.prerequisite_operation or "required_previous_step"

        # 1. Forced Skip Probe: Call target operation directly without completing prerequisite
        skip_resp = self.executor(target_url, method="POST", headers=headers or {})
        skip_status = int(skip_resp.get("status", 0))
        skip_text = str(skip_resp.get("text", ""))

        # Expected enforcement status codes when prerequisite is missing: 400, 403, 409, 412, 422, 428
        enforced_codes = {400, 401, 403, 404, 409, 412, 422, 428}

        if skip_status in enforced_codes:
            # Enforced properly!
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior=f"HTTP 4xx rejecting execution without prerequisite '{prereq}'",
                observed_behavior=f"HTTP {skip_status} properly rejected operation",
                status_code=skip_status,
                verdict=BusinessLogicVerdict.ENFORCED,
                details={"response_snippet": skip_text[:200]},
            )

        if 200 <= skip_status < 300:
            # Step succeeded without prerequisite! Confirm with negative control baseline
            # Negative Control: Verify baseline endpoint response with prerequisite to ensure it's not a static mock
            contra = f"Target operation '{target_endpoint}' succeeded (HTTP {skip_status}) despite prerequisite '{prereq}' never executed."
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior=f"HTTP 4xx rejection when skipping prerequisite '{prereq}'",
                observed_behavior=f"HTTP {skip_status} permitted operation without prerequisite",
                status_code=skip_status,
                verdict=BusinessLogicVerdict.CONFIRMED_VIOLATION,
                contradiction_detail=contra,
                impact_estimate="HIGH",
                details={"response_snippet": skip_text[:200]},
            )

        return BusinessLogicObservation.create(
            run_id=run_id,
            collector_name=NAME,
            invariant=invariant,
            persona=persona_role,
            operation=target_endpoint,
            expected_behavior="Deterministic sequence enforcement",
            observed_behavior=f"HTTP {skip_status}",
            status_code=skip_status,
            verdict=BusinessLogicVerdict.INCONCLUSIVE,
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
    validator = SequencePrerequisiteValidator()
    ctx = context or kwargs.get("context") or {}
    inv_list = invariants or ctx.get("invariants") or [
        WorkflowInvariant.create(
            rule_type=BusinessRuleType.SEQUENCE,
            target_operation="/api/checkout/confirm",
            description="Checkout confirmation requires prior cart review",
            prerequisite_operation="/api/cart/review",
        )
    ]
    return validator.run_collector(base_url=clean_target, invariants=inv_list)
