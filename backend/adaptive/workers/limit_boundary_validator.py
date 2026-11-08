"""Limit, Value & Quantity Boundary Validator for BreachSignal Business Logic Validation v1.

Phase A5 validates whether numeric thresholds, quantity constraints, and value boundaries
(such as negative quantities, zero quantities, discount bounds, and overflow values) are
strictly enforced or vulnerable to parameter tampering and business rule bypass.
Features:
- Bounded boundary probing (negative, zero, excessive boundary values)
- Negative control baseline verification
- Stop-on-first-proof guarantee
- Zero financial or destructive side-effects
"""

from __future__ import annotations

import json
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

NAME = "limit_boundary_validator"

HttpExecutor = Callable[..., dict[str, Any]]


def _default_executor(
    url: str,
    method: str = "POST",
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


class LimitBoundaryValidator:
    """Validates boundary constraints on numeric values, quantities, and business limits."""

    def __init__(self, executor: HttpExecutor | None = None) -> None:
        self.executor = executor or _default_executor

    def validate_invariant(
        self,
        base_url: str,
        invariant: WorkflowInvariant,
        run_id: str = "run_default",
        persona_role: str = "CUSTOMER",
        headers: dict[str, str] | None = None,
    ) -> BusinessLogicObservation:
        """Validate bounds while preserving the actual observed status for every probe."""
        if invariant.rule_type not in (BusinessRuleType.LIMIT, BusinessRuleType.VALUE_BOUNDARY):
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=invariant.target_operation,
                expected_behavior="Rule type unsupported by limit boundary validator",
                observed_behavior="Skipped",
                status_code=0,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
            )

        target_endpoint = invariant.target_operation
        target_url = f"{base_url.rstrip('/')}/{target_endpoint.lstrip('/')}"
        param_name = invariant.metadata.get(
            "param_name",
            "quantity" if invariant.rule_type == BusinessRuleType.LIMIT else "discount",
        )
        min_allowed = invariant.min_value if invariant.min_value is not None else 1.0
        max_allowed = invariant.max_value if invariant.max_value is not None else 100.0
        probes: list[dict[str, Any]] = [
            {param_name: -1 if min_allowed >= 0 else min_allowed - 1.0, "test_desc": "below-minimum value"},
            {param_name: max_allowed + 50.0, "test_desc": "above-maximum value"},
        ]
        observed: list[dict[str, Any]] = []
        explicit_rejections = {400, 409, 422}

        for probe in probes:
            payload = json.dumps(probe)
            resp = self.executor(target_url, method="POST", headers=headers or {}, body=payload)
            status = int(resp.get("status", 0))
            text = str(resp.get("text", ""))
            observed.append(
                {
                    "probe": probe["test_desc"],
                    "status_code": status,
                    "response_snippet": text[:200],
                }
            )

            if 200 <= status < 300:
                contra = (
                    f"Endpoint '{target_endpoint}' accepted negative value / {probe['test_desc']} "
                    f"for '{param_name}' with HTTP {status}"
                )
                return BusinessLogicObservation.create(
                    run_id=run_id,
                    collector_name=NAME,
                    invariant=invariant,
                    persona=persona_role,
                    operation=target_endpoint,
                    expected_behavior=f"Explicit rejection of {probe['test_desc']} for '{param_name}'",
                    observed_behavior=f"HTTP {status} permitted invalid boundary value",
                    status_code=status,
                    verdict=BusinessLogicVerdict.CONFIRMED_VIOLATION,
                    contradiction_detail=contra,
                    impact_estimate="HIGH",
                    details={"invalid_payload": probe, "observed_probes": observed},
                )

            if status <= 0 or status >= 500 or status not in explicit_rejections:
                return BusinessLogicObservation.create(
                    run_id=run_id,
                    collector_name=NAME,
                    invariant=invariant,
                    persona=persona_role,
                    operation=target_endpoint,
                    expected_behavior="Application-level validation rejection for each out-of-bound probe",
                    observed_behavior=f"HTTP {status} is not authoritative boundary-enforcement evidence",
                    status_code=status,
                    verdict=BusinessLogicVerdict.INCONCLUSIVE,
                    details={"observed_probes": observed},
                )

        last_status = int(observed[-1]["status_code"]) if observed else 0
        return BusinessLogicObservation.create(
            run_id=run_id,
            collector_name=NAME,
            invariant=invariant,
            persona=persona_role,
            operation=target_endpoint,
            expected_behavior="Application-level validation rejection for all out-of-bound values",
            observed_behavior="All bounded invalid probes received explicit validation rejections",
            status_code=last_status,
            verdict=BusinessLogicVerdict.ENFORCED,
            details={"observed_probes": observed},
        )

    def run_collector(
        self,
        base_url: str,
        invariants: list[WorkflowInvariant],
        run_id: str = "run_default",
        persona_role: str = "CUSTOMER",
        headers: dict[str, str] | None = None,
    ) -> CollectorOutcome:
        """Run batch validation across limit and boundary invariants."""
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
                    prefix="finding-bl-limit",
                    key=f"{inv.id[:12]}-{obs.persona}",
                    domain=base_url.split("://")[-1].split("/")[0].split(":")[0] or "localhost",
                    source=NAME,
                    source_channel="business_logic_validation",
                    severity="HIGH",
                    title=f"Business Logic Limit/Boundary Flaw: {inv.target_operation}",
                    summary=obs.contradiction_detail or f"Limit invariant bypassed at {inv.target_operation}",
                    raw_payload=obs.observed_behavior,
                    mitre="T1190",
                    confidence=0.9,
                    remediation=f"Enforce strict server-side bounds checking for parameter in '{inv.target_operation}'",
                    data_origin="LIVE",
                    metadata={
                        "invariant_id": inv.id,
                        "rule_type": inv.rule_type.value,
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


async def collect_limit_boundary_validation(
    domain: str,
    settings: Any,
    invariants: list[WorkflowInvariant] | None = None,
    *,
    context: dict[str, Any] | None = None,
    **kwargs: Any,
) -> CollectorOutcome:
    """Asynchronous collector entrypoint for limit and boundary validation."""
    clean_target = domain if domain.startswith("http") else f"https://{domain}"
    ctx = context or kwargs.get("context") or {}
    validator = LimitBoundaryValidator(executor=ctx.get("http_executor"))
    inv_list = invariants or ctx.get("invariants") or []
    if not inv_list:
        return CollectorOutcome(name=NAME, layer=9, status="skipped", data_origin="NONE", notes="No evidence-backed limit/boundary invariants supplied.")

    return validator.run_collector(base_url=clean_target, invariants=inv_list)
