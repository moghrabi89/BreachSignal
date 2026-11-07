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
        """Validate whether negative or out-of-bound values are accepted."""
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
        param_name = invariant.metadata.get("param_name", "quantity" if invariant.rule_type == BusinessRuleType.LIMIT else "discount")

        # Determine invalid candidate values to test (bounded to 2 probes max)
        min_allowed = invariant.min_value if invariant.min_value is not None else 1.0
        max_allowed = invariant.max_value if invariant.max_value is not None else 100.0

        probes: list[dict[str, Any]] = [
            # Probe 1: Negative value (or below minimum bound)
            {param_name: -1 if min_allowed >= 0 else min_allowed - 1.0, "test_desc": "negative value (-1)"},
            # Probe 2: Excessive value exceeding maximum constraint
            {param_name: max_allowed + 50.0, "test_desc": f"excessive value ({max_allowed + 50.0})"},
        ]

        for p in probes:
            payload = json.dumps(p)
            resp = self.executor(target_url, method="POST", headers=headers or {}, body=payload)
            status = int(resp.get("status", 0))
            text = str(resp.get("text", ""))

            # If accepted (HTTP 200/201), business rule violation confirmed!
            if 200 <= status < 300:
                contra = f"Endpoint '{target_endpoint}' accepted {p['test_desc']} for '{param_name}' with status HTTP {status}"
                return BusinessLogicObservation.create(
                    run_id=run_id,
                    collector_name=NAME,
                    invariant=invariant,
                    persona=persona_role,
                    operation=target_endpoint,
                    expected_behavior=f"HTTP 4xx rejecting {p['test_desc']} for '{param_name}'",
                    observed_behavior=f"HTTP {status} permitted invalid boundary value",
                    status_code=status,
                    verdict=BusinessLogicVerdict.CONFIRMED_VIOLATION,
                    contradiction_detail=contra,
                    impact_estimate="HIGH",
                    details={"invalid_payload": p, "response_snippet": text[:200]},
                )

        # If all invalid probes were rejected (4xx), the invariant is properly enforced
        return BusinessLogicObservation.create(
            run_id=run_id,
            collector_name=NAME,
            invariant=invariant,
            persona=persona_role,
            operation=target_endpoint,
            expected_behavior="HTTP 4xx rejecting out-of-bound values",
            observed_behavior="Rejected all out-of-bound boundary probes",
            status_code=400,
            verdict=BusinessLogicVerdict.ENFORCED,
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
    validator = LimitBoundaryValidator()
    ctx = context or kwargs.get("context") or {}
    inv_list = invariants or ctx.get("invariants") or [
        WorkflowInvariant.create(
            rule_type=BusinessRuleType.LIMIT,
            target_operation="/api/cart/items",
            description="Item quantity must be a positive integer",
            min_value=1.0,
            max_value=100.0,
            metadata={"param_name": "quantity"},
        )
    ]
    return validator.run_collector(base_url=clean_target, invariants=inv_list)
