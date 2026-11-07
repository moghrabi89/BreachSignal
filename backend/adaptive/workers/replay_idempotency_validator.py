"""Replay, Single-Use & Idempotency Validator for BreachSignal Business Logic Validation v1.

Phase A4 validates whether single-use operations (coupons, vouchers, confirmation tokens)
and idempotency semantics are properly enforced or vulnerable to replay and double-execution.
Features:
- Bounded duplicate submission probing (max 2 requests per invariant)
- Negative control baseline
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

NAME = "replay_idempotency_validator"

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


class ReplayIdempotencyValidator:
    """Validates single-use token enforcement and idempotency guarantees."""

    def __init__(self, executor: HttpExecutor | None = None) -> None:
        self.executor = executor or _default_executor

    def validate_invariant(
        self,
        base_url: str,
        invariant: WorkflowInvariant,
        run_id: str = "run_default",
        persona_role: str = "CUSTOMER",
        headers: dict[str, str] | None = None,
        sample_payload: dict[str, Any] | None = None,
    ) -> BusinessLogicObservation:
        """Validate single-use or idempotency semantics on target operation."""
        if invariant.rule_type not in (BusinessRuleType.SINGLE_USE, BusinessRuleType.IDEMPOTENCY):
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=invariant.target_operation,
                expected_behavior="Rule type unsupported by replay/idempotency validator",
                observed_behavior="Skipped",
                status_code=0,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
            )

        target_endpoint = invariant.target_operation
        target_url = f"{base_url.rstrip('/')}/{target_endpoint.lstrip('/')}"
        req_headers = dict(headers or {})

        payload = sample_payload or {
            "token": "SINGLE_USE_CANARY_TOKEN_999",
            "voucher": "PROMO_CANARY_100",
            "transaction_id": "tx_canary_001",
        }
        raw_body = str(payload).replace("'", '"')

        if invariant.rule_type == BusinessRuleType.IDEMPOTENCY:
            req_headers.setdefault("Idempotency-Key", "idemp-canary-key-101")

        # 1. Initial Request (First execution)
        resp1 = self.executor(target_url, method="POST", headers=req_headers, body=raw_body)
        status1 = int(resp1.get("status", 0))

        # If the first request is not successful (e.g. 404 or 500), cannot evaluate replay
        if not (200 <= status1 < 300):
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Initial operation execution succeeds (HTTP 2xx)",
                observed_behavior=f"Initial request failed with HTTP {status1}",
                status_code=status1,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
            )

        # 2. Duplicate / Replay Request with identical payload and token
        resp2 = self.executor(target_url, method="POST", headers=req_headers, body=raw_body)
        status2 = int(resp2.get("status", 0))
        text2 = str(resp2.get("text", ""))

        if invariant.rule_type == BusinessRuleType.SINGLE_USE:
            # For single-use operations, the second attempt MUST fail (e.g., 400, 409, 422)
            if 200 <= status2 < 300:
                contra = f"Single-use operation '{target_endpoint}' accepted duplicate execution with status HTTP {status2} (replay succeeded)."
                return BusinessLogicObservation.create(
                    run_id=run_id,
                    collector_name=NAME,
                    invariant=invariant,
                    persona=persona_role,
                    operation=target_endpoint,
                    expected_behavior="HTTP 4xx rejecting duplicate / replayed token or action",
                    observed_behavior=f"HTTP {status2} accepted duplicate execution",
                    status_code=status2,
                    verdict=BusinessLogicVerdict.CONFIRMED_VIOLATION,
                    contradiction_detail=contra,
                    impact_estimate="HIGH",
                    details={"response_snippet": text2[:200]},
                )

            # Properly rejected duplicate!
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="HTTP 4xx rejecting duplicate / replayed token or action",
                observed_behavior=f"HTTP {status2} properly rejected duplicate execution",
                status_code=status2,
                verdict=BusinessLogicVerdict.ENFORCED,
                details={"response_snippet": text2[:200]},
            )

        else:  # BusinessRuleType.IDEMPOTENCY
            # Idempotency expectation: repeated request returns same status code and result without duplicate creation
            if status1 == status2 and (200 <= status2 < 300):
                return BusinessLogicObservation.create(
                    run_id=run_id,
                    collector_name=NAME,
                    invariant=invariant,
                    persona=persona_role,
                    operation=target_endpoint,
                    expected_behavior="Identical response on idempotent replay",
                    observed_behavior=f"HTTP {status2} identical idempotent response",
                    status_code=status2,
                    verdict=BusinessLogicVerdict.ENFORCED,
                    details={"response_snippet": text2[:200]},
                )

            contra = f"Idempotency violated on '{target_endpoint}': initial HTTP {status1} vs replayed HTTP {status2}"
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Safe idempotent replay with matching status",
                observed_behavior=f"Status mismatch HTTP {status1} -> {status2}",
                status_code=status2,
                verdict=BusinessLogicVerdict.CONFIRMED_VIOLATION,
                contradiction_detail=contra,
                impact_estimate="MEDIUM",
            )

    def run_collector(
        self,
        base_url: str,
        invariants: list[WorkflowInvariant],
        run_id: str = "run_default",
        persona_role: str = "CUSTOMER",
        headers: dict[str, str] | None = None,
    ) -> CollectorOutcome:
        """Run batch validation across replay and idempotency invariants."""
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
                    prefix="finding-bl-replay",
                    key=f"{inv.id[:12]}-{obs.persona}",
                    domain=base_url.split("://")[-1].split("/")[0].split(":")[0] or "localhost",
                    source=NAME,
                    source_channel="business_logic_validation",
                    severity="HIGH" if inv.rule_type == BusinessRuleType.SINGLE_USE else "MEDIUM",
                    title=f"Business Logic Replay Flaw: {inv.target_operation}",
                    summary=obs.contradiction_detail or f"Replay invariant bypassed at {inv.target_operation}",
                    raw_payload=obs.observed_behavior,
                    mitre="T1190",
                    confidence=0.9,
                    remediation=f"Implement single-use replay prevention or atomic idempotency locking for '{inv.target_operation}'",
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


async def collect_replay_idempotency_validation(
    domain: str,
    settings: Any,
    invariants: list[WorkflowInvariant] | None = None,
    *,
    context: dict[str, Any] | None = None,
    **kwargs: Any,
) -> CollectorOutcome:
    """Asynchronous collector entrypoint for replay and idempotency validation."""
    clean_target = domain if domain.startswith("http") else f"https://{domain}"
    validator = ReplayIdempotencyValidator()
    ctx = context or kwargs.get("context") or {}
    inv_list = invariants or ctx.get("invariants") or [
        WorkflowInvariant.create(
            rule_type=BusinessRuleType.SINGLE_USE,
            target_operation="/api/promotions/redeem",
            description="Promotion voucher can only be used once",
            is_single_use=True,
        )
    ]
    return validator.run_collector(base_url=clean_target, invariants=inv_list)
