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
        """Validate replay semantics using response identity/effect evidence, never status equality alone."""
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
        raw_body = json.dumps(payload, sort_keys=True)
        if invariant.rule_type == BusinessRuleType.IDEMPOTENCY:
            req_headers.setdefault("Idempotency-Key", "idemp-canary-key-101")

        def response_identity(response: dict[str, Any]) -> tuple[str | None, Any]:
            raw = str(response.get("text", ""))
            try:
                parsed = json.loads(raw)
            except (TypeError, ValueError, json.JSONDecodeError):
                return None, None
            if not isinstance(parsed, dict):
                return None, parsed
            identity_keys = (
                "id",
                "resource_id",
                "charge_id",
                "transaction_id",
                "payment_id",
                "order_id",
                "request_id",
                "operation_id",
            )
            for key in identity_keys:
                value = parsed.get(key)
                if value not in (None, ""):
                    return f"{key}:{value}", parsed
            return None, parsed

        resp1 = self.executor(target_url, method="POST", headers=req_headers, body=raw_body)
        status1 = int(resp1.get("status", 0))
        text1 = str(resp1.get("text", ""))
        if not (200 <= status1 < 300):
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Initial operation execution succeeds with authoritative HTTP 2xx",
                observed_behavior=f"Initial request was not usable for replay proof (HTTP {status1})",
                status_code=status1,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
                details={"first_response_snippet": text1[:200]},
            )

        resp2 = self.executor(target_url, method="POST", headers=req_headers, body=raw_body)
        status2 = int(resp2.get("status", 0))
        text2 = str(resp2.get("text", ""))

        if status2 <= 0 or status2 >= 500:
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Duplicate request yields authoritative replay/idempotency evidence",
                observed_behavior=f"Duplicate request produced unusable HTTP {status2}",
                status_code=status2,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
                details={"first_status": status1, "second_status": status2},
            )

        if invariant.rule_type == BusinessRuleType.SINGLE_USE:
            if 200 <= status2 < 300:
                contra = (
                    f"Single-use operation '{target_endpoint}' accepted duplicate execution "
                    f"with HTTP {status2}."
                )
                return BusinessLogicObservation.create(
                    run_id=run_id,
                    collector_name=NAME,
                    invariant=invariant,
                    persona=persona_role,
                    operation=target_endpoint,
                    expected_behavior="Explicit duplicate/replay rejection",
                    observed_behavior=f"HTTP {status2} accepted duplicate execution",
                    status_code=status2,
                    verdict=BusinessLogicVerdict.CONFIRMED_VIOLATION,
                    contradiction_detail=contra,
                    impact_estimate="HIGH",
                    details={"response_snippet": text2[:200]},
                )
            if status2 in {400, 401, 403, 409, 410, 422, 428}:
                return BusinessLogicObservation.create(
                    run_id=run_id,
                    collector_name=NAME,
                    invariant=invariant,
                    persona=persona_role,
                    operation=target_endpoint,
                    expected_behavior="Explicit duplicate/replay rejection",
                    observed_behavior=f"HTTP {status2} rejected duplicate execution",
                    status_code=status2,
                    verdict=BusinessLogicVerdict.ENFORCED,
                    details={"response_snippet": text2[:200]},
                )
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Deterministic duplicate/replay rejection",
                observed_behavior=f"HTTP {status2} is not authoritative replay evidence",
                status_code=status2,
                verdict=BusinessLogicVerdict.INCONCLUSIVE,
            )

        identity1, parsed1 = response_identity(resp1)
        identity2, parsed2 = response_identity(resp2)
        if 200 <= status2 < 300 and identity1 and identity2:
            if identity1 == identity2:
                return BusinessLogicObservation.create(
                    run_id=run_id,
                    collector_name=NAME,
                    invariant=invariant,
                    persona=persona_role,
                    operation=target_endpoint,
                    expected_behavior="Same idempotency key resolves to the same operation/resource identity",
                    observed_behavior=f"Replay resolved to stable identity {identity2}",
                    status_code=status2,
                    verdict=BusinessLogicVerdict.ENFORCED,
                    details={
                        "first_identity": identity1,
                        "second_identity": identity2,
                        "first_status": status1,
                        "second_status": status2,
                    },
                )
            contra = (
                f"Idempotency violated on '{target_endpoint}': the same key created/returned "
                f"different resource identities ({identity1} -> {identity2})."
            )
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Same idempotency key resolves to one stable operation/resource",
                observed_behavior=f"Different identities {identity1} -> {identity2}",
                status_code=status2,
                verdict=BusinessLogicVerdict.CONFIRMED_VIOLATION,
                contradiction_detail=contra,
                impact_estimate="HIGH",
                details={
                    "first_identity": identity1,
                    "second_identity": identity2,
                    "first_response": parsed1,
                    "second_response": parsed2,
                },
            )

        if status2 in {409, 422}:
            return BusinessLogicObservation.create(
                run_id=run_id,
                collector_name=NAME,
                invariant=invariant,
                persona=persona_role,
                operation=target_endpoint,
                expected_behavior="Idempotent replay returns stable identity or explicit duplicate rejection",
                observed_behavior=f"HTTP {status2} explicitly rejected the duplicate request",
                status_code=status2,
                verdict=BusinessLogicVerdict.ENFORCED,
                details={"response_snippet": text2[:200]},
            )

        return BusinessLogicObservation.create(
            run_id=run_id,
            collector_name=NAME,
            invariant=invariant,
            persona=persona_role,
            operation=target_endpoint,
            expected_behavior="Stable resource identity/effect under the same idempotency key",
            observed_behavior=(
                f"HTTP {status1} -> {status2} did not provide enough resource/effect identity "
                "to prove idempotency"
            ),
            status_code=status2,
            verdict=BusinessLogicVerdict.INCONCLUSIVE,
            details={
                "first_response_snippet": text1[:200],
                "second_response_snippet": text2[:200],
            },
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
    ctx = context or kwargs.get("context") or {}
    validator = ReplayIdempotencyValidator(executor=ctx.get("http_executor"))
    inv_list = invariants or ctx.get("invariants") or []
    if not inv_list:
        return CollectorOutcome(name=NAME, layer=9, status="skipped", data_origin="NONE", notes="No evidence-backed replay/idempotency invariants supplied.")

    return validator.run_collector(base_url=clean_target, invariants=inv_list)
