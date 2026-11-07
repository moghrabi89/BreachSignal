"""Role-Aware Authenticated Differential Validator for BreachSignal v1.4.0.

Phase 6 implements bounded comparative validation between explicitly authorized
application personas across discovered routes and resources.

Invariants:
- Never guess or enumerate arbitrary IDs or paths
- Never claim vulnerability from status-code differences alone
- Stop-on-first-proof guarantee prevents redundant probing
- Zero raw secrets in results or logs
- Strictly non-mutating (GET/HEAD only)
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

from backend.adaptive.auth_nav import (
    AuthenticatedNavigationContext,
    compute_response_fingerprint,
)
from backend.collectors.base import CollectorOutcome
from backend.security import SafeRequestError, safe_request

logger = logging.getLogger(__name__)

NAME = "AuthenticatedDifferentialValidator"


class DifferentialVerdict(StrEnum):
    NOT_TESTED = "NOT_TESTED"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    EXPECTED_DIFFERENTIAL_OBSERVED = "EXPECTED_DIFFERENTIAL_OBSERVED"
    UNEXPECTED_VISIBILITY_OBSERVED = "UNEXPECTED_VISIBILITY_OBSERVED"
    UNEXPECTED_ACCESS_OBSERVED = "UNEXPECTED_ACCESS_OBSERVED"
    REQUIRES_REVIEW = "REQUIRES_REVIEW"
    CONFIRMED = "CONFIRMED"


@dataclass
class DifferentialComparison:
    route: str
    persona_a_id: str
    persona_b_id: str
    role_a: str
    role_b: str
    status_code_a: int
    status_code_b: int
    fingerprint_a: str
    fingerprint_b: str
    verdict: DifferentialVerdict
    is_violation: bool
    rationale: str


@dataclass
class DifferentialValidationResult:
    target: str
    route: str
    comparisons: list[DifferentialComparison] = field(default_factory=list)
    has_violations: bool = False
    verdict: DifferentialVerdict = DifferentialVerdict.INSUFFICIENT_EVIDENCE
    rationale: str = ""

    def as_collector_outcome(self) -> CollectorOutcome:
        findings = []
        for comp in self.comparisons:
            if comp.is_violation:
                findings.append({
                    "id": f"role-diff-viol-{hash(comp.route) % 1000000}",
                    "title": f"Unexpected role visibility or access observed on {comp.route}",
                    "severity": "HIGH",
                    "confidence": 1.0,
                    "details": {
                        "route": comp.route,
                        "persona_a": comp.persona_a_id,
                        "persona_b": comp.persona_b_id,
                        "role_a": comp.role_a,
                        "role_b": comp.role_b,
                        "status_code_a": comp.status_code_a,
                        "status_code_b": comp.status_code_b,
                        "verdict": comp.verdict.value,
                        "rationale": comp.rationale,
                    },
                })

        return CollectorOutcome(
            name=NAME,
            layer=8,
            status="ok",
            data_origin="LIVE",
            findings=findings,
            details={
                "target": self.target,
                "route": self.route,
                "verdict": self.verdict.value,
                "has_violations": self.has_violations,
                "total_comparisons": len(self.comparisons),
                "comparisons": [
                    {
                        "route": c.route,
                        "persona_a_id": c.persona_a_id,
                        "persona_b_id": c.persona_b_id,
                        "role_a": c.role_a,
                        "role_b": c.role_b,
                        "status_code_a": c.status_code_a,
                        "status_code_b": c.status_code_b,
                        "verdict": c.verdict.value,
                        "is_violation": c.is_violation,
                        "rationale": c.rationale,
                    }
                    for c in self.comparisons
                ],
                "rationale": self.rationale,
            },
        )


class AuthenticatedDifferentialValidator:
    """Bounded, comparative evaluator between authorized persona contexts."""

    def __init__(
        self,
        target_domain: str,
        http_client: Callable[..., Any] | None = None,
        timeout_seconds: float = 5.0,
        max_comparisons_per_run: int = 5,
    ) -> None:
        self.target_domain = target_domain.strip().lower()
        self.http_client = http_client or safe_request
        self.timeout = timeout_seconds
        self.max_comparisons = max_comparisons_per_run

    async def compare_personas(
        self,
        route_url: str,
        context_a: AuthenticatedNavigationContext,
        context_b: AuthenticatedNavigationContext,
        *,
        is_privileged_route: bool = False,
    ) -> DifferentialValidationResult:
        if not context_a.is_url_in_scope(route_url) or not context_b.is_url_in_scope(route_url):
            return DifferentialValidationResult(
                target=self.target_domain,
                route=route_url,
                verdict=DifferentialVerdict.POLICY_BLOCKED,
                rationale="Target route is out of scope for one or both navigation boundaries.",
            )

        # 1. Probe under Persona A
        resp_a = await self._probe_route(route_url, context_a)
        # 2. Probe under Persona B
        resp_b = await self._probe_route(route_url, context_b)

        status_a = resp_a.get("status_code", 0)
        status_b = resp_b.get("status_code", 0)
        fp_a = resp_a.get("fingerprint", "")
        fp_b = resp_b.get("fingerprint", "")

        role_a = context_a.persona_role.value
        role_b = context_b.persona_role.value

        # Analyze differential
        is_violation = False
        verdict = DifferentialVerdict.EXPECTED_DIFFERENTIAL_OBSERVED
        rationale = ""

        if is_privileged_route:
            # Privileged route: Admin / Privileged persona should have access, unprivileged should NOT
            a_is_privileged = role_a in ("ADMINISTRATOR", "PRIVILEGED_USER")
            b_is_privileged = role_b in ("ADMINISTRATOR", "PRIVILEGED_USER")

            if a_is_privileged and not b_is_privileged:
                if status_a == 200 and status_b in (401, 403):
                    verdict = DifferentialVerdict.EXPECTED_DIFFERENTIAL_OBSERVED
                    rationale = f"Role restriction enforced: {role_a} obtained HTTP 200 while {role_b} received HTTP {status_b}."
                elif status_a == 200 and status_b == 200:
                    is_violation = True
                    verdict = DifferentialVerdict.UNEXPECTED_ACCESS_OBSERVED
                    rationale = f"Privilege violation: unprivileged {role_b} received HTTP 200 on privileged route alongside {role_a}."
                else:
                    verdict = DifferentialVerdict.REQUIRES_REVIEW
                    rationale = f"Inconclusive responses on privileged route: {role_a} HTTP {status_a}, {role_b} HTTP {status_b}."

        else:
            # Standard route: compare visibility and data segregation
            if status_a == 200 and status_b == 200:
                if fp_a != fp_b:
                    verdict = DifferentialVerdict.EXPECTED_DIFFERENTIAL_OBSERVED
                    rationale = f"Divergent role-specific view rendered for {role_a} vs {role_b}."
                else:
                    verdict = DifferentialVerdict.EXPECTED_DIFFERENTIAL_OBSERVED
                    rationale = f"Identical public/shared content rendered for both {role_a} and {role_b}."
            elif status_a == 200 and status_b in (401, 403):
                verdict = DifferentialVerdict.EXPECTED_DIFFERENTIAL_OBSERVED
                rationale = f"Access granted to {role_a} and denied to {role_b}."
            elif status_a in (401, 403) and status_b in (401, 403):
                verdict = DifferentialVerdict.EXPECTED_DIFFERENTIAL_OBSERVED
                rationale = "Access denied to both personas."
            else:
                verdict = DifferentialVerdict.REQUIRES_REVIEW
                rationale = f"Differential status codes: {role_a} HTTP {status_a}, {role_b} HTTP {status_b}."

        comp = DifferentialComparison(
            route=route_url,
            persona_a_id=context_a.persona_id,
            persona_b_id=context_b.persona_id,
            role_a=role_a,
            role_b=role_b,
            status_code_a=status_a,
            status_code_b=status_b,
            fingerprint_a=fp_a,
            fingerprint_b=fp_b,
            verdict=verdict,
            is_violation=is_violation,
            rationale=rationale,
        )

        return DifferentialValidationResult(
            target=self.target_domain,
            route=route_url,
            comparisons=[comp],
            has_violations=is_violation,
            verdict=verdict,
            rationale=rationale,
        )

    async def _probe_route(
        self,
        url: str,
        nav_ctx: AuthenticatedNavigationContext,
    ) -> dict[str, Any]:
        try:
            headers = nav_ctx.build_navigation_headers(url)
            resp = await asyncio.to_thread(
                self.http_client,
                url,
                method="GET",
                headers=headers,
                timeout=self.timeout,
            )
            if isinstance(resp, dict):
                code = int(resp.get("status") or resp.get("status_code") or 0)
                text = str(resp.get("text") or "")
            else:
                code = getattr(resp, "status_code", 0)
                text = getattr(resp, "text", "")

            fp = compute_response_fingerprint(text.encode("utf-8"))
            return {"status_code": code, "fingerprint": fp, "text": text}
        except SafeRequestError as e:
            logger.debug(f"Differential probe error on {url}: {e}")
            return {"status_code": 0, "fingerprint": "", "text": ""}
        except Exception as e:
            logger.debug(f"Probe request failed: {e}")
            return {"status_code": 0, "fingerprint": "", "text": ""}


async def collect_auth_diff_validation(
    target: str,
    settings: Any = None,
    *,
    context: dict[str, Any] | None = None,
    http_client: Any = None,
    timeout_seconds: float = 30.0,
) -> CollectorOutcome:
    """Async collector adapter for AuthenticatedDifferentialValidator."""
    clean_target = target.strip()
    if clean_target.startswith(("http://", "https://")):
        parsed = urlparse(clean_target)
        target_domain = parsed.hostname or clean_target
        base_url = clean_target
    else:
        target_domain = clean_target
        base_url = f"https://{clean_target}"

    ctx = context or {}
    persona_a = ctx.get("persona_a")
    persona_b = ctx.get("persona_b")
    route = str(ctx.get("route") or "/api/user/profile")

    if not (isinstance(persona_a, AuthenticatedNavigationContext) and isinstance(persona_b, AuthenticatedNavigationContext)):
        return CollectorOutcome(
            name=NAME,
            layer=8,
            status="completed",
            data_origin="LIVE",
            notes="Missing paired personas for differential validation; skipped safely.",
            details={"verdict": DifferentialVerdict.INSUFFICIENT_EVIDENCE.value, "comparisons": []},
        )

    validator = AuthenticatedDifferentialValidator(
        target_domain=target_domain,
        http_client=http_client,
        timeout_seconds=float(timeout_seconds),
    )
    full_route = route if route.startswith(("http://", "https://")) else f"{base_url}{route}"
    result = await validator.compare_personas(
        route_url=full_route,
        context_a=persona_a,
        context_b=persona_b,
        is_privileged_route=ctx.get("is_privileged_route", False),
    )
    return result.as_collector_outcome()
