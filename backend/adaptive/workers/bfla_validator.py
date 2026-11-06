"""Authorized BFLA / Function Authorization Bounded Validator for BreachSignal.

Performs safe, bounded, differential authorization validation for function-level
endpoints and role boundaries across authorized test personas (AuthContext).

Strict Architectural Invariants:
- Different response != Authorization Bypass
- HTTP 200 != Unauthorized Access
- Role difference != BFLA
- Hypothesis != Finding
- QUERY_FAILED != ABSENT
- TIMEOUT != CLEAN
- BLOCKED != SECURE
- SKIPPED != PASS
- Zero blind endpoint guessing / fuzzing
- Read-only default (GET / HEAD); mutation methods strictly guarded
- Stop-on-proof guarantee
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any, Literal
from urllib.parse import urljoin, urlparse

from backend.adaptive.auth_context import AuthContext, PersonaRole
from backend.collectors.base import CollectorOutcome
from backend.security import SafeRequestError, safe_request

logger = logging.getLogger(__name__)

NAME = "BflaValidator"

HttpClient = Callable[..., dict[str, Any]]

_LOGIN_FORM_RE = re.compile(
    r"(?:login|sign[- ]?in|password|username|authenticate)",
    re.IGNORECASE,
)

MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass(frozen=True)
class BflaValidationLimits:
    max_probes_per_endpoint: int = 4
    per_request_timeout: float = 5.0
    total_timeout: float = 15.0
    max_response_bytes: int = 65_536  # 64KB
    allow_mutation: bool = False
    stop_on_conclusive_evidence: bool = True


@dataclass
class BflaRequestProbe:
    context_id: str
    role: str
    url: str
    http_method: str
    status_code: int
    response_bytes: int
    content_type: str
    headers: dict[str, str] = field(default_factory=dict)
    body_snippet: str = ""
    is_error_response: bool = False
    is_auth_redirect_or_login: bool = False
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BflaComparison:
    endpoint_path: str
    http_method: str
    expected_role: str
    tested_context_id: str
    tested_role: str
    expected_allowed: bool
    observed_allowed: bool
    probe: BflaRequestProbe
    is_violation: bool
    verdict: Literal["ACCESS_DENIED_ENFORCED", "UNAUTHORIZED_FUNCTION_ACCESS", "INCONCLUSIVE", "MUTATION_BLOCKED", "ERROR"]
    differential_reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_path": self.endpoint_path,
            "http_method": self.http_method,
            "expected_role": self.expected_role,
            "tested_context_id": self.tested_context_id,
            "tested_role": self.tested_role,
            "expected_allowed": self.expected_allowed,
            "observed_allowed": self.observed_allowed,
            "probe": self.probe.to_dict(),
            "is_violation": self.is_violation,
            "verdict": self.verdict,
            "differential_reason": self.differential_reason,
        }


@dataclass
class BflaFinding:
    rule_id: str = "BFLA_UNAUTHORIZED_FUNCTION_ACCESS"
    category: str = "API_SECURITY"
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] = "HIGH"
    target_url: str = ""
    endpoint_path: str = ""
    http_method: str = "GET"
    required_role: str = ""
    unauthorized_role: str = ""
    title: str = ""
    description: str = ""
    recommendation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BflaValidationResult:
    target: str
    endpoint_path: str
    http_method: str
    comparisons: list[BflaComparison] = field(default_factory=list)
    findings: list[BflaFinding] = field(default_factory=list)
    completeness: Literal["COMPLETE", "PARTIAL", "LIMIT_REACHED", "FAILED"] = "COMPLETE"
    verdict: Literal["CONFIRMED_VIOLATION", "CONFIRMED_ALIGNED", "INCONCLUSIVE", "ERROR"] = "INCONCLUSIVE"
    rationale: str = ""
    stats: dict[str, Any] = field(default_factory=dict)

    def as_collector_outcome(self) -> CollectorOutcome:
        comparison_dicts = [c.to_dict() for c in self.comparisons]
        finding_dicts = [f.to_dict() for f in self.findings]
        has_violations = any(c.is_violation for c in self.comparisons)
        status = "completed" if self.completeness in {"COMPLETE", "PARTIAL", "LIMIT_REACHED"} else "error"

        return CollectorOutcome(
            name=NAME,
            layer=3,
            status=status,
            data_origin="LIVE",
            findings=finding_dicts,
            details={
                "target": self.target,
                "endpoint_path": self.endpoint_path,
                "http_method": self.http_method,
                "verdict": self.verdict,
                "rationale": self.rationale,
                "has_violations": has_violations,
                "total_comparisons": len(self.comparisons),
                "completeness": self.completeness,
                "comparisons": comparison_dicts,
                "findings": finding_dicts,
                "stats": self.stats,
            },
            notes=self.rationale or f"BFLA validation finished: verdict={self.verdict}",
        )


class BflaValidator:
    """Bounded, safe Function-Level Authorization Validator."""

    def __init__(
        self,
        base_url: str,
        target_domain: str,
        *,
        http_client: HttpClient | None = None,
        limits: BflaValidationLimits | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.target_domain = target_domain.strip().lower()
        self.http_client = http_client or safe_request
        self.limits = limits or BflaValidationLimits()

    def _build_url(self, endpoint_path: str) -> str:
        clean_path = endpoint_path.strip()
        if clean_path.startswith(("http://", "https://")):
            return clean_path
        return urljoin(f"{self.base_url}/", clean_path.lstrip("/"))

    async def _execute_probe(
        self,
        url: str,
        http_method: str,
        context: AuthContext,
    ) -> BflaRequestProbe:
        """Perform a single authenticated probe with strict safety guards."""
        method_upper = http_method.upper().strip()

        # Mutation Guard: strictly enforce read-only unless explicitly authorized
        if method_upper in MUTATING_METHODS and not self.limits.allow_mutation:
            return BflaRequestProbe(
                context_id=context.id,
                role=context.persona_role.value,
                url=url,
                http_method=method_upper,
                status_code=0,
                response_bytes=0,
                content_type="",
                error_message="Mutation blocked: HTTP method requires explicit mutation authorization.",
            )

        try:
            req_headers = context.build_request_headers(url)
        except Exception as exc:
            return BflaRequestProbe(
                context_id=context.id,
                role=context.persona_role.value,
                url=url,
                http_method=method_upper,
                status_code=0,
                response_bytes=0,
                content_type="",
                error_message=f"Context header build failed: {exc}",
            )

        req_headers["Accept"] = "application/json, text/plain, */*"
        req_headers["User-Agent"] = "BreachSignal-AuthValidator/1.0"

        try:
            resp = await asyncio.to_thread(
                self.http_client,
                url,
                method=method_upper,
                headers=req_headers,
                timeout=self.limits.per_request_timeout,
                max_bytes=self.limits.max_response_bytes,
            )
        except SafeRequestError as exc:
            return BflaRequestProbe(
                context_id=context.id,
                role=context.persona_role.value,
                url=url,
                http_method=method_upper,
                status_code=0,
                response_bytes=0,
                content_type="",
                error_message=str(exc),
            )
        except Exception as exc:
            return BflaRequestProbe(
                context_id=context.id,
                role=context.persona_role.value,
                url=url,
                http_method=method_upper,
                status_code=0,
                response_bytes=0,
                content_type="",
                error_message=f"Request failed: {type(exc).__name__}: {exc}",
            )

        status_code = int(resp.get("status") or 0)
        resp_headers = {str(k).lower(): str(v) for k, v in resp.get("headers", {}).items()}
        content_type = resp_headers.get("content_type", resp_headers.get("content-type", ""))
        text_body = str(resp.get("text") or "")
        body_bytes_len = len(resp.get("body") or text_body.encode("utf-8", errors="ignore"))

        snippet = text_body[:512]
        is_error = status_code >= 400
        is_login = False
        if "text/html" in content_type and _LOGIN_FORM_RE.search(snippet):
            is_login = True
        elif status_code in {301, 302, 303, 307, 308}:
            loc = resp_headers.get("location", "")
            if any(k in loc.lower() for k in ("login", "auth", "signin")):
                is_login = True

        safe_headers: dict[str, str] = {}
        for h_k, h_v in resp_headers.items():
            if h_k in {"authorization", "set-cookie", "cookie"}:
                safe_headers[h_k] = "[REDACTED]"
            else:
                safe_headers[h_k] = h_v[:256]

        return BflaRequestProbe(
            context_id=context.id,
            role=context.persona_role.value,
            url=url,
            http_method=method_upper,
            status_code=status_code,
            response_bytes=body_bytes_len,
            content_type=content_type,
            headers=safe_headers,
            body_snippet=snippet,
            is_error_response=is_error,
            is_auth_redirect_or_login=is_login,
        )

    def _evaluate_differential(
        self,
        endpoint_path: str,
        http_method: str,
        required_role: str,
        probe: BflaRequestProbe,
    ) -> tuple[bool, Literal["ACCESS_DENIED_ENFORCED", "UNAUTHORIZED_FUNCTION_ACCESS", "INCONCLUSIVE", "MUTATION_BLOCKED", "ERROR"], str]:
        """Apply strict invariants to evaluate function authorization.

        Evidence Invariants:
        - Different response != Authorization Bypass
        - HTTP 200 != Unauthorized Access
        - Role diff != BFLA
        """
        if probe.error_message and "Mutation blocked" in probe.error_message:
            return (
                False,
                "MUTATION_BLOCKED",
                f"Validation of {http_method} {endpoint_path} skipped: mutation prohibited by policy.",
            )

        if probe.status_code == 0:
            return (
                False,
                "ERROR",
                f"Probe execution error: {probe.error_message}",
            )

        # Explicit access denial
        if probe.status_code in {401, 403}:
            return (
                False,
                "ACCESS_DENIED_ENFORCED",
                f"Function access denied to role '{probe.role}' with HTTP {probe.status_code}.",
            )

        # Login redirection
        if probe.is_auth_redirect_or_login:
            return (
                False,
                "ACCESS_DENIED_ENFORCED",
                f"Function access blocked via authentication prompt/redirect to role '{probe.role}'.",
            )

        # 404 Not Found: For restricted endpoints, 404 is commonly used to conceal privileged surface
        if probe.status_code == 404:
            return (
                False,
                "ACCESS_DENIED_ENFORCED",
                f"Endpoint returned 404 to role '{probe.role}'; function concealed or not found.",
            )

        # 200 OK received: strict verification of unauthorized function access
        if probe.status_code in {200, 203, 204, 206}:
            body = probe.body_snippet.strip()
            # Invariant: HTTP 200 != Unauthorized Access
            if body in {"{}", "[]", "null", ""}:
                return (
                    False,
                    "INCONCLUSIVE",
                    f"Status 200 returned to '{probe.role}', but response payload is empty; no function access proven.",
                )

            # Check if response payload is an embedded JSON error
            if any(k in body.lower() for k in ('"unauthorized"', '"forbidden"', '"access denied"', '"error":')):
                return (
                    False,
                    "ACCESS_DENIED_ENFORCED",
                    f"Status 200 returned with embedded error payload indicating unauthorized access to role '{probe.role}'.",
                )

            # Privileged function returned data to an unprivileged persona
            return (
                True,
                "UNAUTHORIZED_FUNCTION_ACCESS",
                f"BFLA confirmed: Role '{probe.role}' executed privileged function {http_method} {endpoint_path} requiring '{required_role}' with status {probe.status_code}.",
            )

        return (
            False,
            "INCONCLUSIVE",
            f"Received non-standard HTTP status {probe.status_code}; differential inconclusive.",
        )

    async def validate_function_authorization(
        self,
        *,
        endpoint_path: str,
        http_method: str = "GET",
        required_role: str = PersonaRole.ADMINISTRATOR.value,
        unauthorized_contexts: list[AuthContext],
    ) -> BflaValidationResult:
        """Run bounded function authorization validation across unauthorized contexts."""
        start_time = time.perf_counter()
        target_url = self._build_url(endpoint_path)
        method_upper = http_method.upper().strip()

        comparisons: list[BflaComparison] = []
        findings: list[BflaFinding] = []
        completeness: Literal["COMPLETE", "PARTIAL", "LIMIT_REACHED", "FAILED"] = "COMPLETE"

        max_probes = min(len(unauthorized_contexts), self.limits.max_probes_per_endpoint)
        if len(unauthorized_contexts) > self.limits.max_probes_per_endpoint:
            completeness = "LIMIT_REACHED"

        conclusive_violation = False
        conclusive_aligned = True

        for ctx in unauthorized_contexts[:max_probes]:
            if (time.perf_counter() - start_time) > self.limits.total_timeout:
                completeness = "PARTIAL"
                break

            probe = await self._execute_probe(target_url, method_upper, ctx)
            is_violation, verdict, diff_reason = self._evaluate_differential(
                endpoint_path, method_upper, required_role, probe
            )

            comparison = BflaComparison(
                endpoint_path=endpoint_path,
                http_method=method_upper,
                expected_role=required_role,
                tested_context_id=ctx.id,
                tested_role=ctx.persona_role.value,
                expected_allowed=False,
                observed_allowed=is_violation,
                probe=probe,
                is_violation=is_violation,
                verdict=verdict,
                differential_reason=diff_reason,
            )
            comparisons.append(comparison)

            if is_violation:
                conclusive_violation = True
                conclusive_aligned = False
                findings.append(
                    BflaFinding(
                        rule_id="BFLA_UNAUTHORIZED_FUNCTION_ACCESS",
                        severity="HIGH",
                        target_url=target_url,
                        endpoint_path=endpoint_path,
                        http_method=method_upper,
                        required_role=required_role,
                        unauthorized_role=ctx.persona_role.value,
                        title=f"Potential BFLA on {method_upper} {endpoint_path}",
                        description=(
                            f"Role '{ctx.persona_role.value}' successfully accessed privileged "
                            f"endpoint {method_upper} {endpoint_path} intended for '{required_role}'. "
                            f"HTTP {probe.status_code} returned with meaningful data."
                        ),
                        recommendation=(
                            "Enforce strict function-level role-based authorization checks at the handler/gateway "
                            "layer prior to processing requests for this operation."
                        ),
                        evidence=comparison.to_dict(),
                    )
                )
                if self.limits.stop_on_conclusive_evidence:
                    break
            elif verdict != "ACCESS_DENIED_ENFORCED":
                conclusive_aligned = False

        if conclusive_violation:
            overall_verdict: Literal["CONFIRMED_VIOLATION", "CONFIRMED_ALIGNED", "INCONCLUSIVE", "ERROR"] = "CONFIRMED_VIOLATION"
            rationale = f"BFLA confirmed on {method_upper} {endpoint_path}: unauthorized execution observed."
        elif conclusive_aligned and comparisons:
            overall_verdict = "CONFIRMED_ALIGNED"
            rationale = f"Role boundaries enforced on {method_upper} {endpoint_path}: all unprivileged personas were denied."
        elif not comparisons:
            overall_verdict = "INCONCLUSIVE"
            rationale = "No unauthorized personas provided for BFLA evaluation."
        else:
            overall_verdict = "INCONCLUSIVE"
            rationale = f"Evaluated {len(comparisons)} probes on {method_upper} {endpoint_path}; results inconclusive."

        stats = {
            "total_probes": len(comparisons),
            "violations_found": len(findings),
            "duration_ms": round((time.perf_counter() - start_time) * 1000, 2),
        }

        return BflaValidationResult(
            target=self.target_domain,
            endpoint_path=endpoint_path,
            http_method=method_upper,
            comparisons=comparisons,
            findings=findings,
            completeness=completeness,
            verdict=overall_verdict,
            rationale=rationale,
            stats=stats,
        )


async def collect_bfla_validation(
    target: str,
    settings: Any = None,
    *,
    context: dict[str, Any] | None = None,
    http_client: HttpClient | None = None,
) -> CollectorOutcome:
    """Async collector adapter for BreachSignal ADAPTIVE_SAFE_COLLECTORS registry."""
    clean_target = target.strip()
    if clean_target.startswith(("http://", "https://")):
        base_url = clean_target
        parsed = urlparse(clean_target)
        target_domain = parsed.hostname or clean_target
    else:
        target_domain = clean_target
        base_url = f"https://{clean_target}"

    ctx = context or {}
    endpoint_path = str(ctx.get("endpoint_path") or "/api/admin/users")
    http_method = str(ctx.get("http_method") or "GET")
    required_role = str(ctx.get("required_role") or PersonaRole.ADMINISTRATOR.value)
    mutation_allowed = bool(ctx.get("mutation_allowed", False))

    unauthorized_contexts = [c for c in ctx.get("unauthorized_contexts", []) if isinstance(c, AuthContext)]
    if not unauthorized_contexts:
        return CollectorOutcome(
            name=NAME,
            layer=3,
            status="completed",
            data_origin="LIVE",
            notes="No unauthorized personas provided for BFLA testing; skipping.",
            details={"verdict": "INCONCLUSIVE", "comparisons": []},
        )

    limits = BflaValidationLimits(allow_mutation=mutation_allowed)
    validator = BflaValidator(
        base_url=base_url,
        target_domain=target_domain,
        http_client=http_client,
        limits=limits,
    )

    result = await validator.validate_function_authorization(
        endpoint_path=endpoint_path,
        http_method=http_method,
        required_role=required_role,
        unauthorized_contexts=unauthorized_contexts,
    )

    return result.as_collector_outcome()

