"""Authorized BOLA / IDOR Bounded Validator for BreachSignal.

Performs safe, bounded, differential authorization validation for object-level
access across authorized test personas (AuthContext).

Strict Architectural Invariants:
- Different response != Authorization Bypass
- HTTP 200 != Unauthorized Access
- Object ID diff != BOLA
- Role diff != BFLA
- Hypothesis != Finding
- QUERY_FAILED != ABSENT
- TIMEOUT != CLEAN
- BLOCKED != SECURE
- SKIPPED != PASS
- Zero blind ID enumeration / sequential guessing
- Stop-on-proof guarantee
- Read-only default (GET / HEAD)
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

from backend.adaptive.auth_context import AuthContext
from backend.adaptive.auth_matrix import ObjectIdentity, create_object_identity
from backend.collectors.base import CollectorOutcome
from backend.security import SafeRequestError, safe_request

logger = logging.getLogger(__name__)

NAME = "BolaValidator"

HttpClient = Callable[..., dict[str, Any]]

# HTML login detection heuristics
_LOGIN_FORM_RE = re.compile(
    r"(?:login|sign[- ]?in|password|username|authenticate)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class BolaValidationLimits:
    max_comparisons: int = 5
    per_request_timeout: float = 5.0
    total_timeout: float = 15.0
    max_response_bytes: int = 65_536  # 64KB
    stop_on_conclusive_evidence: bool = True


@dataclass
class BolaRequestProbe:
    context_id: str
    role: str
    url: str
    status_code: int
    response_bytes: int
    content_type: str
    headers: dict[str, str] = field(default_factory=dict)
    body_snippet: str = ""
    contains_object_reference: bool = False
    is_error_response: bool = False
    is_auth_redirect_or_login: bool = False
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BolaComparison:
    object_identity_id: str
    resource_type: str
    owner_context_id: str
    challenger_context_id: str
    challenger_role: str
    expected_allowed: bool
    observed_allowed: bool
    owner_probe: BolaRequestProbe
    challenger_probe: BolaRequestProbe
    is_violation: bool
    verdict: Literal["ACCESS_DENIED_ENFORCED", "UNAUTHORIZED_OBJECT_ACCESS", "INCONCLUSIVE", "ERROR"]
    differential_reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "object_identity_id": self.object_identity_id,
            "resource_type": self.resource_type,
            "owner_context_id": self.owner_context_id,
            "challenger_context_id": self.challenger_context_id,
            "challenger_role": self.challenger_role,
            "expected_allowed": self.expected_allowed,
            "observed_allowed": self.observed_allowed,
            "owner_probe": self.owner_probe.to_dict(),
            "challenger_probe": self.challenger_probe.to_dict(),
            "is_violation": self.is_violation,
            "verdict": self.verdict,
            "differential_reason": self.differential_reason,
        }


@dataclass
class BolaFinding:
    rule_id: str = "BOLA_UNAUTHORIZED_OBJECT_ACCESS"
    category: str = "API_SECURITY"
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] = "HIGH"
    target_url: str = ""
    object_id: str = ""
    owner_role: str = ""
    challenger_role: str = ""
    title: str = ""
    description: str = ""
    recommendation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BolaValidationResult:
    target: str
    endpoint_url: str
    object_id: str
    comparisons: list[BolaComparison] = field(default_factory=list)
    findings: list[BolaFinding] = field(default_factory=list)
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
                "endpoint_url": self.endpoint_url,
                "object_id": self.object_id,
                "verdict": self.verdict,
                "rationale": self.rationale,
                "has_violations": has_violations,
                "total_comparisons": len(self.comparisons),
                "completeness": self.completeness,
                "comparisons": comparison_dicts,
                "findings": finding_dicts,
                "stats": self.stats,
            },
            notes=self.rationale or f"BOLA validation finished: verdict={self.verdict}",
        )


class BolaValidator:
    """Bounded, non-destructive Object-Level Authorization Validator."""

    def __init__(
        self,
        base_url: str,
        target_domain: str,
        *,
        http_client: HttpClient | None = None,
        limits: BolaValidationLimits | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.target_domain = target_domain.strip().lower()
        self.http_client = http_client or safe_request
        self.limits = limits or BolaValidationLimits()

    def _build_probe_url(self, endpoint_template: str, object_id: str) -> str:
        """Substitute object ID into endpoint template without guessing."""
        url = endpoint_template
        for placeholder in ("{id}", "{orderId}", "{userId}", "{accountId}", "{itemId}", "{documentId}"):
            if placeholder in url:
                url = url.replace(placeholder, object_id)
                break
        else:
            if not url.endswith(f"/{object_id}"):
                url = f"{url.rstrip('/')}/{object_id}"

        if not url.startswith(("http://", "https://")):
            url = urljoin(f"{self.base_url}/", url.lstrip("/"))
        return url

    async def _execute_probe(
        self,
        url: str,
        context: AuthContext,
        object_id: str,
    ) -> BolaRequestProbe:
        """Perform a single, bounded, authenticated GET probe."""
        # Build authenticated headers strictly adhering to domain boundary
        try:
            req_headers = context.build_request_headers(url)
        except Exception as exc:
            return BolaRequestProbe(
                context_id=context.id,
                role=context.persona_role.value,
                url=url,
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
                method="GET",
                headers=req_headers,
                timeout=self.limits.per_request_timeout,
                max_bytes=self.limits.max_response_bytes,
            )
        except SafeRequestError as exc:
            return BolaRequestProbe(
                context_id=context.id,
                role=context.persona_role.value,
                url=url,
                status_code=0,
                response_bytes=0,
                content_type="",
                error_message=str(exc),
            )
        except Exception as exc:
            return BolaRequestProbe(
                context_id=context.id,
                role=context.persona_role.value,
                url=url,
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
        contains_ref = object_id in text_body

        # Error / Login Heuristics
        is_error = status_code >= 400
        is_login = False
        if "text/html" in content_type and _LOGIN_FORM_RE.search(snippet):
            is_login = True
        elif status_code in {301, 302, 303, 307, 308}:
            loc = resp_headers.get("location", "")
            if any(k in loc.lower() for k in ("login", "auth", "signin")):
                is_login = True

        # Sanitize headers for observation storage (redact set-cookie, authorization)
        safe_headers: dict[str, str] = {}
        for h_k, h_v in resp_headers.items():
            if h_k in {"authorization", "set-cookie", "cookie"}:
                safe_headers[h_k] = "[REDACTED]"
            else:
                safe_headers[h_k] = h_v[:256]

        return BolaRequestProbe(
            context_id=context.id,
            role=context.persona_role.value,
            url=url,
            status_code=status_code,
            response_bytes=body_bytes_len,
            content_type=content_type,
            headers=safe_headers,
            body_snippet=snippet,
            contains_object_reference=contains_ref,
            is_error_response=is_error,
            is_auth_redirect_or_login=is_login,
        )

    def _evaluate_differential(
        self,
        object_identity: ObjectIdentity,
        owner_probe: BolaRequestProbe,
        challenger_probe: BolaRequestProbe,
    ) -> tuple[bool, Literal["ACCESS_DENIED_ENFORCED", "UNAUTHORIZED_OBJECT_ACCESS", "INCONCLUSIVE", "ERROR"], str]:
        """Apply strict invariants to evaluate authorization differential.

        Evidence Invariants:
        - Different response != Authorization Bypass
        - HTTP 200 != Unauthorized Access
        - Object ID diff != BOLA
        """
        # If either probe experienced network or client error
        if owner_probe.status_code == 0 or challenger_probe.status_code == 0:
            return (
                False,
                "ERROR",
                f"Probe execution error: owner_code={owner_probe.status_code}, challenger_code={challenger_probe.status_code}",
            )

        # Baseline owner verification: Owner must successfully access the object
        if owner_probe.status_code not in {200, 203, 206}:
            return (
                False,
                "INCONCLUSIVE",
                f"Owner baseline probe did not succeed (status {owner_probe.status_code}); cannot establish differential baseline.",
            )

        # If challenger was explicitly denied (401, 403, 404)
        if challenger_probe.status_code in {401, 403, 404}:
            return (
                False,
                "ACCESS_DENIED_ENFORCED",
                f"Access correctly denied to {challenger_probe.role} (status {challenger_probe.status_code}).",
            )

        # If challenger was redirected to login or received an HTML login page
        if challenger_probe.is_auth_redirect_or_login:
            return (
                False,
                "ACCESS_DENIED_ENFORCED",
                f"Access denied via login redirect or authentication prompt to {challenger_probe.role}.",
            )

        # If challenger received 200 OK: Check whether it is real unauthorized access or benign/error
        if challenger_probe.status_code in {200, 203, 206}:
            # Check 1: Invariant: HTTP 200 != Unauthorized Access
            # If the response contains no object data and is an empty container or error json
            body = challenger_probe.body_snippet.strip()
            if body in {"{}", "[]", "null", ""}:
                return (
                    False,
                    "INCONCLUSIVE",
                    f"Challenger received status 200 but response body is empty; no object data exposed to {challenger_probe.role}.",
                )

            # Check 2: Does challenger's response actually expose the targeted object reference?
            if challenger_probe.contains_object_reference:
                return (
                    True,
                    "UNAUTHORIZED_OBJECT_ACCESS",
                    f"Differential confirmed: {challenger_probe.role} successfully retrieved object '{object_identity.object_id}' owned by {owner_probe.role} with status 200.",
                )

            # Check 3: If owner response has object reference but challenger does NOT
            if owner_probe.contains_object_reference and not challenger_probe.contains_object_reference:
                return (
                    False,
                    "ACCESS_DENIED_ENFORCED",
                    f"Owner response contains targeted object reference while {challenger_probe.role} response does not (scoped data separation).",
                )

            # Otherwise, 200 OK returned but object reference not directly verifiable
            return (
                False,
                "INCONCLUSIVE",
                f"Challenger received status 200, but response could not be verified as containing targeted object '{object_identity.object_id}'.",
            )

        # Other status codes (500, 400, etc.)
        return (
            False,
            "INCONCLUSIVE",
            f"Challenger received non-standard status {challenger_probe.status_code}; differential inconclusive.",
        )

    async def validate_object_authorization(
        self,
        *,
        endpoint_template: str,
        object_identity: ObjectIdentity,
        owner_context: AuthContext,
        challenger_contexts: list[AuthContext],
    ) -> BolaValidationResult:
        """Run bounded differential validation for a single object identity."""
        start_time = time.perf_counter()
        target_url = self._build_probe_url(endpoint_template, object_identity.object_id)

        # Step 1: Probe as Owner to establish baseline
        owner_probe = await self._execute_probe(target_url, owner_context, object_identity.object_id)

        comparisons: list[BolaComparison] = []
        findings: list[BolaFinding] = []
        completeness: Literal["COMPLETE", "PARTIAL", "LIMIT_REACHED", "FAILED"] = "COMPLETE"

        # Step 2: Probe as Challengers (bounded by limits)
        max_challengers = min(len(challenger_contexts), self.limits.max_comparisons)
        if len(challenger_contexts) > self.limits.max_comparisons:
            completeness = "LIMIT_REACHED"

        conclusive_violation = False
        conclusive_aligned = True

        for challenger in challenger_contexts[:max_challengers]:
            # Check total timeout
            if (time.perf_counter() - start_time) > self.limits.total_timeout:
                completeness = "PARTIAL"
                break

            challenger_probe = await self._execute_probe(
                target_url, challenger, object_identity.object_id
            )

            is_violation, verdict, diff_reason = self._evaluate_differential(
                object_identity, owner_probe, challenger_probe
            )

            comparison = BolaComparison(
                object_identity_id=object_identity.id,
                resource_type=object_identity.resource_type,
                owner_context_id=owner_context.id,
                challenger_context_id=challenger.id,
                challenger_role=challenger.persona_role.value,
                expected_allowed=False,  # BOLA testing expects challenger to be denied
                observed_allowed=is_violation,
                owner_probe=owner_probe,
                challenger_probe=challenger_probe,
                is_violation=is_violation,
                verdict=verdict,
                differential_reason=diff_reason,
            )
            comparisons.append(comparison)

            if is_violation:
                conclusive_violation = True
                conclusive_aligned = False
                findings.append(
                    BolaFinding(
                        rule_id="BOLA_UNAUTHORIZED_OBJECT_ACCESS",
                        severity="HIGH",
                        target_url=target_url,
                        object_id=object_identity.object_id,
                        owner_role=owner_context.persona_role.value,
                        challenger_role=challenger.persona_role.value,
                        title=f"Potential BOLA on {object_identity.resource_type} ({object_identity.object_id})",
                        description=(
                            f"Subject with role '{challenger.persona_role.value}' successfully accessed "
                            f"{object_identity.resource_type} object '{object_identity.object_id}' "
                            f"belonging to '{owner_context.persona_role.value}'. Status 200 returned with object reference."
                        ),
                        recommendation=(
                            "Enforce strict object-level access controls validating that the authenticated "
                            "subject possesses explicit ownership or permission for the requested resource ID."
                        ),
                        evidence=comparison.to_dict(),
                    )
                )
                if self.limits.stop_on_conclusive_evidence:
                    # Stop-on-proof guarantee: cease further probes for this object
                    break
            elif verdict != "ACCESS_DENIED_ENFORCED":
                conclusive_aligned = False

        # Determine overall verdict
        if conclusive_violation:
            overall_verdict: Literal["CONFIRMED_VIOLATION", "CONFIRMED_ALIGNED", "INCONCLUSIVE", "ERROR"] = "CONFIRMED_VIOLATION"
            rationale = f"BOLA confirmed on {object_identity.object_id}: unauthorized access observed."
        elif conclusive_aligned and comparisons:
            overall_verdict = "CONFIRMED_ALIGNED"
            rationale = f"Authorization enforced on {object_identity.object_id}: all non-owner personas were denied."
        elif not comparisons:
            overall_verdict = "INCONCLUSIVE"
            rationale = "No challenger personas available for differential evaluation."
        else:
            overall_verdict = "INCONCLUSIVE"
            rationale = f"Evaluated {len(comparisons)} comparisons on {object_identity.object_id}; results inconclusive."

        stats = {
            "total_probes": 1 + len(comparisons),
            "total_comparisons": len(comparisons),
            "violations_found": len(findings),
            "duration_ms": round((time.perf_counter() - start_time) * 1000, 2),
        }

        return BolaValidationResult(
            target=self.target_domain,
            endpoint_url=target_url,
            object_id=object_identity.object_id,
            comparisons=comparisons,
            findings=findings,
            completeness=completeness,
            verdict=overall_verdict,
            rationale=rationale,
            stats=stats,
        )


async def collect_bola_validation(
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
    endpoint_template = str(ctx.get("endpoint_template") or ctx.get("endpoint_path") or "/api/resource/{id}")
    obj_dict = ctx.get("object_identity") or {}

    if isinstance(obj_dict, ObjectIdentity):
        object_identity = obj_dict
    elif isinstance(obj_dict, dict) and (obj_dict.get("object_id") or obj_dict.get("object_identifier")):
        oid = str(obj_dict.get("object_id") or obj_dict.get("object_identifier") or "1")
        rtype = str(obj_dict.get("resource_type") or "resource")
        object_identity = create_object_identity(
            target_domain=target_domain,
            resource_type=rtype,
            object_id=oid,
            owner_persona_id=obj_dict.get("owner_persona_id") or obj_dict.get("owner_context_id"),
        )
    else:
        # If no object provided, return inconclusive outcome safely without blind enumeration
        return CollectorOutcome(
            name=NAME,
            layer=3,
            status="completed",
            data_origin="LIVE",
            notes="No object identity provided for BOLA validation; skipping to prevent blind enumeration.",
            details={"verdict": "INCONCLUSIVE", "comparisons": []},
        )

    owner_ctx = ctx.get("owner_context")
    if not isinstance(owner_ctx, AuthContext):
        return CollectorOutcome(
            name=NAME,
            layer=3,
            status="completed",
            data_origin="LIVE",
            notes="Owner context required for differential baseline; validation aborted safely.",
            details={"verdict": "INCONCLUSIVE", "comparisons": []},
        )

    challenger_contexts = [c for c in ctx.get("challenger_contexts", []) if isinstance(c, AuthContext)]
    if not challenger_contexts:
        return CollectorOutcome(
            name=NAME,
            layer=3,
            status="completed",
            data_origin="LIVE",
            notes="No challenger contexts provided for differential comparison.",
            details={"verdict": "INCONCLUSIVE", "comparisons": []},
        )

    validator = BolaValidator(
        base_url=base_url,
        target_domain=target_domain,
        http_client=http_client,
    )

    result = await validator.validate_object_authorization(
        endpoint_template=endpoint_template,
        object_identity=object_identity,
        owner_context=owner_ctx,
        challenger_contexts=challenger_contexts,
    )

    return result.as_collector_outcome()
