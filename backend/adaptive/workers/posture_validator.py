"""Authorized Security Posture Validation Worker for BreachSignal.

Performs bounded, non-destructive, context-aware inspection of discovered web
surfaces, pages, and API endpoints:
- HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy)
- Cookie security (Secure, HttpOnly, SameSite)
- TLS enforcement and transport hygiene
- API CORS policies (wildcard credentials, permissive origin)
- Information disclosure in server / runtime banners

Strictly non-destructive: uses GET / HEAD requests only, with no mutation methods,
no exploit payloads, and bounded timeout and byte limits.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any, Literal
from urllib.parse import urlparse

from backend.adaptive.app_contracts import normalize_app_url
from backend.collectors.base import CollectorOutcome
from backend.security import SafeRequestError, safe_request

logger = logging.getLogger(__name__)

NAME = "SecurityPostureValidator"

HttpClient = Callable[..., dict[str, Any]]

# Version banners regex to detect detailed version disclosure
_DETAILED_BANNER_RE = re.compile(
    r"(?:apache|nginx|iis|openssl|php|python|express|kestrel|caddy|envoy|lighttpd)/[0-9]+(?:\.[0-9]+)+(?:-[a-z0-9.]+)?",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PostureValidationLimits:
    max_targets: int = 10
    per_request_timeout: float = 5.0
    total_timeout: float = 20.0
    max_response_bytes: int = 65_536  # 64KB


@dataclass
class PostureFinding:
    rule_id: str
    category: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    target_url: str
    title: str
    description: str
    recommendation: str
    observed_value: str = ""
    expected_value: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EndpointPostureResult:
    url: str
    method: str
    status_code: int
    content_type: str
    is_api: bool
    headers: dict[str, str] = field(default_factory=dict)
    findings: list[PostureFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "is_api": self.is_api,
            "headers": self.headers,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class PostureValidationResult:
    target: str
    total_inspected: int = 0
    findings: list[PostureFinding] = field(default_factory=list)
    endpoint_results: list[EndpointPostureResult] = field(default_factory=list)
    completeness: Literal["COMPLETE", "PARTIAL", "LIMIT_REACHED", "FAILED"] = "COMPLETE"
    stats: dict[str, Any] = field(default_factory=dict)

    def as_collector_outcome(self) -> CollectorOutcome:
        finding_dicts = [f.to_dict() for f in self.findings]
        endpoint_dicts = [e.to_dict() for e in self.endpoint_results]
        status = "ok" if self.completeness != "FAILED" else "error"
        notes = (
            f"SecurityPostureValidator inspected {self.total_inspected} endpoint(s), "
            f"producing {len(self.findings)} posture finding(s) [{self.completeness}]."
        )
        return CollectorOutcome(
            name=NAME,
            layer=3,
            status=status,
            data_origin="VALIDATION_WORKER",
            findings=finding_dicts,
            notes=notes,
            details={
                "target": self.target,
                "total_inspected": self.total_inspected,
                "completeness": self.completeness,
                "stats": self.stats,
                "findings": finding_dicts,
                "endpoint_results": endpoint_dicts,
            },
        )


class SecurityPostureValidator:
    """Safe, bounded, context-aware security posture evaluator."""

    def __init__(
        self,
        limits: PostureValidationLimits | None = None,
        http_client: HttpClient | None = None,
    ) -> None:
        self.limits = limits or PostureValidationLimits()
        self._http_client = http_client or safe_request

    def validate_target(
        self,
        target: str,
        *,
        endpoints_to_inspect: list[str] | None = None,
        is_cancelled: Callable[[], bool] | None = None,
    ) -> PostureValidationResult:
        """Inspect security posture across targeted endpoints."""
        start_time = time.monotonic()
        clean_target = target.strip().lower()

        if clean_target.startswith(("http://", "https://")):
            parsed = urlparse(clean_target)
            target_host = parsed.hostname or clean_target
            base_url = clean_target
        else:
            target_host = clean_target
            base_url = f"https://{clean_target}"

        result = PostureValidationResult(target=target_host)

        # Build candidate URL list
        raw_candidates: list[str] = []
        if endpoints_to_inspect:
            raw_candidates.extend(endpoints_to_inspect)
        else:
            raw_candidates.extend([
                f"https://{target_host}/",
                f"https://{target_host}/login",
                f"https://{target_host}/api",
                f"http://{target_host}/",  # To test HTTP -> HTTPS redirection
            ])

        # Deduplicate and normalize
        normalized_targets: list[str] = []
        seen: set[str] = set()
        for raw_url in raw_candidates:
            norm = normalize_app_url(raw_url, base_url=base_url, allowed_host=target_host)
            if norm and norm.sanitized_url not in seen:
                seen.add(norm.sanitized_url)
                normalized_targets.append(norm.sanitized_url)

        if not normalized_targets:
            normalized_targets.append(f"https://{target_host}/")

        limits_reached = False
        was_cancelled = False
        failures_count = 0

        for current_url in normalized_targets:
            if is_cancelled and is_cancelled():
                was_cancelled = True
                break

            if time.monotonic() - start_time >= self.limits.total_timeout:
                limits_reached = True
                break

            if result.total_inspected >= self.limits.max_targets:
                limits_reached = True
                break

            try:
                response = self._http_client(
                    current_url,
                    method="GET",
                    timeout=self.limits.per_request_timeout,
                    max_bytes=self.limits.max_response_bytes,
                )
                endpoint_res = self._evaluate_endpoint(current_url, response)
                result.endpoint_results.append(endpoint_res)
                result.findings.extend(endpoint_res.findings)
                result.total_inspected += 1
            except SafeRequestError as exc:
                failures_count += 1
                logger.debug("Safe request failed for %s: %s", current_url, exc)
            except Exception as exc:
                failures_count += 1
                logger.debug("Inspection error for %s: %s", current_url, exc)

        duration = round(time.monotonic() - start_time, 3)
        result.stats = {
            "duration_seconds": duration,
            "inspected_endpoints": result.total_inspected,
            "failed_requests": failures_count,
            "total_findings": len(result.findings),
            "limits_reached": limits_reached,
        }

        if was_cancelled:
            result.completeness = "PARTIAL"
        elif result.total_inspected == 0 and failures_count > 0:
            result.completeness = "FAILED"
        elif limits_reached:
            result.completeness = "LIMIT_REACHED"
        elif failures_count > 0:
            result.completeness = "PARTIAL"
        else:
            result.completeness = "COMPLETE"

        return result

    def _evaluate_endpoint(
        self,
        url: str,
        response: dict[str, Any],
    ) -> EndpointPostureResult:
        status_code = int(response.get("status", 0))
        headers = {str(k).lower(): str(v) for k, v in response.get("headers", {}).items()}
        content_type = headers.get("content-type", "").lower()
        final_url = str(response.get("url") or url)
        is_https = url.startswith("https://") or final_url.startswith("https://")
        is_api = "application/json" in content_type or "/api" in url.lower()
        is_html = "text/html" in content_type or not is_api

        endpoint_res = EndpointPostureResult(
            url=url,
            method="GET",
            status_code=status_code,
            content_type=content_type,
            is_api=is_api,
            headers=headers,
        )

        findings = endpoint_res.findings

        # 1. Transport Hygiene & HSTS
        if is_https:
            hsts = headers.get("strict-transport-security")
            if not hsts:
                findings.append(
                    PostureFinding(
                        rule_id="HSTS_MISSING",
                        category="TRANSPORT_SECURITY",
                        severity="HIGH",
                        target_url=url,
                        title="HTTP Strict Transport Security (HSTS) Missing",
                        description="The endpoint does not emit a Strict-Transport-Security header.",
                        recommendation="Configure Strict-Transport-Security with max-age=31536000 and includeSubDomains.",
                        expected_value="max-age=31536000; includeSubDomains",
                        observed_value="None",
                    )
                )
            else:
                max_age_match = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
                if max_age_match:
                    max_age = int(max_age_match.group(1))
                    if max_age < 15_552_000:  # < 180 days
                        findings.append(
                            PostureFinding(
                                rule_id="HSTS_WEAK_MAX_AGE",
                                category="TRANSPORT_SECURITY",
                                severity="MEDIUM",
                                target_url=url,
                                title="HSTS Short Max-Age",
                                description=f"HSTS max-age is set to {max_age}s, which is below the recommended 180 days.",
                                recommendation="Increase HSTS max-age to at least 31536000 (1 year).",
                                expected_value="max-age=31536000",
                                observed_value=hsts,
                            )
                        )
                if "includesubdomains" not in hsts.lower():
                    findings.append(
                        PostureFinding(
                            rule_id="HSTS_NO_SUBDOMAINS",
                            category="TRANSPORT_SECURITY",
                            severity="LOW",
                            target_url=url,
                            title="HSTS Missing includeSubDomains Directive",
                            description="HSTS header does not protect subdomains.",
                            recommendation="Add 'includeSubDomains' to the Strict-Transport-Security header.",
                            expected_value="includeSubDomains",
                            observed_value=hsts,
                        )
                    )
        elif url.startswith("http://"):
            # Plain HTTP check: should redirect to HTTPS
            if status_code not in (301, 302, 307, 308) or not final_url.startswith("https://"):
                findings.append(
                    PostureFinding(
                        rule_id="HTTP_INSECURE_PLAINTEXT",
                        category="TRANSPORT_SECURITY",
                        severity="HIGH",
                        target_url=url,
                        title="HTTP Unencrypted Communication Allowed",
                        description="The endpoint does not automatically redirect unencrypted HTTP requests to HTTPS.",
                        recommendation="Configure HTTP 301 permanent redirect to HTTPS.",
                        expected_value="HTTP 301 Redirect to HTTPS",
                        observed_value=f"Status {status_code}",
                    )
                )

        # 2. Content-Security-Policy (CSP) for HTML pages
        if is_html and status_code == 200:
            csp = headers.get("content-security-policy")
            if not csp:
                findings.append(
                    PostureFinding(
                        rule_id="CSP_MISSING",
                        category="CONTENT_SECURITY",
                        severity="HIGH",
                        target_url=url,
                        title="Content Security Policy (CSP) Missing",
                        description="HTML page does not configure a Content-Security-Policy header.",
                        recommendation="Define a restrictive Content-Security-Policy to mitigate XSS and data injection.",
                        expected_value="default-src 'self' ...",
                        observed_value="None",
                    )
                )
            else:
                csp_lower = csp.lower()
                if "'unsafe-inline'" in csp_lower:
                    findings.append(
                        PostureFinding(
                            rule_id="CSP_UNSAFE_INLINE",
                            category="CONTENT_SECURITY",
                            severity="MEDIUM",
                            target_url=url,
                            title="CSP Allows Unsafe Inline Scripts",
                            description="Content-Security-Policy specifies 'unsafe-inline', weakening XSS defense.",
                            recommendation="Replace inline scripts with cryptographic nonces or hashes.",
                            expected_value="nonce-... or hash-...",
                            observed_value=csp,
                        )
                    )
                if "'unsafe-eval'" in csp_lower:
                    findings.append(
                        PostureFinding(
                            rule_id="CSP_UNSAFE_EVAL",
                            category="CONTENT_SECURITY",
                            severity="MEDIUM",
                            target_url=url,
                            title="CSP Allows Unsafe Dynamic Execution",
                            description="Content-Security-Policy specifies 'unsafe-eval'.",
                            recommendation="Avoid eval() and dynamic code execution to remove 'unsafe-eval'.",
                            expected_value="No unsafe-eval",
                            observed_value=csp,
                        )
                    )

        # 3. Clickjacking Defense (X-Frame-Options / CSP frame-ancestors)
        if is_html and status_code == 200:
            xfo = headers.get("x-frame-options", "").upper()
            csp = headers.get("content-security-policy", "")
            has_frame_ancestors = "frame-ancestors" in csp.lower()
            if not has_frame_ancestors and xfo not in ("DENY", "SAMEORIGIN"):
                findings.append(
                    PostureFinding(
                        rule_id="CLICKJACKING_RISK",
                        category="UI_REDIRECTION",
                        severity="MEDIUM",
                        target_url=url,
                        title="Clickjacking Framing Protection Missing",
                        description="The page lacks X-Frame-Options and CSP frame-ancestors directives.",
                        recommendation="Set X-Frame-Options to DENY or SAMEORIGIN, or configure CSP frame-ancestors.",
                        expected_value="X-Frame-Options: DENY or SAMEORIGIN",
                        observed_value=xfo or "None",
                    )
                )

        # 4. Content Type Sniffing (X-Content-Type-Options)
        nosniff = headers.get("x-content-type-options", "").lower()
        if nosniff != "nosniff":
            findings.append(
                PostureFinding(
                    rule_id="MISSING_NOSNIFF",
                    category="CONTENT_INTEGRITY",
                    severity="LOW",
                    target_url=url,
                    title="MIME-Sniffing Protection (X-Content-Type-Options) Missing",
                    description="The server does not prevent browsers from MIME-sniffing the response content.",
                    recommendation="Set X-Content-Type-Options: nosniff on all responses.",
                    expected_value="nosniff",
                    observed_value=nosniff or "None",
                )
            )

        # 5. Referrer Policy
        if is_html and status_code == 200:
            referrer = headers.get("referrer-policy", "").lower()
            if not referrer or referrer in ("unsafe-url", "no-referrer-when-downgrade"):
                findings.append(
                    PostureFinding(
                        rule_id="WEAK_REFERRER_POLICY",
                        category="INFORMATION_DISCLOSURE",
                        severity="LOW",
                        target_url=url,
                        title="Permissive Referrer-Policy",
                        description="Referrer-Policy header is absent or configured with permissive settings.",
                        recommendation="Set Referrer-Policy to 'strict-origin-when-cross-origin' or 'no-referrer'.",
                        expected_value="strict-origin-when-cross-origin",
                        observed_value=referrer or "None",
                    )
                )

        # 6. Permissions Policy
        if is_html and status_code == 200:
            perm_policy = headers.get("permissions-policy") or headers.get("feature-policy")
            if not perm_policy:
                findings.append(
                    PostureFinding(
                        rule_id="PERMISSIONS_POLICY_MISSING",
                        category="BROWSER_HARDENING",
                        severity="LOW",
                        target_url=url,
                        title="Permissions-Policy Header Missing",
                        description="Browser hardware feature access is not explicitly restricted via Permissions-Policy.",
                        recommendation="Configure Permissions-Policy to disable unnecessary APIs (camera, geolocation, etc.).",
                        expected_value="camera=(), microphone=(), geolocation=()",
                        observed_value="None",
                    )
                )

        # 7. Cookie Security
        set_cookie = headers.get("set-cookie", "")
        if set_cookie:
            cookies = [c.strip() for c in set_cookie.split("\n") if c.strip()]
            for cookie in cookies:
                cookie_lower = cookie.lower()
                c_name = cookie.split("=", 1)[0].strip() if "=" in cookie else "cookie"
                if is_https and "; secure" not in cookie_lower and not cookie_lower.endswith("; secure") and "secure" not in cookie_lower:
                    findings.append(
                        PostureFinding(
                            rule_id="COOKIE_MISSING_SECURE",
                            category="SESSION_MANAGEMENT",
                            severity="HIGH",
                            target_url=url,
                            title=f"Cookie '{c_name}' Missing Secure Flag",
                            description="Cookie sent over HTTPS without the Secure attribute.",
                            recommendation="Add '; Secure' attribute to all cookies delivered over TLS.",
                            expected_value="Secure",
                            observed_value=cookie,
                        )
                    )
                if "; httponly" not in cookie_lower and not cookie_lower.endswith("; httponly") and "httponly" not in cookie_lower:
                    # Ignore known public tracking cookies (e.g. google analytics, etc.)
                    if not any(token in c_name.lower() for token in ("_ga", "_gid", "theme", "lang")):
                        findings.append(
                            PostureFinding(
                                rule_id="COOKIE_MISSING_HTTPONLY",
                                category="SESSION_MANAGEMENT",
                                severity="MEDIUM",
                                target_url=url,
                                title=f"Cookie '{c_name}' Missing HttpOnly Flag",
                                description="Cookie accessible to client-side scripts, increasing XSS session hijacking risk.",
                                recommendation="Add '; HttpOnly' attribute to prevent JavaScript access.",
                                expected_value="HttpOnly",
                                observed_value=cookie,
                            )
                        )
                if "samesite=" not in cookie_lower:
                    findings.append(
                        PostureFinding(
                            rule_id="COOKIE_MISSING_SAMESITE",
                            category="SESSION_MANAGEMENT",
                            severity="MEDIUM",
                            target_url=url,
                            title=f"Cookie '{c_name}' Missing SameSite Attribute",
                            description="Cookie lacks explicit SameSite attribute, exposing it to cross-site request forgery.",
                            recommendation="Set '; SameSite=Lax' or '; SameSite=Strict'.",
                            expected_value="SameSite=Lax",
                            observed_value=cookie,
                        )
                    )

        # 8. CORS Configuration for APIs
        acao = headers.get("access-control-allow-origin")
        acac = headers.get("access-control-allow-credentials", "").lower()
        if acao:
            if acao == "*" and acac == "true":
                findings.append(
                    PostureFinding(
                        rule_id="CORS_WILDCARD_CREDENTIALS",
                        category="CROSS_ORIGIN_SECURITY",
                        severity="CRITICAL",
                        target_url=url,
                        title="Dangerous Insecure CORS Configuration",
                        description="Wildcard origin '*' configured alongside Access-Control-Allow-Credentials: true.",
                        recommendation="Specify explicit authorized origins when credentials are supported.",
                        expected_value="Specific trusted origin",
                        observed_value=f"Origin: {acao}, Credentials: {acac}",
                    )
                )
            elif acao == "*" and is_api:
                findings.append(
                    PostureFinding(
                        rule_id="CORS_PERMISSIVE_WILDCARD",
                        category="CROSS_ORIGIN_SECURITY",
                        severity="LOW",
                        target_url=url,
                        title="Permissive CORS Wildcard Origin on API",
                        description="API endpoint allows cross-origin requests from any origin via wildcard '*'.",
                        recommendation="Review whether unauthenticated global access is intended for this API endpoint.",
                        expected_value="Explicit origin whitelist or intentional public API",
                        observed_value=acao,
                    )
                )

        # 9. Server Banner & Technology Disclosure
        server_banner = headers.get("server") or headers.get("x-powered-by") or ""
        if server_banner and _DETAILED_BANNER_RE.search(server_banner):
            findings.append(
                PostureFinding(
                    rule_id="SERVER_BANNER_DISCLOSURE",
                    category="INFORMATION_DISCLOSURE",
                    severity="LOW",
                    target_url=url,
                    title="Detailed Server Version Disclosure",
                    description=f"Server exposes granular runtime software version: '{server_banner}'.",
                    recommendation="Configure server tokens to suppress version numbers (e.g. 'ServerTokens Prod').",
                    expected_value="Generic banner or None",
                    observed_value=server_banner,
                )
            )

        return endpoint_res


async def collect_posture_validation(
    domain: str,
    settings: Any = None,
    *,
    timeout_seconds: float = 20.0,
    http_client: HttpClient | None = None,
) -> CollectorOutcome:
    """Async collector entry point for Adaptive Intelligence execution."""
    limits = PostureValidationLimits(total_timeout=float(timeout_seconds))
    validator = SecurityPostureValidator(limits=limits, http_client=http_client)
    res = await asyncio.to_thread(validator.validate_target, domain)
    return res.as_collector_outcome()
