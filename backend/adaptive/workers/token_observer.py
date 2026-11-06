"""Authorized Session / Token Observer and Conditional GraphQL Inspector for BreachSignal.

Performs safe, passive and bounded observation of session token hygiene,
JWT structure, cookie security, and conditional GraphQL introspection.

Strict Architectural Invariants:
- Zero brute-forcing of HMAC secrets or tokens
- Zero credential forgery or fuzzing
- Safe redaction of sensitive token payloads and secrets
- Read-only GraphQL queries (bounded introspection check only)
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urljoin, urlparse

from backend.adaptive.auth_context import AuthContext
from backend.collectors.base import CollectorOutcome
from backend.security import SafeRequestError, safe_request

logger = logging.getLogger(__name__)

NAME = "TokenObserver"

HttpClient = Callable[..., dict[str, Any]]


@dataclass(frozen=True)
class TokenObserverLimits:
    per_request_timeout: float = 5.0
    total_timeout: float = 15.0
    max_response_bytes: int = 65_536  # 64KB


@dataclass
class TokenHygieneFinding:
    rule_id: str
    category: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    title: str
    description: str
    recommendation: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class JwtAnalysisResult:
    is_jwt: bool
    algorithm: str = ""
    is_insecure_alg: bool = False
    has_expiration: bool = False
    is_expired: bool = False
    lifetime_seconds: float | None = None
    excessive_lifetime: bool = False
    claims_present: list[str] = field(default_factory=list)
    findings: list[TokenHygieneFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_jwt": self.is_jwt,
            "algorithm": self.algorithm,
            "is_insecure_alg": self.is_insecure_alg,
            "has_expiration": self.has_expiration,
            "is_expired": self.is_expired,
            "lifetime_seconds": self.lifetime_seconds,
            "excessive_lifetime": self.excessive_lifetime,
            "claims_present": self.claims_present,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class CookieHygieneResult:
    cookie_name: str
    is_secure: bool
    is_httponly: bool
    samesite: str
    findings: list[TokenHygieneFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cookie_name": self.cookie_name,
            "is_secure": self.is_secure,
            "is_httponly": self.is_httponly,
            "samesite": self.samesite,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class GraphqlInspectionResult:
    endpoint_url: str
    is_graphql: bool
    introspection_enabled: bool = False
    status_code: int = 0
    findings: list[TokenHygieneFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_url": self.endpoint_url,
            "is_graphql": self.is_graphql,
            "introspection_enabled": self.introspection_enabled,
            "status_code": self.status_code,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class TokenObserverResult:
    target: str
    jwt_results: list[JwtAnalysisResult] = field(default_factory=list)
    cookie_results: list[CookieHygieneResult] = field(default_factory=list)
    graphql_results: list[GraphqlInspectionResult] = field(default_factory=list)
    findings: list[TokenHygieneFinding] = field(default_factory=list)
    completeness: Literal["COMPLETE", "PARTIAL", "FAILED"] = "COMPLETE"
    stats: dict[str, Any] = field(default_factory=dict)

    def as_collector_outcome(self) -> CollectorOutcome:
        finding_dicts = [f.to_dict() for f in self.findings]
        status = "completed" if self.completeness != "FAILED" else "error"

        return CollectorOutcome(
            name=NAME,
            layer=3,
            status=status,
            data_origin="LIVE",
            findings=finding_dicts,
            details={
                "target": self.target,
                "jwt_results": [j.to_dict() for j in self.jwt_results],
                "cookie_results": [c.to_dict() for c in self.cookie_results],
                "graphql_results": [g.to_dict() for g in self.graphql_results],
                "findings": finding_dicts,
                "completeness": self.completeness,
                "stats": self.stats,
            },
            notes=f"TokenObserver finished with {len(self.findings)} findings.",
        )


class TokenObserver:
    """Safe token, cookie, and GraphQL inspector."""

    def __init__(
        self,
        base_url: str,
        target_domain: str,
        *,
        http_client: HttpClient | None = None,
        limits: TokenObserverLimits | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.target_domain = target_domain.strip().lower()
        self.http_client = http_client or safe_request
        self.limits = limits or TokenObserverLimits()

    @staticmethod
    def _b64_decode(data: str) -> bytes:
        padded = data + "=" * ((4 - len(data) % 4) % 4)
        return base64.urlsafe_b64decode(padded)

    def analyze_jwt_token(self, token_string: str) -> JwtAnalysisResult:
        """Inspect structure and claims of a JWT without brute force."""
        clean_token = token_string.strip()
        if clean_token.lower().startswith("bearer "):
            clean_token = clean_token[7:].strip()

        parts = clean_token.split(".")
        if len(parts) != 3:
            return JwtAnalysisResult(is_jwt=False)

        try:
            header_bytes = self._b64_decode(parts[0])
            payload_bytes = self._b64_decode(parts[1])
            header = json.loads(header_bytes.decode("utf-8", errors="ignore"))
            payload = json.loads(payload_bytes.decode("utf-8", errors="ignore"))
        except Exception:
            return JwtAnalysisResult(is_jwt=False)

        alg = str(header.get("alg", "")).upper()
        findings: list[TokenHygieneFinding] = []

        is_insecure_alg = False
        if alg in {"NONE", ""}:
            is_insecure_alg = True
            findings.append(
                TokenHygieneFinding(
                    rule_id="TOKEN_INSECURE_ALGORITHM_NONE",
                    category="TOKEN_SECURITY",
                    severity="CRITICAL",
                    title="Insecure JWT Algorithm 'none' Detected",
                    description="The JWT header specifies algorithm 'none', indicating that signature verification is bypassed.",
                    recommendation="Reject unsigned tokens and enforce strong asymmetric (RS256/ES256) or symmetric (HS256) signature verification.",
                    evidence={"alg": alg},
                )
            )

        now_ts = datetime.now(UTC).timestamp()
        exp = payload.get("exp")
        iat = payload.get("iat")

        has_expiration = exp is not None
        is_expired = False
        lifetime: float | None = None
        excessive_lifetime = False

        if has_expiration:
            try:
                exp_float = float(exp)
                if exp_float < now_ts:
                    is_expired = True
                    findings.append(
                        TokenHygieneFinding(
                            rule_id="TOKEN_EXPIRED_JWT",
                            category="TOKEN_SECURITY",
                            severity="MEDIUM",
                            title="Expired Session Token in Use",
                            description=f"The provided JWT has expired at timestamp {exp_float} (current: {now_ts:.0f}).",
                            recommendation="Implement automated token refresh and invalidate expired tokens at the gateway.",
                            evidence={"exp": exp_float, "now": now_ts},
                        )
                    )

                if iat is not None:
                    lifetime = exp_float - float(iat)
                    if lifetime > 30 * 86400:  # > 30 days
                        excessive_lifetime = True
                        findings.append(
                            TokenHygieneFinding(
                                rule_id="TOKEN_EXCESSIVE_LIFETIME",
                                category="TOKEN_SECURITY",
                                severity="LOW",
                                title="JWT Session Token Lifetime Exceeds Recommended Limit",
                                description=f"The JWT token lifetime is {lifetime / 86400:.1f} days, exceeding the 30-day recommended limit for access tokens.",
                                recommendation="Shorten access token validity to minutes or hours, and utilize revocable refresh tokens.",
                                evidence={"lifetime_days": lifetime / 86400},
                            )
                        )
            except (ValueError, TypeError):
                pass
        else:
            findings.append(
                TokenHygieneFinding(
                    rule_id="TOKEN_MISSING_EXPIRATION",
                    category="TOKEN_SECURITY",
                    severity="MEDIUM",
                    title="JWT Missing 'exp' Expiration Claim",
                    description="The token payload does not define an expiration timestamp ('exp'), allowing indefinite replay.",
                    recommendation="Enforce short-lived expiration timestamps on all issued JWTs.",
                    evidence={"claims": list(payload.keys())},
                )
            )

        claims_present = [k for k in payload.keys() if isinstance(k, str)]

        return JwtAnalysisResult(
            is_jwt=True,
            algorithm=alg,
            is_insecure_alg=is_insecure_alg,
            has_expiration=has_expiration,
            is_expired=is_expired,
            lifetime_seconds=lifetime,
            excessive_lifetime=excessive_lifetime,
            claims_present=claims_present,
            findings=findings,
        )

    def analyze_cookie_headers(self, raw_set_cookie_headers: list[str]) -> list[CookieHygieneResult]:
        """Verify session cookie transport and storage security flags."""
        results: list[CookieHygieneResult] = []
        for cookie_str in raw_set_cookie_headers:
            parts = [p.strip() for p in cookie_str.split(";")]
            if not parts:
                continue

            name_val = parts[0].split("=", 1)
            name = name_val[0].strip()
            flags = {p.lower() for p in parts[1:]}

            is_secure = "secure" in flags
            is_httponly = "httponly" in flags
            samesite = "None"
            for f in flags:
                if f.startswith("samesite="):
                    samesite = f.split("=", 1)[1].capitalize()

            findings: list[TokenHygieneFinding] = []

            # Check if cookie looks like a session identifier
            is_session = any(
                k in name.lower() for k in ("session", "sess", "token", "auth", "jwt", "id", "connect.sid")
            )

            if is_session:
                if not is_httponly:
                    findings.append(
                        TokenHygieneFinding(
                            rule_id="COOKIE_MISSING_HTTPONLY",
                            category="COOKIE_SECURITY",
                            severity="MEDIUM",
                            title=f"Session Cookie '{name}' Missing HttpOnly Flag",
                            description="The session cookie is accessible to client-side scripts, increasing risk of XSS token theft.",
                            recommendation=f"Set 'HttpOnly' flag on cookie '{name}'.",
                            evidence={"cookie": name},
                        )
                    )
                if not is_secure:
                    findings.append(
                        TokenHygieneFinding(
                            rule_id="COOKIE_MISSING_SECURE",
                            category="COOKIE_SECURITY",
                            severity="MEDIUM",
                            title=f"Session Cookie '{name}' Missing Secure Flag",
                            description="The cookie can be transmitted over unencrypted HTTP connections, exposing it to interception.",
                            recommendation=f"Set 'Secure' flag on cookie '{name}'.",
                            evidence={"cookie": name},
                        )
                    )

            results.append(
                CookieHygieneResult(
                    cookie_name=name,
                    is_secure=is_secure,
                    is_httponly=is_httponly,
                    samesite=samesite,
                    findings=findings,
                )
            )

        return results

    async def inspect_graphql_endpoint(self, endpoint_url: str) -> GraphqlInspectionResult:
        """Inspect conditional GraphQL endpoint with a bounded introspection query."""
        url = urljoin(f"{self.base_url}/", endpoint_url.lstrip("/"))
        introspection_payload = json.dumps({"query": "{ __schema { queryType { name } } }"}).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "BreachSignal-GraphQLInspector/1.0",
        }

        try:
            resp = await asyncio.to_thread(
                self.http_client,
                url,
                method="POST",
                body=introspection_payload,
                headers=headers,
                timeout=self.limits.per_request_timeout,
                max_bytes=self.limits.max_response_bytes,
            )
        except SafeRequestError as exc:
            return GraphqlInspectionResult(
                endpoint_url=url,
                is_graphql=False,
                status_code=0,
                findings=[
                    TokenHygieneFinding(
                        rule_id="GRAPHQL_PROBE_ERROR",
                        category="GRAPHQL_SECURITY",
                        severity="INFO",
                        title=f"GraphQL Introspection Check Failed on {url}",
                        description=str(exc),
                        recommendation="Verify target network accessibility.",
                    )
                ],
            )
        except Exception:
            return GraphqlInspectionResult(
                endpoint_url=url,
                is_graphql=False,
                status_code=0,
                findings=[],
            )

        status_code = int(resp.get("status") or 0)
        text_body = str(resp.get("text") or "")
        findings: list[TokenHygieneFinding] = []

        is_graphql = False
        introspection_enabled = False

        if status_code in {200, 400}:
            if "__schema" in text_body and '"data"' in text_body:
                is_graphql = True
                introspection_enabled = True
                findings.append(
                    TokenHygieneFinding(
                        rule_id="GRAPHQL_INTROSPECTION_ENABLED",
                        category="GRAPHQL_SECURITY",
                        severity="LOW",
                        title=f"GraphQL Introspection Enabled on {url}",
                        description="Introspection queries are enabled on the production GraphQL endpoint, exposing the complete API schema.",
                        recommendation="Disable GraphQL schema introspection in production environments.",
                        evidence={"endpoint": url, "status_code": status_code},
                    )
                )
            elif "graphql" in text_body.lower() or "errors" in text_body:
                is_graphql = True

        return GraphqlInspectionResult(
            endpoint_url=url,
            is_graphql=is_graphql,
            introspection_enabled=introspection_enabled,
            status_code=status_code,
            findings=findings,
        )

    async def observe_all(
        self,
        *,
        auth_contexts: list[AuthContext] | None = None,
        observed_cookies: list[str] | None = None,
        graphql_endpoints: list[str] | None = None,
    ) -> TokenObserverResult:
        """Execute all passive observations and conditional inspections."""
        start_time = time.perf_counter()
        jwt_results: list[JwtAnalysisResult] = []
        all_findings: list[TokenHygieneFinding] = []

        # 1. Analyze JWTs in registered contexts
        for ctx in auth_contexts or []:
            # Examine token from raw credential reference if present
            cred = getattr(ctx, "_credential", None)
            raw_val = cred.secret_value if cred is not None else ""
            if raw_val:
                jwt_res = self.analyze_jwt_token(raw_val)
                if jwt_res.is_jwt:
                    jwt_results.append(jwt_res)
                    all_findings.extend(jwt_res.findings)

        # 2. Analyze observed Set-Cookie headers
        cookie_results = self.analyze_cookie_headers(observed_cookies or [])
        for c in cookie_results:
            all_findings.extend(c.findings)

        # 3. Conditional GraphQL inspection
        graphql_results: list[GraphqlInspectionResult] = []
        for ep in graphql_endpoints or []:
            gql_res = await self.inspect_graphql_endpoint(ep)
            graphql_results.append(gql_res)
            all_findings.extend(gql_res.findings)

        stats = {
            "jwts_analyzed": len(jwt_results),
            "cookies_analyzed": len(cookie_results),
            "graphql_endpoints_inspected": len(graphql_results),
            "total_findings": len(all_findings),
            "duration_ms": round((time.perf_counter() - start_time) * 1000, 2),
        }

        return TokenObserverResult(
            target=self.target_domain,
            jwt_results=jwt_results,
            cookie_results=cookie_results,
            graphql_results=graphql_results,
            findings=all_findings,
            completeness="COMPLETE",
            stats=stats,
        )


async def collect_token_observation(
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
    auth_contexts = [c for c in ctx.get("auth_contexts", []) if isinstance(c, AuthContext)]
    observed_cookies = [str(c) for c in ctx.get("observed_cookies", [])]
    graphql_endpoints = [str(g) for g in ctx.get("graphql_endpoints", [])]

    observer = TokenObserver(
        base_url=base_url,
        target_domain=target_domain,
        http_client=http_client,
    )

    result = await observer.observe_all(
        auth_contexts=auth_contexts,
        observed_cookies=observed_cookies,
        graphql_endpoints=graphql_endpoints,
    )

    return result.as_collector_outcome()
