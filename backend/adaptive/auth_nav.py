"""Authenticated Application Navigation & Session Contracts for BreachSignal v1.4.0.

Phase 1 establishes first-class contracts for authenticated web navigation,
session boundary enforcement, request classification, and safe header construction,
reusing the existing AuthContext foundation.

Invariants:
- Zero raw secret persistence or logging
- Strict same-origin / domain binding
- No credential leakage across redirect boundaries
- Request class classification with safe read-only defaults
- Mutation-capable requests strictly identified and gated
"""

from __future__ import annotations

import hashlib
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from backend.adaptive.auth_context import (
    AuthContext,
    AuthContextStatus,
    AuthSecurityError,
    PersonaRole,
)
from backend.adaptive.contracts import (
    AdaptiveContract,
    stable_adaptive_id,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class RequestClass(StrEnum):
    """Classification of application operations for policy gating and safety."""

    READ_ONLY = "READ_ONLY"
    SAFE_NAVIGATION = "SAFE_NAVIGATION"
    STATE_OBSERVATION = "STATE_OBSERVATION"
    MUTATION_CAPABLE = "MUTATION_CAPABLE"
    DESTRUCTIVE = "DESTRUCTIVE"
    UNKNOWN = "UNKNOWN"


class SessionState(StrEnum):
    """Lifecycle state of an authenticated navigation session."""

    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    INVALID = "INVALID"
    UNAUTHENTICATED = "UNAUTHENTICATED"


# ---------------------------------------------------------------------------
# Contracts
# ---------------------------------------------------------------------------


class SessionBoundary(AdaptiveContract):
    """Enforces target domain and origin boundaries for authenticated sessions."""

    target_domain: str
    allowed_schemes: list[str] = Field(default_factory=lambda: ["http", "https"])
    enforce_same_origin: bool = True
    allow_subdomains: bool = False

    def is_in_scope(self, url: str) -> bool:
        """Verify if a URL is strictly within this session's boundary."""
        if not url:
            return False
        parsed = urlparse(url)
        if parsed.scheme.lower() not in self.allowed_schemes:
            return False
        hostname = (parsed.hostname or "").strip().lower()
        if not hostname:
            return False

        clean_target = self.target_domain.strip().lower()
        if self.enforce_same_origin:
            if self.allow_subdomains:
                return hostname == clean_target or hostname.endswith(f".{clean_target}")
            return hostname == clean_target
        return hostname == clean_target


class NavigationRequest(AdaptiveContract):
    """Typed request for authenticated page or route navigation."""

    url: str
    method: str = "GET"
    request_class: RequestClass = RequestClass.SAFE_NAVIGATION
    headers: dict[str, str] = Field(default_factory=dict)
    target_domain: str
    allow_redirects: bool = True
    max_redirects: int = 3
    timeout_seconds: float = 10.0


class NavigationResult(AdaptiveContract):
    """Outcome of an authenticated navigation attempt."""

    url: str
    final_url: str
    status_code: int
    request_class: RequestClass
    redirect_chain: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0
    content_type: str = ""
    content_length: int = 0
    is_same_origin: bool = True
    session_valid: bool = True
    error_message: str | None = None
    response_fingerprint: str = ""


class AuthenticatedPageState(AdaptiveContract):
    """Structured representation of an application page observed under a persona."""

    url: str
    persona_id: str
    persona_role: str
    title: str = ""
    status_code: int = 200
    discovered_links: list[str] = Field(default_factory=list)
    discovered_forms: list[dict[str, Any]] = Field(default_factory=list)
    role_visible_elements: list[str] = Field(default_factory=list)
    visible_text_excerpt: str = ""
    captured_at: str = Field(default_factory=utc_now_iso)


class NavigationEvidence(AdaptiveContract):
    """Forensic summary of an authenticated navigation step for the Evidence Graph."""

    evidence_id: str
    run_id: str
    persona_id: str
    persona_role: str
    source_url: str
    destination_url: str
    method: str
    status_code: int
    request_class: RequestClass
    session_state: SessionState
    duration_ms: float
    timestamp: str = Field(default_factory=utc_now_iso)


# ---------------------------------------------------------------------------
# Navigation Context (Reuses AuthContext)
# ---------------------------------------------------------------------------


class AuthenticatedNavigationContext(BaseModel):
    """Controls and bounds authenticated navigation using an underlying AuthContext.

    Guarantees:
    - Same-origin enforcement
    - Automatic credential redaction
    - Expiration verification before request generation
    - Cross-origin leakage prevention across redirects
    """

    model_config = ConfigDict(arbitrary_types_allowed=True, frozen=True)

    auth_context: AuthContext
    boundary: SessionBoundary
    max_crawl_depth: int = 2
    max_pages_per_run: int = 20

    @classmethod
    def create(
        cls,
        auth_context: AuthContext,
        *,
        allow_subdomains: bool = False,
        max_crawl_depth: int = 2,
        max_pages_per_run: int = 20,
    ) -> AuthenticatedNavigationContext:
        boundary = SessionBoundary(
            target_domain=auth_context.target_domain,
            enforce_same_origin=True,
            allow_subdomains=allow_subdomains,
        )
        return cls(
            auth_context=auth_context,
            boundary=boundary,
            max_crawl_depth=max_crawl_depth,
            max_pages_per_run=max_pages_per_run,
        )

    @property
    def persona_id(self) -> str:
        return self.auth_context.id

    @property
    def persona_role(self) -> PersonaRole:
        return self.auth_context.persona_role

    @property
    def target_domain(self) -> str:
        return self.auth_context.target_domain

    @property
    def session_state(self) -> SessionState:
        if self.auth_context.status == AuthContextStatus.EXPIRED or self.auth_context.is_expired():
            return SessionState.EXPIRED
        if self.auth_context.status == AuthContextStatus.REVOKED:
            return SessionState.REVOKED
        if self.auth_context.status == AuthContextStatus.INVALID:
            return SessionState.INVALID
        if self.auth_context.persona_role == PersonaRole.ANONYMOUS:
            return SessionState.UNAUTHENTICATED
        return SessionState.ACTIVE

    def is_url_in_scope(self, url: str) -> bool:
        """Check if URL satisfies the navigation boundary."""
        return self.boundary.is_in_scope(url)

    def classify_request(self, method: str, url: str) -> RequestClass:
        """Classify HTTP operation into risk / safety tier."""
        clean_method = method.strip().upper()
        if clean_method in ("GET", "HEAD", "OPTIONS"):
            return RequestClass.SAFE_NAVIGATION
        if clean_method in ("POST", "PUT", "PATCH"):
            return RequestClass.MUTATION_CAPABLE
        if clean_method == "DELETE":
            return RequestClass.DESTRUCTIVE
        return RequestClass.UNKNOWN

    def build_navigation_headers(self, url: str) -> dict[str, str]:
        """Construct safe request headers for target URL.

        Raises AuthSecurityError if URL is out of scope or context is expired.
        """
        if not self.is_url_in_scope(url):
            raise AuthSecurityError(
                f"Scope violation: cannot inject credentials into out-of-scope URL: {url}"
            )
        if self.session_state == SessionState.EXPIRED:
            raise AuthSecurityError(
                f"Session expired: cannot use expired auth context for navigation to {url}"
            )
        if self.session_state in (SessionState.REVOKED, SessionState.INVALID):
            raise AuthSecurityError(
                f"Session invalid/revoked: cannot navigate with status {self.session_state}"
            )

        # Delegate to underlying AuthContext which performs safe domain check and headers
        return self.auth_context.build_request_headers(url)

    def validate_redirect(self, source_url: str, dest_url: str) -> bool:
        """Verify redirect boundary. Returns False if redirect crosses origin or leaves scope."""
        if not self.is_url_in_scope(dest_url):
            return False
        parsed_src = urlparse(source_url)
        parsed_dest = urlparse(dest_url)
        # Prevent credential injection if hostname changes
        if (parsed_src.hostname or "").lower() != (parsed_dest.hostname or "").lower():
            return False
        return True

    def build_navigation_evidence(
        self,
        run_id: str,
        result: NavigationResult,
    ) -> NavigationEvidence:
        """Construct forensic navigation evidence without secret leakage."""
        ev_id = stable_adaptive_id(
            "nav-ev",
            run_id,
            self.persona_id,
            result.request_class.value,
            result.url,
            str(result.status_code),
        )
        return NavigationEvidence(
            evidence_id=ev_id,
            run_id=run_id,
            persona_id=self.persona_id,
            persona_role=self.persona_role.value,
            source_url=result.url,
            destination_url=result.final_url,
            method="GET",
            status_code=result.status_code,
            request_class=result.request_class,
            session_state=self.session_state,
            duration_ms=result.duration_ms,
        )


def compute_response_fingerprint(body_bytes: bytes) -> str:
    """Compute stable SHA-256 fingerprint of response body for deduplication."""
    return hashlib.sha256(body_bytes).hexdigest()

