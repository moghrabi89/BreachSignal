"""Authenticated Execution Contexts for BreachSignal API & Authorization Validation v1.

Phase 1 provides a first-class, strictly typed representation of controlled application
identities (Personas) used during authorized security assessments.

Design & Safety Rules:
-----------------------
- Zero Plaintext Secret Persistence: Secrets are never stored in SQLite, never emitted
  into the Evidence Graph, and never written to logs or traces.
- All credential references are held in-memory only and redacted during serialization.
- Request headers are built safely with strict target-origin boundary validation
  to prevent credential leakage to untrusted hosts.
- Target application personas are completely decoupled from BreachSignal platform admin identities.
- Non-acquisition: Credentials are never harvested or acquired automatically; they must
  be explicitly supplied for authorized testing.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_serializer, model_validator

from backend.adaptive.contracts import (
    AdaptiveContract,
    Entity,
    EvidenceLink,
    Observation,
    stable_adaptive_id,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class AuthContextType(StrEnum):
    ANONYMOUS = "ANONYMOUS"
    SESSION_COOKIE = "SESSION_COOKIE"
    API_KEY = "API_KEY"
    BEARER_TOKEN = "BEARER_TOKEN"
    TEST_ACCOUNT = "TEST_ACCOUNT"


class AuthContextStatus(StrEnum):
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    INVALID = "INVALID"


class PersonaRole(StrEnum):
    ANONYMOUS = "ANONYMOUS"
    STANDARD_USER = "STANDARD_USER"
    PRIVILEGED_USER = "PRIVILEGED_USER"
    ADMINISTRATOR = "ADMINISTRATOR"
    CUSTOM = "CUSTOM"


class AuthSecurityError(RuntimeError):
    """Raised when an operation would violate credential security or boundaries."""


# ---------------------------------------------------------------------------
# In-Memory Credential Reference (Non-Serialized Secret Container)
# ---------------------------------------------------------------------------


class AuthCredentialReference(BaseModel):
    """Secure in-memory reference to an authorized credential.

    Plaintext values are strictly excluded from default serialization, __str__, and __repr__.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    credential_type: AuthContextType
    header_name: str = "Authorization"
    cookie_name: str = ""
    # Plaintext secret stored in private field or handled with masked serialization
    secret_value: str = Field(..., repr=False)
    fingerprint: str = Field(default="", repr=True)
    preview: str = Field(default="[REDACTED]", repr=True)

    @model_validator(mode="before")
    @classmethod
    def _compute_fingerprint_and_preview(cls, data: Any) -> Any:
        if isinstance(data, dict):
            raw_secret = str(data.get("secret_value") or "")
            if raw_secret:
                # Deterministic SHA-256 fingerprint for identity/comparison without disclosure
                hashed = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
                data["fingerprint"] = f"sha256:{hashed[:16]}"

                ctype = data.get("credential_type")
                if ctype == AuthContextType.ANONYMOUS:
                    data["preview"] = "ANONYMOUS"
                elif len(raw_secret) > 10:
                    data["preview"] = f"{raw_secret[:3]}...{raw_secret[-3:]}"
                else:
                    data["preview"] = "[REDACTED]"
            else:
                data["fingerprint"] = "none"
                data["preview"] = "ANONYMOUS"
        return data

    @field_serializer("secret_value")
    def _serialize_secret(self, value: str) -> str:
        # Never output plaintext in model_dump or JSON serialization
        return "[REDACTED]"

    def __str__(self) -> str:
        return f"AuthCredentialReference(type={self.credential_type}, fingerprint={self.fingerprint})"

    def __repr__(self) -> str:
        return self.__str__()

    def get_raw_secret_for_request(self) -> str:
        """Internal execution helper: extract plaintext credential exclusively for HTTP request building."""
        return self.secret_value

    def matches_fingerprint(self, other_fingerprint: str) -> bool:
        """Constant-time comparison of credential fingerprints."""
        return hmac.compare_digest(self.fingerprint, other_fingerprint)


# ---------------------------------------------------------------------------
# Authenticated Execution Context Contract
# ---------------------------------------------------------------------------


class AuthContext(AdaptiveContract):
    """First-class representation of an authorized test persona / execution identity."""

    id: str
    name: str = Field(..., min_length=1, max_length=120)
    context_type: AuthContextType
    persona_role: PersonaRole = PersonaRole.STANDARD_USER
    role_hint: str = Field(default="standard", max_length=80)
    target_domain: str = Field(..., min_length=1, max_length=255)
    status: AuthContextStatus = AuthContextStatus.ACTIVE
    expires_at: str | None = None
    credential_fingerprint: str = "none"
    credential_preview: str = "[REDACTED]"
    header_name: str = "Authorization"
    cookie_name: str = ""
    provenance: dict[str, Any] = Field(default_factory=dict)
    attributes: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)

    # In-memory ephemeral credential reference; ignored by SQLite persistence
    _credential: AuthCredentialReference | None = None

    def is_expired(self) -> bool:
        """Check whether this context has passed its expiration timestamp."""
        if not self.expires_at:
            return False
        try:
            exp = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
            return datetime.now(UTC) >= exp
        except Exception:
            return False

    def is_usable(self) -> bool:
        """Check whether context is active and not expired."""
        if self.status != AuthContextStatus.ACTIVE:
            return False
        if self.is_expired():
            return False
        return True

    def attach_credential(self, credential: AuthCredentialReference) -> None:
        """Attach an ephemeral in-memory credential to this context."""
        if credential.credential_type != self.context_type:
            raise AuthSecurityError(
                f"Credential type mismatch: {credential.credential_type} != {self.context_type}"
            )
        self._credential = credential
        object.__setattr__(self, "credential_fingerprint", credential.fingerprint)
        object.__setattr__(self, "credential_preview", credential.preview)
        object.__setattr__(self, "header_name", credential.header_name)
        object.__setattr__(self, "cookie_name", credential.cookie_name)

    def build_request_headers(self, target_url: str | None = None) -> dict[str, str]:
        """Construct safe HTTP request headers for active validation.

        Enforces strict domain-boundary matching to prevent sending credentials
        to unauthorized or third-party hosts.
        """
        if not self.is_usable():
            raise AuthSecurityError(
                f"Cannot build request headers: AuthContext '{self.name}' status is {self.status}"
                + (" (EXPIRED)" if self.is_expired() else "")
            )

        if target_url:
            parsed = urlparse(target_url.strip())
            host = (parsed.hostname or "").lower()
            allowed = self.target_domain.lower()
            if not host:
                raise AuthSecurityError("Invalid target URL: missing hostname")
            if host != allowed and not host.endswith("." + allowed):
                raise AuthSecurityError(
                    f"Target host '{host}' does not match context target_domain '{allowed}'. "
                    "Request aborted to prevent credential leakage."
                )

        if self.context_type == AuthContextType.ANONYMOUS:
            return {}

        if self._credential is None:
            raise AuthSecurityError(
                f"AuthContext '{self.name}' has no active in-memory credential attached."
            )

        raw_secret = self._credential.get_raw_secret_for_request()

        if self.context_type == AuthContextType.BEARER_TOKEN:
            prefix = "Bearer " if not raw_secret.lower().startswith("bearer ") else ""
            return {self.header_name: f"{prefix}{raw_secret}"}

        if self.context_type == AuthContextType.API_KEY:
            return {self.header_name: raw_secret}

        if self.context_type == AuthContextType.SESSION_COOKIE:
            cookie_key = self.cookie_name or "session"
            return {"Cookie": f"{cookie_key}={raw_secret}"}

        if self.context_type == AuthContextType.TEST_ACCOUNT:
            # Basic auth or configured header token
            return {self.header_name: raw_secret}

        return {}

    def to_redacted_dict(self) -> dict[str, Any]:
        """Return safe dictionary representation with zero credentials."""
        dump = self.model_dump()
        dump["is_expired"] = self.is_expired()
        dump["is_usable"] = self.is_usable()
        return dump

    @classmethod
    def from_persisted_dict(cls, data: dict[str, Any]) -> AuthContext:
        """Reconstruct an AuthContext from stored dictionary, ignoring transient computed keys."""
        clean = dict(data)
        clean.pop("is_expired", None)
        clean.pop("is_usable", None)
        return cls(**clean)


# ---------------------------------------------------------------------------
# Structured Observation Payload Contract
# ---------------------------------------------------------------------------


class AuthContextObservedPayload(AdaptiveContract):
    """Payload stored in Evidence Graph observations representing a registered persona."""

    context_id: str
    name: str
    context_type: str
    persona_role: str
    role_hint: str
    target_domain: str
    credential_fingerprint: str
    credential_preview: str
    header_name: str
    cookie_name: str
    status: str
    expires_at: str | None = None
    is_expired: bool = False
    source: str = "MANUAL"
    timestamp: str = Field(default_factory=utc_now_iso)


# ---------------------------------------------------------------------------
# Factory Functions & Evidence Graph Helpers
# ---------------------------------------------------------------------------


def make_auth_context_id(target_domain: str, name: str, context_type: str) -> str:
    """Generate deterministic namespaced ID for an authenticated context."""
    return stable_adaptive_id(
        "auth-ctx",
        target_domain.strip().lower(),
        context_type.strip().upper(),
        name.strip().lower(),
    )


def create_anonymous_context(target_domain: str, name: str = "Anonymous Persona") -> AuthContext:
    """Create a baseline anonymous execution context."""
    clean_domain = target_domain.strip().lower()
    ctx_id = make_auth_context_id(clean_domain, name, AuthContextType.ANONYMOUS.value)
    ctx = AuthContext(
        id=ctx_id,
        name=name,
        context_type=AuthContextType.ANONYMOUS,
        persona_role=PersonaRole.ANONYMOUS,
        role_hint="anonymous",
        target_domain=clean_domain,
        credential_fingerprint="none",
        credential_preview="ANONYMOUS",
        provenance={"system": "AuthContextFactory", "created_at": utc_now_iso()},
    )
    cred = AuthCredentialReference(
        credential_type=AuthContextType.ANONYMOUS,
        secret_value="",
    )
    ctx.attach_credential(cred)
    return ctx


def create_bearer_context(
    name: str,
    token: str,
    target_domain: str,
    *,
    role_hint: str = "standard",
    persona_role: PersonaRole = PersonaRole.STANDARD_USER,
    header_name: str = "Authorization",
    expires_at: str | None = None,
    source: str = "MANUAL",
) -> AuthContext:
    """Create an authenticated context using a Bearer token."""
    clean_domain = target_domain.strip().lower()
    clean_token = token.strip()
    if not clean_token:
        raise AuthSecurityError("Bearer token cannot be empty")

    ctx_id = make_auth_context_id(clean_domain, name, AuthContextType.BEARER_TOKEN.value)
    cred = AuthCredentialReference(
        credential_type=AuthContextType.BEARER_TOKEN,
        header_name=header_name,
        secret_value=clean_token,
    )
    ctx = AuthContext(
        id=ctx_id,
        name=name,
        context_type=AuthContextType.BEARER_TOKEN,
        persona_role=persona_role,
        role_hint=role_hint,
        target_domain=clean_domain,
        header_name=header_name,
        expires_at=expires_at,
        credential_fingerprint=cred.fingerprint,
        credential_preview=cred.preview,
        provenance={"system": "AuthContextFactory", "source": source, "created_at": utc_now_iso()},
    )
    ctx.attach_credential(cred)
    return ctx


def create_api_key_context(
    name: str,
    api_key: str,
    target_domain: str,
    *,
    header_name: str = "X-API-Key",
    role_hint: str = "standard",
    persona_role: PersonaRole = PersonaRole.STANDARD_USER,
    expires_at: str | None = None,
    source: str = "MANUAL",
) -> AuthContext:
    """Create an authenticated context using an API key."""
    clean_domain = target_domain.strip().lower()
    clean_key = api_key.strip()
    if not clean_key:
        raise AuthSecurityError("API key cannot be empty")

    ctx_id = make_auth_context_id(clean_domain, name, AuthContextType.API_KEY.value)
    cred = AuthCredentialReference(
        credential_type=AuthContextType.API_KEY,
        header_name=header_name,
        secret_value=clean_key,
    )
    ctx = AuthContext(
        id=ctx_id,
        name=name,
        context_type=AuthContextType.API_KEY,
        persona_role=persona_role,
        role_hint=role_hint,
        target_domain=clean_domain,
        header_name=header_name,
        expires_at=expires_at,
        credential_fingerprint=cred.fingerprint,
        credential_preview=cred.preview,
        provenance={"system": "AuthContextFactory", "source": source, "created_at": utc_now_iso()},
    )
    ctx.attach_credential(cred)
    return ctx


def create_cookie_context(
    name: str,
    cookie_value: str,
    target_domain: str,
    *,
    cookie_name: str = "session",
    role_hint: str = "standard",
    persona_role: PersonaRole = PersonaRole.STANDARD_USER,
    expires_at: str | None = None,
    source: str = "MANUAL",
) -> AuthContext:
    """Create an authenticated context using a session cookie."""
    clean_domain = target_domain.strip().lower()
    clean_cookie = cookie_value.strip()
    if not clean_cookie:
        raise AuthSecurityError("Cookie value cannot be empty")

    ctx_id = make_auth_context_id(clean_domain, name, AuthContextType.SESSION_COOKIE.value)
    cred = AuthCredentialReference(
        credential_type=AuthContextType.SESSION_COOKIE,
        cookie_name=cookie_name,
        secret_value=clean_cookie,
    )
    ctx = AuthContext(
        id=ctx_id,
        name=name,
        context_type=AuthContextType.SESSION_COOKIE,
        persona_role=persona_role,
        role_hint=role_hint,
        target_domain=clean_domain,
        cookie_name=cookie_name,
        expires_at=expires_at,
        credential_fingerprint=cred.fingerprint,
        credential_preview=cred.preview,
        provenance={"system": "AuthContextFactory", "source": source, "created_at": utc_now_iso()},
    )
    ctx.attach_credential(cred)
    return ctx


# ---------------------------------------------------------------------------
# Evidence Graph Builders
# ---------------------------------------------------------------------------


def build_auth_context_entity(run_id: str, context: AuthContext) -> Entity:
    """Build an Evidence Graph Entity representing an authenticated test persona."""
    return Entity(
        id=stable_adaptive_id("auth-entity", run_id, context.id),
        run_id=run_id,
        target=context.target_domain,
        entity_type="AUTH_CONTEXT",
        natural_key=f"{context.context_type}:{context.name}",
        label=f"Persona [{context.name}] ({context.role_hint})",
        attributes={
            "context_id": context.id,
            "context_type": context.context_type.value,
            "persona_role": context.persona_role.value,
            "role_hint": context.role_hint,
            "credential_fingerprint": context.credential_fingerprint,
            "credential_preview": context.credential_preview,
            "status": context.status.value,
            "expires_at": context.expires_at,
        },
        provenance=context.provenance,
    )


def build_auth_context_observation(run_id: str, context: AuthContext) -> Observation:
    """Build an Evidence Graph Observation for an authenticated persona without secrets."""
    payload = AuthContextObservedPayload(
        context_id=context.id,
        name=context.name,
        context_type=context.context_type.value,
        persona_role=context.persona_role.value,
        role_hint=context.role_hint,
        target_domain=context.target_domain,
        credential_fingerprint=context.credential_fingerprint,
        credential_preview=context.credential_preview,
        header_name=context.header_name,
        cookie_name=context.cookie_name,
        status=context.status.value,
        expires_at=context.expires_at,
        is_expired=context.is_expired(),
        source=str(context.provenance.get("source", "MANUAL")),
    )
    obs_id = stable_adaptive_id("auth-obs", run_id, context.id)
    return Observation(
        id=obs_id,
        run_id=run_id,
        collector="AuthContextManager",
        observation_type="AUTH_CONTEXT_OBSERVED",
        natural_key=f"auth_context:{context.id}",
        value=payload.model_dump(),
        confidence=1.0,
        provenance={"system": "AuthContextManager", "timestamp": utc_now_iso()},
    )


def build_auth_context_evidence_link(
    run_id: str, observation: Observation, context: AuthContext, entity_id: str | None = None
) -> EvidenceLink:
    """Build EvidenceLink linking an AuthContext observation to an entity."""
    return EvidenceLink(
        id=stable_adaptive_id("auth-link", run_id, observation.id, context.id),
        run_id=run_id,
        observation_id=observation.id,
        entity_id=entity_id,
        evidence_type="AUTHENTICATED_CONTEXT",
        artifact_ref=f"auth://context/{context.id}",
        provenance={"system": "AuthContextManager", "timestamp": utc_now_iso()},
    )
