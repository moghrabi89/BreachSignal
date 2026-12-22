"""
Authentication and authorization primitives.

BreachSignal is a single-instance, single-admin local platform.
Authentication is session-based for the web UI and API-key-based for
programmatic access. There is no public registration, no multi-user
management, and no anonymous admin access under any circumstance.

Password hashes use Argon2id. Sessions are HttpOnly, SameSite, Secure
(when HTTPS) cookies with expiration and invalidation on logout /
password change. State-changing operations are protected by a
double-submit CSRF token.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError as ArgonVerifyError
from fastapi import HTTPException, Request, Security
from fastapi.security import APIKeyHeader

ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_VIEWER = "viewer"
ROLES = (ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER)

DEFAULT_TENANT = "default"

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Session cookie names
SESSION_COOKIE = "breachsignal_session"
CSRF_COOKIE = "breachsignal_csrf"

# Session lifetime: 8 hours idle, absolute 24 hours
SESSION_ABSOLUTE_SECONDS = 24 * 3600

# Login throttling
MAX_FAILED_LOGINS = 5
LOGIN_WINDOW_SECONDS = 900  # 15-minute window for counting failures

_ph = PasswordHasher()


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity."""

    key_id: str
    label: str
    role: str
    tenant_id: str
    auth_type: str = "api_key"  # "api_key" | "session"


_current_principal: ContextVar[Principal | None] = ContextVar(
    "breachsignal_principal", default=None
)


def set_current_principal(principal: Principal | None) -> None:
    _current_principal.set(principal)


def get_current_principal() -> Principal | None:
    return _current_principal.get()


def current_tenant() -> str:
    principal = get_current_principal()
    return principal.tenant_id if principal else DEFAULT_TENANT


def audit_actor() -> str:
    """Return the non-repudiable audit identity for the current request."""
    principal = get_current_principal()
    if principal is None:
        return "system"
    return f"{principal.label} [{principal.key_id}]"


def actor_key_id() -> str | None:
    principal = get_current_principal()
    return principal.key_id if principal else None


def validate_tenant_id(value: str) -> str:
    candidate = (value or "").strip().lower()
    if not re.fullmatch(r"^[a-z0-9][a-z0-9-]{1,31}$", candidate):
        raise ValueError("tenant_id must be 2-32 lowercase letters, digits or hyphens")
    return candidate


def generate_api_key(role: str) -> str:
    """Generate a high-entropy key with a non-secret role prefix."""
    if role not in ROLES:
        raise ValueError("Unsupported role")
    return f"bs-{role}-{secrets.token_urlsafe(32)}"


def hash_password(password: str) -> str:
    """Hash a password with Argon2id."""
    return _ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against an Argon2id hash."""
    try:
        _ph.verify(password_hash, password)
        return True
    except ArgonVerifyError:
        return False


def make_auth_dependency(
    settings: Any,
    lookup_key: Callable[[str], Principal | None],
    lookup_session: Callable[[str], Principal | None] | None = None,
):
    """
    Build a FastAPI dependency supporting both API-key and session auth.

    There is no fallback to anonymous admin. If neither a valid API key
    nor a valid session is present, the request receives 401.
    """

    async def require_auth(
        request: Request,
        x_api_key: str | None = Security(API_KEY_HEADER),
    ):
        token = x_api_key or _bearer_token(request)
        if token:
            principal = lookup_key(token) if token else None  # type: ignore[assignment]
            if not principal:
                raise HTTPException(
                    status_code=401,
                    detail="Unauthorized: provide a valid X-API-Key header or Bearer token.",
                    headers={"WWW-Authenticate": "ApiKey"},
                )
            principal = Principal(
                key_id=principal.key_id,
                label=principal.label,
                role=principal.role,
                tenant_id=principal.tenant_id,
                auth_type="api_key",
            )
            set_current_principal(principal)
            request.state.principal = principal
            request.state.auth_type = "api_key"
            return principal

        # Try session cookie
        session_token = request.cookies.get(SESSION_COOKIE)
        if session_token and lookup_session:
            principal = lookup_session(session_token)
            if principal:
                principal = Principal(
                    key_id=principal.key_id,
                    label=principal.label,
                    role=principal.role,
                    tenant_id=principal.tenant_id,
                    auth_type="session",
                )
                # Cookies are sent automatically by browsers, so state-changing
                # session requests must also prove knowledge of the CSRF token.
                if request.method not in SAFE_METHODS:
                    validate_csrf_token(request)
                set_current_principal(principal)
                request.state.principal = principal
                request.state.auth_type = "session"
                return principal

        raise HTTPException(
            status_code=401,
            detail="Authentication required",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    return require_auth


def _bearer_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return None


def require_role(*allowed: str):
    """Dependency factory for write/admin routes."""
    allowed_set = set(allowed)

    async def dependency(request: Request) -> Principal:
        principal = getattr(request.state, "principal", None)
        if principal is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        if principal.role not in allowed_set:
            raise HTTPException(
                status_code=403,
                detail=f"Role '{principal.role}' is not permitted for this operation",
            )
        return principal

    return dependency


def require_admin(request: Request) -> Principal:
    """Convenience dependency: admin role only."""
    principal = getattr(request.state, "principal", None)
    if principal is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    if principal.role != ROLE_ADMIN:
        raise HTTPException(
            status_code=403,
            detail="Admin role required",
        )
    return principal


def generate_csrf_token() -> str:
    """Generate a CSRF token for double-submit cookie protection."""
    return secrets.token_urlsafe(32)


def validate_csrf_token(
    request: Request,
    csrf_header: str | None = None,
) -> None:
    """Validate the double-submit CSRF token for state-changing requests.

    The token must match the csrf cookie value. This works for both
    API clients (header) and browser clients (cookie + header).
    """
    cookie_token = request.cookies.get(CSRF_COOKIE)
    if not cookie_token:
        raise HTTPException(
            status_code=403,
            detail="CSRF cookie missing",
        )
    header_token = csrf_header or request.headers.get("X-CSRF-Token", "")
    if not header_token or not secrets.compare_digest(cookie_token, header_token):
        raise HTTPException(
            status_code=403,
            detail="CSRF token mismatch",
        )


def session_cookie_settings(settings: Any) -> dict[str, Any]:
    """Return cookie attributes based on configuration."""
    return {
        "httponly": True,
        "samesite": "lax",
        "secure": settings.is_production,
        "path": "/",
    }


def csrf_cookie_settings(settings: Any) -> dict[str, Any]:
    """Return CSRF cookie attributes."""
    return {
        "httponly": False,  # must be readable by JS for double-submit
        "samesite": "lax",
        "secure": settings.is_production,
        "path": "/",
    }
