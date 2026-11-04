"""
Authentication and authorization primitives.

The platform supports multiple API keys, three roles (admin, analyst, viewer)
and database-per-tenant isolation. Keys are stored as SHA-256 hashes in the
control database; plaintext keys are returned only once when created.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request, Security
from fastapi.security import APIKeyHeader

ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_VIEWER = "viewer"
ROLES = (ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER)

TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
DEFAULT_TENANT = "default"

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


@dataclass(frozen=True)
class Principal:
    """Authenticated caller identity."""

    key_id: str
    label: str
    role: str
    tenant_id: str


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
    """Return the non-repudiable audit identity for the current request.

    Client-supplied analyst names are never trusted. The identity is derived
    from the authenticated API key, which is the only credential the platform
    verifies.
    """
    principal = get_current_principal()
    if principal is None:
        return "system"
    return f"{principal.label} [{principal.key_id}]"


def actor_key_id() -> str | None:
    principal = get_current_principal()
    return principal.key_id if principal else None


def validate_tenant_id(value: str) -> str:
    candidate = (value or "").strip().lower()
    if not TENANT_RE.fullmatch(candidate):
        raise ValueError("tenant_id must be 2-32 lowercase letters, digits or hyphens")
    return candidate


def generate_api_key(role: str) -> str:
    """Generate a high-entropy key with a non-secret role prefix."""
    if role not in ROLES:
        raise ValueError("Unsupported role")
    return f"bs-{role}-{secrets.token_urlsafe(32)}"


def make_auth_dependency(
    settings: Any,
    lookup_key: Callable[[str], Principal | None],
):
    """
    Build a FastAPI dependency.

    ``lookup_key`` receives a plaintext token and returns a Principal or None.
    It is injected by the app so this module has no database dependency.
    """

    async def require_api_key(
        request: Request,
        x_api_key: str | None = Security(API_KEY_HEADER),
    ):
        if not settings.auth_enabled:
            principal = Principal("anonymous", "anonymous", ROLE_ADMIN, DEFAULT_TENANT)
        else:
            token = x_api_key or _bearer_token(request)
            principal = lookup_key(token) if token else None  # type: ignore[assignment]
            if not principal:
                raise HTTPException(
                    status_code=401,
                    detail="Unauthorized: provide a valid X-API-Key header or Bearer token.",
                    headers={"WWW-Authenticate": "ApiKey"},
                )
        set_current_principal(principal)
        request.state.principal = principal
        return principal

    return require_api_key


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
