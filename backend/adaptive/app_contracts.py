"""Application mapping data contracts for BreachSignal Authorized Validation Workers v1.

Phase 1 defines typed data contracts, canonical URL normalization, stable identifier
generation, and evidence-compatible entity/observation builders.
Nothing in this module initiates network calls or schedules active validation.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.adaptive.contracts import (
    AdaptiveContract,
    Entity,
    EvidenceLink,
    Observation,
    Relationship,
    stable_adaptive_id,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class AppEntityType(StrEnum):
    APPLICATION = "APPLICATION"
    PAGE = "PAGE"
    ENDPOINT = "ENDPOINT"
    API_ENDPOINT = "API_ENDPOINT"
    FORM = "FORM"
    SCRIPT = "SCRIPT"
    OPENAPI_DOCUMENT = "OPENAPI_DOCUMENT"
    API_SCHEMA = "API_SCHEMA"
    AUTH_SURFACE = "AUTH_SURFACE"
    ROUTE = "ROUTE"
    HTTP_METHOD = "HTTP_METHOD"
    CONTENT_TYPE = "CONTENT_TYPE"
    WORKFLOW_HINT = "WORKFLOW_HINT"


class AppRelationshipType(StrEnum):
    HAS_PAGE = "HAS_PAGE"
    LINKS_TO = "LINKS_TO"
    HAS_FORM = "HAS_FORM"
    LOADS_SCRIPT = "LOADS_SCRIPT"
    REFERENCES_ENDPOINT = "REFERENCES_ENDPOINT"
    EXPOSES_ENDPOINT = "EXPOSES_ENDPOINT"
    SUPPORTS_METHOD = "SUPPORTS_METHOD"
    DEFINES_ENDPOINT = "DEFINES_ENDPOINT"
    SUBMITS_TO = "SUBMITS_TO"
    REQUIRES_AUTH_HINT = "REQUIRES_AUTH_HINT"
    RETURNS_CONTENT_TYPE = "RETURNS_CONTENT_TYPE"


class AppObservationType(StrEnum):
    APPLICATION_PAGE_DISCOVERED = "APPLICATION_PAGE_DISCOVERED"
    APPLICATION_ENDPOINT_DISCOVERED = "APPLICATION_ENDPOINT_DISCOVERED"
    APPLICATION_FORM_DISCOVERED = "APPLICATION_FORM_DISCOVERED"
    APPLICATION_SCRIPT_DISCOVERED = "APPLICATION_SCRIPT_DISCOVERED"
    APPLICATION_API_HINT = "APPLICATION_API_HINT"
    APPLICATION_OPENAPI_DISCOVERED = "APPLICATION_OPENAPI_DISCOVERED"
    APPLICATION_AUTH_SURFACE = "APPLICATION_AUTH_SURFACE"
    APPLICATION_ROUTE_RELATIONSHIP = "APPLICATION_ROUTE_RELATIONSHIP"
    APPLICATION_MAPPING_FAILURE = "APPLICATION_MAPPING_FAILURE"


# Sensitive query parameters to sanitize before logging or building representations
SENSITIVE_QUERY_PARAMS = {
    "token",
    "key",
    "apikey",
    "api_key",
    "secret",
    "password",
    "pass",
    "pwd",
    "auth",
    "access_token",
    "session",
    "jwt",
    "code",
    "sig",
    "signature",
    "bearer",
}

_MULTI_SLASH_RE = re.compile(r"/+")


# ---------------------------------------------------------------------------
# Canonical URL Normalization
# ---------------------------------------------------------------------------


class NormalizedUrl(BaseModel):
    """Immutable normalized URL representation for stable identification."""

    model_config = ConfigDict(frozen=True)

    raw_url: str
    scheme: Literal["http", "https"]
    host: str
    port: int | None = None
    path: str
    canonical_query: str = ""
    sanitized_url: str
    identity_url: str
    is_same_origin: bool = True

    @property
    def origin(self) -> str:
        port_part = f":{self.port}" if self.port else ""
        return f"{self.scheme}://{self.host}{port_part}"


def normalize_app_url(
    raw_url: str,
    base_url: str | None = None,
    allowed_host: str | None = None,
) -> NormalizedUrl | None:
    """Normalize, sanitize, and validate a candidate URL.

    - Resolves relative references against `base_url` (if provided).
    - Enforces http/https scheme only; rejects javascript:, data:, file:, etc.
    - Strips fragments (#...).
    - Removes default ports (80 for http, 443 for https).
    - Cleans dot-segments in paths and collapses multi-slashes.
    - Sanitizes sensitive query parameters.
    - Evaluates same-origin boundary against `allowed_host` or `base_url`.

    Returns None if URL is malformed or uses an unsupported scheme.
    """
    clean_raw = raw_url.strip()
    if not clean_raw:
        return None

    # Resolve relative URL if base_url is present
    if base_url:
        try:
            resolved = urljoin(base_url, clean_raw)
        except Exception:
            return None
    else:
        resolved = clean_raw

    try:
        parsed = urlparse(resolved)
    except Exception:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None

    host = parsed.hostname
    if not host:
        return None
    host = host.lower()

    # Normalize default ports
    port: int | None = parsed.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None

    # Normalize path: collapse slashes, preserve root
    path = parsed.path or "/"
    path = _MULTI_SLASH_RE.sub("/", path)
    if not path.startswith("/"):
        path = "/" + path

    # Sanitize and sort query parameters deterministically
    query_items = parse_qsl(parsed.query, keep_blank_values=True)
    sanitized_items: list[tuple[str, str]] = []
    for k, v in query_items:
        lower_k = k.lower()
        if any(sensitive in lower_k for sensitive in SENSITIVE_QUERY_PARAMS):
            sanitized_items.append((k, "[REDACTED]"))
        else:
            sanitized_items.append((k, v))
    sanitized_items.sort(key=lambda item: item[0])
    canonical_query = urlencode(sanitized_items)

    port_str = f":{port}" if port else ""
    netloc = f"{host}{port_str}"

    sanitized_url = urlunparse((scheme, netloc, path, "", canonical_query, ""))
    identity_url = urlunparse((scheme, netloc, path, "", "", ""))

    # Evaluate same-origin status
    expected_host = allowed_host
    if not expected_host and base_url:
        try:
            expected_host = urlparse(base_url).hostname
        except Exception:
            pass

    is_same_origin = True
    if expected_host:
        expected_host_lower = expected_host.lower()
        is_same_origin = host == expected_host_lower or host.endswith("." + expected_host_lower)

    return NormalizedUrl(
        raw_url=clean_raw,
        scheme=scheme,  # type: ignore[arg-type]
        host=host,
        port=port,
        path=path,
        canonical_query=canonical_query,
        sanitized_url=sanitized_url,
        identity_url=identity_url,
        is_same_origin=is_same_origin,
    )


# ---------------------------------------------------------------------------
# Structured Observation Payloads (Strict Pydantic Contracts)
# ---------------------------------------------------------------------------


class AppMappingPayload(AdaptiveContract):
    """Base payload contract for all application mapping observations."""

    target: str = Field(min_length=1, max_length=500)
    source_url: str = Field(min_length=1, max_length=2000)
    discovered_url: str = Field(default="", max_length=2000)
    discovery_source: str = Field(default="ApplicationMapper", max_length=120)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    data_origin: Literal["LIVE", "SIMULATED", "MANUAL", "NONE"] = "LIVE"
    provenance: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=utc_now_iso)

    @model_validator(mode="before")
    @classmethod
    def _fill_discovered_url(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if not data.get("discovered_url"):
                for fallback_key in ("action_url", "script_url", "schema_url", "login_url", "path"):
                    if data.get(fallback_key):
                        data["discovered_url"] = str(data[fallback_key])
                        break
        return data


class DiscoveredPagePayload(AppMappingPayload):
    status_code: int | None = Field(default=None, ge=100, le=599)
    content_type: str = Field(default="text/html", max_length=120)
    title: str = Field(default="", max_length=500)
    links_count: int = Field(default=0, ge=0)
    forms_count: int = Field(default=0, ge=0)
    scripts_count: int = Field(default=0, ge=0)


class DiscoveredEndpointPayload(AppMappingPayload):
    method: str = Field(default="GET", min_length=3, max_length=10)
    path: str = Field(min_length=1, max_length=2000)
    content_type: str = Field(default="", max_length=120)
    status_code: int | None = Field(default=None, ge=100, le=599)
    is_api: bool = False
    requires_auth_hint: bool = False


class FormInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(default="", max_length=120)
    type: str = Field(default="text", max_length=60)
    required: bool = False


class DiscoveredFormPayload(AppMappingPayload):
    action_url: str = Field(min_length=1, max_length=2000)
    method: str = Field(default="GET", min_length=3, max_length=10)
    inputs: list[FormInput] = Field(default_factory=list)
    has_password_field: bool = False
    has_file_upload: bool = False
    is_auth_surface: bool = False


class DiscoveredScriptPayload(AppMappingPayload):
    script_url: str = Field(min_length=1, max_length=2000)
    is_external: bool = False
    endpoints_referenced: list[str] = Field(default_factory=list)


class DiscoveredOpenApiPayload(AppMappingPayload):
    schema_url: str = Field(min_length=1, max_length=2000)
    spec_version: str = Field(default="3.0.0", max_length=30)
    title: str = Field(default="", max_length=500)
    endpoints_count: int = Field(default=0, ge=0)


class DiscoveredAuthSurfacePayload(AppMappingPayload):
    auth_type: Literal["LOGIN_FORM", "BASIC_AUTH", "BEARER_HINT", "OAUTH_HINT", "API_KEY_HEADER"]
    login_url: str = Field(min_length=1, max_length=2000)
    form_action: str = Field(default="", max_length=2000)
    indicators: list[str] = Field(default_factory=list)


class MappingFailurePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str = Field(min_length=1, max_length=500)
    source_url: str = Field(min_length=1, max_length=2000)
    error_type: Literal["TIMEOUT", "SSRF_BLOCKED", "CONNECTION_ERROR", "PARSE_ERROR", "LIMIT_REACHED"]
    message: str = Field(min_length=1, max_length=1000)
    status_code: int | None = Field(default=None, ge=100, le=599)
    discovery_source: str = Field(default="ApplicationMapper", max_length=120)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    data_origin: Literal["LIVE", "SIMULATED", "MANUAL", "NONE"] = "LIVE"
    provenance: dict[str, Any] = Field(default_factory=dict)
    timestamp: str = Field(default_factory=utc_now_iso)


# ---------------------------------------------------------------------------
# Stable Entity & Relationship Factory Functions
# ---------------------------------------------------------------------------


def make_app_entity_id(entity_type: AppEntityType, target: str, *ident_parts: str) -> str:
    """Produce a deterministic, namespaced ID for application topology entities."""
    return stable_adaptive_id("app-entity", entity_type.value, target.lower(), *ident_parts)


def make_app_observation_id(
    obs_type: AppObservationType, run_id: str, natural_key: str
) -> str:
    """Produce a deterministic, namespaced ID for application observations."""
    return stable_adaptive_id("app-obs", run_id, obs_type.value, natural_key)


def build_application_entity(run_id: str, target: str) -> Entity:
    """Create root APPLICATION entity."""
    clean_target = target.strip().lower()
    ent_id = make_app_entity_id(AppEntityType.APPLICATION, clean_target)
    return Entity(
        id=ent_id,
        run_id=run_id,
        target=clean_target,
        entity_type=AppEntityType.APPLICATION.value,
        natural_key=clean_target,
        label=f"Application [{clean_target}]",
        attributes={"identity_key": ent_id},
        provenance={"system": "ApplicationMapper", "timestamp": utc_now_iso()},
    )


def build_page_entity(run_id: str, target: str, normalized: NormalizedUrl) -> Entity:
    """Create PAGE entity."""
    clean_target = target.strip().lower()
    ent_id = make_app_entity_id(AppEntityType.PAGE, clean_target, normalized.identity_url)
    return Entity(
        id=ent_id,
        run_id=run_id,
        target=clean_target,
        entity_type=AppEntityType.PAGE.value,
        natural_key=normalized.identity_url,
        label=normalized.path,
        attributes={
            "identity_key": ent_id,
            "url": normalized.identity_url,
            "path": normalized.path,
            "host": normalized.host,
            "port": normalized.port,
            "scheme": normalized.scheme,
        },
        provenance={"system": "ApplicationMapper", "timestamp": utc_now_iso()},
    )


def build_endpoint_entity(
    run_id: str,
    target: str,
    normalized: NormalizedUrl,
    method: str = "GET",
    is_api: bool = False,
) -> Entity:
    """Create ENDPOINT or API_ENDPOINT entity."""
    clean_target = target.strip().lower()
    clean_method = method.strip().upper()
    etype = AppEntityType.API_ENDPOINT if is_api else AppEntityType.ENDPOINT
    ent_id = make_app_entity_id(
        etype, clean_target, clean_method, normalized.path
    )
    return Entity(
        id=ent_id,
        run_id=run_id,
        target=clean_target,
        entity_type=etype.value,
        natural_key=f"{clean_method} {normalized.path}",
        label=f"{clean_method} {normalized.path}",
        attributes={
            "identity_key": ent_id,
            "method": clean_method,
            "path": normalized.path,
            "origin": normalized.origin,
            "is_api": is_api,
        },
        provenance={"system": "ApplicationMapper", "timestamp": utc_now_iso()},
    )


def build_app_relationship(
    run_id: str,
    source_entity: Entity,
    rel_type: AppRelationshipType,
    target_entity: Entity,
    attributes: dict[str, Any] | None = None,
) -> Relationship:
    """Create typed directional Relationship between application entities."""
    rel_id = stable_adaptive_id(
        "app-rel",
        run_id,
        source_entity.id,
        rel_type.value,
        target_entity.id,
    )
    return Relationship(
        id=rel_id,
        run_id=run_id,
        source_entity_id=source_entity.id,
        target_entity_id=target_entity.id,
        relationship_type=rel_type.value,
        attributes=attributes or {},
        provenance={"system": "ApplicationMapper", "timestamp": utc_now_iso()},
    )


def build_app_observation(
    run_id: str,
    obs_type: AppObservationType,
    natural_key: str,
    payload: BaseModel,
    entity_id: str | None = None,
    confidence: float = 0.8,
) -> Observation:
    """Create typed Observation for application mapping."""
    obs_id = make_app_observation_id(obs_type, run_id, natural_key)
    return Observation(
        id=obs_id,
        run_id=run_id,
        entity_id=entity_id,
        collector="ApplicationMapper",
        observation_type=obs_type.value,
        natural_key=natural_key,
        value=payload.model_dump(),
        confidence=confidence,
        provenance={"system": "ApplicationMapper", "timestamp": utc_now_iso()},
    )


def build_app_evidence_link(
    run_id: str,
    observation: Observation,
    evidence_type: str,
    entity_id: str | None = None,
    artifact_ref: str = "",
) -> EvidenceLink:
    """Create EvidenceLink binding Observation to Entity/Artifact."""
    link_id = stable_adaptive_id(
        "app-link",
        run_id,
        observation.id,
        evidence_type,
        artifact_ref or "none",
    )
    return EvidenceLink(
        id=link_id,
        run_id=run_id,
        observation_id=observation.id,
        entity_id=entity_id,
        evidence_type=evidence_type,
        artifact_ref=artifact_ref,
        provenance={"system": "ApplicationMapper", "timestamp": utc_now_iso()},
    )
