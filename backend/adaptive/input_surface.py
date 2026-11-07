"""Targeted Input Surface Model for BreachSignal DAST & Injection Validation v1.

Phase 2 builds typed, evidence-backed input surface models from mapped routes, forms,
OpenAPI schemas, and authenticated workflows. Workers consume structured InputParameter
candidates rather than raw endpoints or arbitrary parameter guessing.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from backend.adaptive.contracts import (
    AdaptiveContract,
    stable_adaptive_id,
    utc_now_iso,
)
from backend.adaptive.dast_contracts import InjectionFamily, InputLocation


class InputType(StrEnum):
    STRING = "STRING"
    INTEGER = "INTEGER"
    FLOAT = "FLOAT"
    BOOLEAN = "BOOLEAN"
    JSON = "JSON"
    FILE = "FILE"
    ARRAY = "ARRAY"
    UNKNOWN = "UNKNOWN"


class InputEncoding(StrEnum):
    URL = "URL"
    FORM_URLENCODED = "FORM_URLENCODED"
    JSON = "JSON"
    MULTIPART = "MULTIPART"
    HEADER = "HEADER"
    COOKIE = "COOKIE"
    RAW = "RAW"


class InputProvenance(StrEnum):
    OPENAPI_SPEC = "OPENAPI_SPEC"
    FORM_EXTRACTION = "FORM_EXTRACTION"
    AUTHENTICATED_CRAWL = "AUTHENTICATED_CRAWL"
    WORKFLOW_STEP = "WORKFLOW_STEP"
    GRAPHQL_INTROSPECTION = "GRAPHQL_INTROSPECTION"
    INFERRED_URL = "INFERRED_URL"


class InputConstraint(AdaptiveContract):
    """Optional validation constraints declared or inferred for a parameter."""

    required: bool = False
    min_length: int | None = None
    max_length: int | None = None
    min_value: float | None = None
    max_value: float | None = None
    allowed_values: list[str] = Field(default_factory=list)
    regex_pattern: str | None = None


class InputParameter(AdaptiveContract):
    """A typed, bounded input parameter eligible for targeted DAST validation."""

    parameter_id: str
    name: str
    location: InputLocation
    input_type: InputType = InputType.STRING
    encoding: InputEncoding = InputEncoding.URL
    provenance: InputProvenance = InputProvenance.AUTHENTICATED_CRAWL
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    constraints: InputConstraint = Field(default_factory=InputConstraint)
    sample_value: str = ""
    reflected_in_response: bool = False
    auth_bound: bool = False

    @classmethod
    def create(
        cls,
        endpoint_url: str,
        name: str,
        location: InputLocation,
        input_type: InputType = InputType.STRING,
        encoding: InputEncoding = InputEncoding.URL,
        provenance: InputProvenance = InputProvenance.AUTHENTICATED_CRAWL,
        confidence: float = 0.8,
        constraints: InputConstraint | None = None,
        sample_value: str = "",
        reflected_in_response: bool = False,
        auth_bound: bool = False,
    ) -> InputParameter:
        param_id = stable_adaptive_id(
            "param",
            endpoint_url,
            name,
            str(location),
            str(input_type),
        )
        return cls(
            parameter_id=param_id,
            name=name,
            location=location,
            input_type=input_type,
            encoding=encoding,
            provenance=provenance,
            confidence=confidence,
            constraints=constraints or InputConstraint(),
            sample_value=sample_value,
            reflected_in_response=reflected_in_response,
            auth_bound=auth_bound,
        )

    def calculate_applicability(self, family: InjectionFamily) -> float:
        """Calculate a suitability score (0.0 to 1.0) for a specific injection family."""
        base_score = self.confidence

        name_lower = self.name.lower()

        # SQL Injection affinity: ID, query, filter, search, sort, user, order, account
        if family == InjectionFamily.SQLI:
            if any(k in name_lower for k in ("id", "search", "query", "filter", "sort", "order", "user", "select")):
                base_score = min(1.0, base_score + 0.2)
            if self.input_type in (InputType.STRING, InputType.INTEGER):
                return round(base_score, 2)
            return round(base_score * 0.4, 2)

        # XSS affinity: text, name, search, comment, title, desc, q, message
        elif family == InjectionFamily.XSS:
            if self.input_type != InputType.STRING:
                return 0.1  # Highly unlikely for boolean, integer, or files
            if self.reflected_in_response:
                base_score = min(1.0, base_score + 0.3)
            if any(k in name_lower for k in ("q", "search", "name", "comment", "title", "msg", "text", "body")):
                base_score = min(1.0, base_score + 0.2)
                return round(base_score, 2)
            if self.reflected_in_response:
                return round(base_score, 2)
            return round(base_score * 0.4, 2)

        # SSTI affinity: template, render, view, format, preview, msg
        elif family == InjectionFamily.SSTI:
            if self.input_type != InputType.STRING:
                return 0.0
            if any(k in name_lower for k in ("template", "render", "view", "format", "preview", "expr", "content")):
                return round(min(1.0, base_score + 0.3), 2)
            return round(base_score * 0.3, 2)

        # SSRF affinity: url, callback, redirect, hook, webhook, target, host, uri, link, fetch
        elif family == InjectionFamily.SSRF:
            if any(k in name_lower for k in ("url", "uri", "callback", "redirect", "webhook", "target", "host", "link", "fetch", "dest")):
                return round(min(1.0, base_score + 0.4), 2)
            return 0.1

        # LFI/RFI affinity: file, path, doc, page, include, template, dir, folder, read
        elif family == InjectionFamily.LFI_RFI:
            if any(k in name_lower for k in ("file", "path", "doc", "page", "include", "dir", "folder", "read", "filename")):
                return round(min(1.0, base_score + 0.4), 2)
            return 0.1

        # Command Injection affinity: cmd, exec, ping, host, ip, run, shell, script, bin, domain
        elif family == InjectionFamily.COMMAND_INJECTION:
            if any(k in name_lower for k in ("cmd", "exec", "ping", "host", "ip", "run", "shell", "script", "bin", "process")):
                return round(min(1.0, base_score + 0.4), 2)
            return 0.1

        # API Schema validation: any parameter with defined constraints or types
        elif family == InjectionFamily.API_SCHEMA:
            if self.constraints.required or self.constraints.min_length or self.constraints.allowed_values:
                return round(min(1.0, base_score + 0.3), 2)
            return round(base_score * 0.7, 2)

        # GraphQL validation: only for graphql argument locations
        elif family == InjectionFamily.GRAPHQL:
            if self.location == InputLocation.GRAPHQL_ARGUMENT:
                return round(base_score, 2)
            return 0.0

        return round(base_score * 0.5, 2)


class InputSurface(AdaptiveContract):
    """Aggregate input surface for an endpoint or route."""

    surface_id: str
    target_domain: str
    route_path: str
    http_method: str = "GET"
    parameters: list[InputParameter] = Field(default_factory=list)
    auth_required: bool = False
    persona_role: str = ""
    discovered_at: str = Field(default_factory=utc_now_iso)

    @classmethod
    def create(
        cls,
        target_domain: str,
        route_path: str,
        http_method: str = "GET",
        parameters: list[InputParameter] | None = None,
        auth_required: bool = False,
        persona_role: str = "",
    ) -> InputSurface:
        surf_id = stable_adaptive_id(
            "surf",
            target_domain,
            http_method.upper(),
            route_path,
        )
        return cls(
            surface_id=surf_id,
            target_domain=target_domain,
            route_path=route_path,
            http_method=http_method.upper(),
            parameters=parameters or [],
            auth_required=auth_required,
            persona_role=persona_role,
        )

    def get_candidate_parameters_for(
        self,
        family: InjectionFamily,
        min_applicability: float = 0.3,
    ) -> list[tuple[InputParameter, float]]:
        """Filter and rank input parameters for a specific injection family."""
        scored: list[tuple[InputParameter, float]] = []
        for param in self.parameters:
            score = param.calculate_applicability(family)
            if score >= min_applicability:
                scored.append((param, score))
        scored.sort(key=lambda x: x[1], reverse=True)
        return scored
