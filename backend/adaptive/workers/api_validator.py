"""Authorized API Contract & Exposure Validation Worker for BreachSignal.

Performs safe, bounded, non-destructive analysis and validation of API surfaces:
- Parses and inspects OpenAPI 3.x / Swagger 2.0 schemas (JSON and YAML).
- Enumerates documented operations (paths, methods, parameters, security schemes, response types).
- Compares declared operations against observed endpoints (from ApplicationMapper or crawl data)
  to identify undocumented endpoints ("shadow APIs") and unobserved declared routes.
- Checks for deprecated API routes exposed in public specifications.
- Identifies missing or weak authentication schemes on sensitive operations.
- Restricts and blocks external schema references ($ref to external URIs) to prevent SSRF.
- Executes bounded, read-only GET/HEAD/OPTIONS probes only when authorized, strictly blocking
  any mutation methods (POST, PUT, PATCH, DELETE).
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any, Literal
from urllib.parse import urljoin, urlparse

import yaml  # type: ignore[import-untyped]

from backend.adaptive.app_contracts import normalize_app_url
from backend.collectors.base import CollectorOutcome
from backend.security import SafeRequestError, safe_request

logger = logging.getLogger(__name__)

NAME = "ApiContractValidator"

HttpClient = Callable[..., dict[str, Any]]

HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options", "trace"}
SAFE_READ_METHODS = {"GET", "HEAD", "OPTIONS"}
MUTATION_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

SENSITIVE_PATH_KEYWORDS = {
    "admin",
    "internal",
    "account",
    "users",
    "user",
    "auth",
    "login",
    "token",
    "keys",
    "key",
    "secret",
    "password",
    "credential",
    "metrics",
    "config",
    "export",
    "billing",
    "payment",
    "role",
    "permission",
}

DEFAULT_OPENAPI_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
    "/api/v1/openapi.json",
)


@dataclass(frozen=True)
class ApiValidationLimits:
    max_schema_bytes: int = 1_000_000  # 1MB
    max_endpoints_to_probe: int = 15
    per_request_timeout: float = 5.0
    total_timeout: float = 25.0
    max_response_bytes: int = 65_536  # 64KB


@dataclass
class DiscoveredOperation:
    path: str
    method: str
    operation_id: str | None = None
    summary: str = ""
    description: str = ""
    deprecated: bool = False
    security: list[dict[str, list[str]]] = field(default_factory=list)
    requires_auth: bool = False
    content_types: list[str] = field(default_factory=list)
    parameters: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ApiSchemaMetadata:
    spec_version: str
    title: str = ""
    version: str = ""
    description: str = ""
    base_url: str = ""
    security_schemes: dict[str, dict[str, Any]] = field(default_factory=dict)
    total_operations: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ApiContractFinding:
    rule_id: str
    severity: Literal["HIGH", "MEDIUM", "LOW", "INFO"]
    title: str
    description: str
    recommendation: str
    path: str = ""
    method: str = ""
    observed_value: str = ""
    expected_value: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class OperationProbeResult:
    url: str
    method: str
    status_code: int
    content_type: str = ""
    auth_required: bool = False
    findings: list[ApiContractFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "auth_required": self.auth_required,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ApiContractValidationResult:
    target: str
    schema_url: str = ""
    schema_metadata: ApiSchemaMetadata | None = None
    operations: list[DiscoveredOperation] = field(default_factory=list)
    documented_paths: list[str] = field(default_factory=list)
    observed_paths: list[str] = field(default_factory=list)
    undocumented_endpoints: list[str] = field(default_factory=list)
    unobserved_endpoints: list[str] = field(default_factory=list)
    deprecated_endpoints: list[str] = field(default_factory=list)
    findings: list[ApiContractFinding] = field(default_factory=list)
    probe_results: list[OperationProbeResult] = field(default_factory=list)
    completeness: Literal["COMPLETE", "PARTIAL", "LIMIT_REACHED", "FAILED"] = "COMPLETE"
    stats: dict[str, Any] = field(default_factory=dict)

    def as_collector_outcome(self) -> CollectorOutcome:
        finding_dicts = [f.to_dict() for f in self.findings]
        operation_dicts = [o.to_dict() for o in self.operations]
        probe_dicts = [p.to_dict() for p in self.probe_results]
        status = "ok" if self.completeness != "FAILED" else "error"
        notes = (
            f"ApiContractValidator analyzed {len(self.operations)} documented operation(s) "
            f"across {len(self.documented_paths)} path(s), identified {len(self.undocumented_endpoints)} "
            f"undocumented endpoint(s), producing {len(self.findings)} finding(s) [{self.completeness}]."
        )
        details = {
            "target": self.target,
            "schema_url": self.schema_url,
            "spec_version": self.schema_metadata.spec_version if self.schema_metadata else "",
            "title": self.schema_metadata.title if self.schema_metadata else "",
            "total_operations": len(self.operations),
            "documented_paths": sorted(self.documented_paths),
            "observed_paths": sorted(self.observed_paths),
            "undocumented_endpoints": sorted(self.undocumented_endpoints),
            "unobserved_endpoints": sorted(self.unobserved_endpoints),
            "deprecated_endpoints": sorted(self.deprecated_endpoints),
            "findings": finding_dicts,
            "operations": operation_dicts,
            "probe_results": probe_dicts,
            "completeness": self.completeness,
            "stats": self.stats,
        }
        return CollectorOutcome(
            name=NAME,
            layer=3,
            status=status,
            data_origin="VALIDATION_WORKER",
            findings=finding_dicts,
            details=details,
            notes=notes,
        )


def _find_external_refs(obj: Any, found: list[str] | None = None) -> list[str]:
    """Recursively search for external $ref references in schema structure."""
    if found is None:
        found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "$ref" and isinstance(v, str):
                v_clean = v.strip().lower()
                if (
                    v_clean.startswith(("http://", "https://", "//", "file:", "ftp:", "ws://", "wss://"))
                    or (not v_clean.startswith("#") and "://" in v_clean)
                ):
                    found.append(v)
            else:
                _find_external_refs(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _find_external_refs(item, found)
    return found


def _path_template_to_regex(template: str) -> re.Pattern[str]:
    """Convert an OpenAPI path template like '/users/{id}/details' to regex."""
    escaped = re.escape(template)
    pattern_str = re.sub(r"\\\{[^}]+\\\}", r"[^/]+", escaped)
    return re.compile(f"^{pattern_str}/?$", re.IGNORECASE)


class ApiContractValidator:
    """Safe, non-destructive API contract validator."""

    def __init__(
        self,
        base_url: str,
        target_domain: str,
        *,
        limits: ApiValidationLimits | None = None,
        http_client: HttpClient | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.target_domain = target_domain.lower()
        self.limits = limits or ApiValidationLimits()
        self.http_client = http_client or safe_request

    async def validate(
        self,
        *,
        schema_content: dict[str, Any] | str | None = None,
        schema_url: str | None = None,
        observed_endpoints: list[str] | list[dict[str, Any]] | None = None,
        probe_operations: bool = False,
    ) -> ApiContractValidationResult:
        start_time = time.monotonic()
        findings: list[ApiContractFinding] = []
        parsed_schema: dict[str, Any] | None = None
        effective_schema_url = schema_url or ""

        # 1. Obtain schema content (from argument or by fetching)
        if schema_content is not None:
            parsed_schema, parse_error = self._parse_schema(schema_content)
            if parse_error:
                findings.append(
                    ApiContractFinding(
                        rule_id="MALFORMED_OPENAPI_SCHEMA",
                        severity="HIGH",
                        title="Malformed OpenAPI Schema",
                        description=f"Provided schema content could not be parsed as valid JSON or YAML: {parse_error}",
                        recommendation="Validate API specification syntax against OpenAPI standard.",
                    )
                )
                return ApiContractValidationResult(
                    target=self.target_domain,
                    schema_url=effective_schema_url,
                    findings=findings,
                    completeness="FAILED",
                    stats={"duration_seconds": round(time.monotonic() - start_time, 3)},
                )
        else:
            # Try fetching from schema_url or known default OpenAPI paths
            fetch_urls = [schema_url] if schema_url else [
                urljoin(self.base_url + "/", path.lstrip("/"))
                for path in DEFAULT_OPENAPI_PATHS
            ]
            for candidate_url in fetch_urls:
                if not candidate_url:
                    continue
                fetched_text = await self._fetch_schema_url(candidate_url)
                if fetched_text:
                    parsed_schema, parse_error = self._parse_schema(fetched_text)
                    if parsed_schema:
                        effective_schema_url = candidate_url
                        break
                    elif parse_error and candidate_url == schema_url:
                        findings.append(
                            ApiContractFinding(
                                rule_id="MALFORMED_OPENAPI_SCHEMA",
                                severity="HIGH",
                                title="Malformed OpenAPI Schema Response",
                                description=f"Content from {candidate_url} could not be parsed: {parse_error}",
                                recommendation="Ensure OpenAPI endpoints serve valid JSON or YAML specifications.",
                            )
                        )
                        return ApiContractValidationResult(
                            target=self.target_domain,
                            schema_url=candidate_url,
                            findings=findings,
                            completeness="FAILED",
                            stats={"duration_seconds": round(time.monotonic() - start_time, 3)},
                        )

        if not parsed_schema:
            return ApiContractValidationResult(
                target=self.target_domain,
                schema_url=effective_schema_url,
                findings=findings,
                completeness="COMPLETE",
                stats={
                    "schema_discovered": False,
                    "duration_seconds": round(time.monotonic() - start_time, 3),
                },
            )

        # 2. Check for external references ($ref) and block them to prevent SSRF
        external_refs = _find_external_refs(parsed_schema)
        if external_refs:
            for ext_ref in external_refs:
                findings.append(
                    ApiContractFinding(
                        rule_id="SCHEMA_EXTERNAL_REF_BLOCKED",
                        severity="MEDIUM",
                        title="External OpenAPI Reference Blocked",
                        description=(
                            f"OpenAPI schema contains external $ref ('{ext_ref}'). "
                            "External references are blocked by policy to prevent SSRF and resource inclusion."
                        ),
                        recommendation="Incorporate external schema references locally into a single canonical API specification.",
                        observed_value=ext_ref,
                    )
                )

        # 3. Extract schema metadata & security schemes
        schema_metadata = self._extract_metadata(parsed_schema)

        # 4. Extract operations & evaluate operation-level security hygiene
        operations, op_findings = self._extract_operations(parsed_schema, schema_metadata)
        findings.extend(op_findings)

        documented_paths = sorted({op.path for op in operations})

        # 5. Extract and normalize observed endpoints from crawl / mapping
        normalized_observed = self._normalize_observed_endpoints(observed_endpoints or [])

        # 6. Correlate documented vs observed endpoints (detect shadow APIs and unobserved routes)
        undocumented_endpoints, unobserved_endpoints, corr_findings = self._correlate_endpoints(
            documented_paths, normalized_observed
        )
        findings.extend(corr_findings)

        deprecated_endpoints = sorted({op.path for op in operations if op.deprecated})

        # 7. Safe read-only probing (if enabled)
        probe_results: list[OperationProbeResult] = []
        completeness: Literal["COMPLETE", "PARTIAL", "LIMIT_REACHED", "FAILED"] = "COMPLETE"

        if probe_operations:
            probe_results, probe_completeness, probe_findings = await self._probe_operations(
                operations, start_time
            )
            findings.extend(probe_findings)
            completeness = probe_completeness

        stats = {
            "schema_discovered": True,
            "spec_version": schema_metadata.spec_version,
            "total_operations": len(operations),
            "documented_paths_count": len(documented_paths),
            "observed_paths_count": len(normalized_observed),
            "undocumented_endpoints_count": len(undocumented_endpoints),
            "unobserved_endpoints_count": len(unobserved_endpoints),
            "deprecated_endpoints_count": len(deprecated_endpoints),
            "probed_count": len(probe_results),
            "duration_seconds": round(time.monotonic() - start_time, 3),
        }

        return ApiContractValidationResult(
            target=self.target_domain,
            schema_url=effective_schema_url,
            schema_metadata=schema_metadata,
            operations=operations,
            documented_paths=documented_paths,
            observed_paths=sorted(normalized_observed),
            undocumented_endpoints=undocumented_endpoints,
            unobserved_endpoints=unobserved_endpoints,
            deprecated_endpoints=deprecated_endpoints,
            findings=findings,
            probe_results=probe_results,
            completeness=completeness,
            stats=stats,
        )

    def _parse_schema(self, content: dict[str, Any] | str) -> tuple[dict[str, Any] | None, str | None]:
        if isinstance(content, dict):
            return content, None
        clean_text = content.strip()
        if not clean_text:
            return None, "Empty schema text"

        # Attempt JSON parsing
        try:
            parsed = json.loads(clean_text)
            if isinstance(parsed, dict):
                return parsed, None
            return None, "JSON root is not an object"
        except Exception:
            pass

        # Attempt YAML parsing
        try:
            parsed = yaml.safe_load(clean_text)
            if isinstance(parsed, dict):
                return parsed, None
            return None, "YAML root is not an object"
        except Exception as exc:
            return None, str(exc)

    async def _fetch_schema_url(self, url: str) -> str | None:
        norm = normalize_app_url(url, base_url=self.base_url, allowed_host=self.target_domain)
        if not norm or not norm.is_same_origin:
            return None

        try:
            response = await asyncio.to_thread(
                self.http_client,
                norm.sanitized_url,
                method="GET",
                headers={"Accept": "application/json, application/yaml, text/yaml, */*"},
                timeout=self.limits.per_request_timeout,
                max_bytes=self.limits.max_schema_bytes,
            )
            status_code = int(response.get("status_code", 0))
            if status_code == 200:
                text = str(response.get("text", ""))
                if text.strip():
                    return text
        except (SafeRequestError, TimeoutError, Exception) as exc:
            logger.debug("Failed fetching candidate OpenAPI url %s: %s", url, exc)
        return None

    def _extract_metadata(self, schema: dict[str, Any]) -> ApiSchemaMetadata:
        spec_version = (
            str(schema.get("openapi", ""))
            or str(schema.get("swagger", ""))
            or "3.0.0"
        )
        info = schema.get("info", {}) if isinstance(schema.get("info"), dict) else {}
        title = str(info.get("title", ""))
        version = str(info.get("version", ""))
        description = str(info.get("description", ""))

        security_schemes: dict[str, dict[str, Any]] = {}
        # OpenAPI 3.x security schemes
        components = schema.get("components", {})
        if isinstance(components, dict):
            sec_schemes = components.get("securitySchemes", {})
            if isinstance(sec_schemes, dict):
                security_schemes = sec_schemes
        # Swagger 2.0 security definitions
        if not security_schemes:
            sec_defs = schema.get("securityDefinitions", {})
            if isinstance(sec_defs, dict):
                security_schemes = sec_defs

        return ApiSchemaMetadata(
            spec_version=spec_version,
            title=title,
            version=version,
            description=description,
            base_url=self.base_url,
            security_schemes=security_schemes,
        )

    def _extract_operations(
        self,
        schema: dict[str, Any],
        metadata: ApiSchemaMetadata,
    ) -> tuple[list[DiscoveredOperation], list[ApiContractFinding]]:
        operations: list[DiscoveredOperation] = []
        findings: list[ApiContractFinding] = []

        raw_paths = schema.get("paths", {})
        if not isinstance(raw_paths, dict):
            findings.append(
                ApiContractFinding(
                    rule_id="MALFORMED_OPENAPI_SCHEMA",
                    severity="HIGH",
                    title="Missing or Invalid 'paths' Object",
                    description="OpenAPI specification does not contain a valid 'paths' dictionary.",
                    recommendation="Ensure 'paths' is defined as a mapping of endpoints to operations.",
                )
            )
            return operations, findings

        root_security = schema.get("security", []) if isinstance(schema.get("security"), list) else []
        has_global_security = len(root_security) > 0 or len(metadata.security_schemes) > 0

        # Check weak security scheme declarations (e.g. basic auth over plaintext HTTP)
        for scheme_name, scheme_def in metadata.security_schemes.items():
            if isinstance(scheme_def, dict):
                stype = str(scheme_def.get("type", "")).lower()
                scheme = str(scheme_def.get("scheme", "")).lower()
                if (stype == "basic") or (stype == "http" and scheme == "basic"):
                    parsed_base = urlparse(self.base_url)
                    if parsed_base.scheme == "http":
                        findings.append(
                            ApiContractFinding(
                                rule_id="WEAK_AUTH_SCHEME",
                                severity="HIGH",
                                title=f"HTTP Basic Authentication Over Plaintext: {scheme_name}",
                                description=(
                                    f"Security scheme '{scheme_name}' declares Basic authentication, "
                                    f"but target base URL is plaintext HTTP ({self.base_url})."
                                ),
                                recommendation="Enforce HTTPS transport and replace Basic authentication with token-based authentication.",
                            )
                        )

        for path_key, path_item in raw_paths.items():
            if not isinstance(path_item, dict):
                continue

            normalized_path = "/" + path_key.strip().lstrip("/")

            for method_key, op_obj in path_item.items():
                lower_method = method_key.lower()
                if lower_method not in HTTP_METHODS or not isinstance(op_obj, dict):
                    continue

                method = lower_method.upper()
                summary = str(op_obj.get("summary", ""))
                description = str(op_obj.get("description", ""))
                op_id = op_obj.get("operationId")
                deprecated = bool(op_obj.get("deprecated", False))

                # Security declaration
                op_security = op_obj.get("security")
                if op_security is None:
                    # Inherits root security
                    effective_security = root_security
                    requires_auth = has_global_security
                elif isinstance(op_security, list):
                    effective_security = op_security
                    requires_auth = len(op_security) > 0
                else:
                    effective_security = []
                    requires_auth = False

                # Extract response content types
                content_types: list[str] = []
                responses = op_obj.get("responses", {})
                if isinstance(responses, dict):
                    for resp_obj in responses.values():
                        if isinstance(resp_obj, dict):
                            content_map = resp_obj.get("content", {})
                            if isinstance(content_map, dict):
                                content_types.extend(content_map.keys())
                # Swagger 2 produces
                produces = op_obj.get("produces") or schema.get("produces")
                if isinstance(produces, list):
                    content_types.extend(str(p) for p in produces)

                op = DiscoveredOperation(
                    path=normalized_path,
                    method=method,
                    operation_id=str(op_id) if op_id else None,
                    summary=summary,
                    description=description,
                    deprecated=deprecated,
                    security=effective_security,
                    requires_auth=requires_auth,
                    content_types=sorted(set(content_types)),
                )
                operations.append(op)

                # Check: Deprecated endpoint
                if deprecated:
                    findings.append(
                        ApiContractFinding(
                            rule_id="DEPRECATED_ENDPOINT_EXPOSED",
                            severity="LOW",
                            title=f"Deprecated API Endpoint Declared: {method} {normalized_path}",
                            description=(
                                f"Endpoint '{normalized_path}' is flagged as deprecated in the OpenAPI specification "
                                "but remains exposed."
                            ),
                            recommendation="Plan deprecation schedule, notify API consumers, and decommission retired routes.",
                            path=normalized_path,
                            method=method,
                            observed_value="deprecated=true",
                        )
                    )

                # Check: Sensitive operation missing authentication
                if not requires_auth and has_global_security:
                    path_lower = normalized_path.lower()
                    if any(keyword in path_lower for keyword in SENSITIVE_PATH_KEYWORDS):
                        findings.append(
                            ApiContractFinding(
                                rule_id="SECURITY_MISSING_ON_OPERATION",
                                severity="HIGH",
                                title=f"Missing Authentication on Sensitive Endpoint: {method} {normalized_path}",
                                description=(
                                    f"Operation {method} {normalized_path} appears sensitive but explicitly lacks "
                                    "or disables security schemes while other API endpoints enforce security."
                                ),
                                recommendation="Review operation security requirements and apply appropriate authentication schemes.",
                                path=normalized_path,
                                method=method,
                            )
                        )

        return operations, findings

    def _normalize_observed_endpoints(
        self,
        raw_endpoints: list[str] | list[dict[str, Any]],
    ) -> list[str]:
        results: set[str] = set()
        for item in raw_endpoints:
            if isinstance(item, str):
                path_or_url = item
            elif isinstance(item, dict):
                path_or_url = str(item.get("path") or item.get("url") or "")
            else:
                continue

            clean = path_or_url.strip()
            if not clean:
                continue

            norm = normalize_app_url(clean, base_url=self.base_url, allowed_host=self.target_domain)
            if norm and norm.is_same_origin:
                norm_path = "/" + norm.path.strip().lstrip("/")
                results.add(norm_path)
            elif clean.startswith("/"):
                results.add("/" + clean.lstrip("/"))
        return sorted(results)

    def _correlate_endpoints(
        self,
        documented_paths: list[str],
        observed_paths: list[str],
    ) -> tuple[list[str], list[str], list[ApiContractFinding]]:
        undocumented: list[str] = []
        findings: list[ApiContractFinding] = []

        # Compile path template patterns for documented paths
        compiled_patterns = [
            (doc_path, _path_template_to_regex(doc_path))
            for doc_path in documented_paths
        ]

        matched_doc_paths: set[str] = set()

        for obs_path in observed_paths:
            is_matched = False
            for doc_path, pattern in compiled_patterns:
                if doc_path == obs_path or pattern.match(obs_path):
                    is_matched = True
                    matched_doc_paths.add(doc_path)
                    break

            if not is_matched:
                # Check if it looks like an API route (e.g. /api/, /v1/, /graphql, or JSON endpoint)
                lower_obs = obs_path.lower()
                if any(lower_obs.startswith(prefix) for prefix in ("/api", "/v1", "/v2", "/v3", "/rest", "/graphql")):
                    undocumented.append(obs_path)
                    findings.append(
                        ApiContractFinding(
                            rule_id="UNDOCUMENTED_API_ENDPOINT",
                            severity="INFO",
                            title=f"Undocumented API Endpoint Observed: {obs_path}",
                            description=(
                                f"Endpoint '{obs_path}' was observed in crawled content or client scripts, "
                                "but does not match any route defined in the OpenAPI specification."
                            ),
                            recommendation="Review endpoint to confirm whether it is an intentional undocumented route or shadow API.",
                            path=obs_path,
                            observed_value=obs_path,
                        )
                    )

        unobserved = [doc_p for doc_p in documented_paths if doc_p not in matched_doc_paths]
        return sorted(undocumented), sorted(unobserved), findings

    async def _probe_operations(
        self,
        operations: list[DiscoveredOperation],
        start_time: float,
    ) -> tuple[list[OperationProbeResult], Literal["COMPLETE", "PARTIAL", "LIMIT_REACHED", "FAILED"], list[ApiContractFinding]]:
        probe_results: list[OperationProbeResult] = []
        probe_findings: list[ApiContractFinding] = []
        completeness: Literal["COMPLETE", "PARTIAL", "LIMIT_REACHED", "FAILED"] = "COMPLETE"

        probed_count = 0
        for op in operations:
            if time.monotonic() - start_time > self.limits.total_timeout:
                completeness = "PARTIAL"
                break

            if probed_count >= self.limits.max_endpoints_to_probe:
                completeness = "LIMIT_REACHED"
                break

            # Non-negotiable security rule: ONLY safe read-only methods allowed
            if op.method not in SAFE_READ_METHODS:
                # Mutation methods strictly blocked
                continue

            # If path contains placeholders ({id}), replace with benign "1"
            clean_path = re.sub(r"\{[^}]+\}", "1", op.path)
            full_url = urljoin(self.base_url + "/", clean_path.lstrip("/"))

            norm = normalize_app_url(full_url, base_url=self.base_url, allowed_host=self.target_domain)
            if not norm or not norm.is_same_origin:
                continue

            probed_count += 1
            try:
                response = await asyncio.to_thread(
                    self.http_client,
                    norm.sanitized_url,
                    method=op.method,
                    headers={"Accept": "application/json, */*"},
                    timeout=self.limits.per_request_timeout,
                    max_bytes=self.limits.max_response_bytes,
                )
                status_code = int(response.get("status_code", 0))
                headers = {k.lower(): str(v) for k, v in response.get("headers", {}).items()}
                content_type = headers.get("content-type", "")

                is_auth_required = status_code in (401, 403)

                item_findings: list[ApiContractFinding] = []
                # Auth enforcement mismatch check
                if op.requires_auth and status_code == 200:
                    # Sensitive operation expected auth, but returned 200
                    path_lower = op.path.lower()
                    if any(keyword in path_lower for keyword in SENSITIVE_PATH_KEYWORDS):
                        f = ApiContractFinding(
                            rule_id="AUTH_ENFORCEMENT_MISMATCH",
                            severity="MEDIUM",
                            title=f"Authentication Enforcement Mismatch: {op.method} {op.path}",
                            description=(
                                f"Specification declared that {op.method} {op.path} requires security, "
                                f"but unauthenticated probe returned HTTP 200."
                            ),
                            recommendation="Verify whether endpoint inadvertently permits unauthenticated access.",
                            path=op.path,
                            method=op.method,
                            observed_value=f"status_code={status_code}",
                            expected_value="401 or 403",
                        )
                        item_findings.append(f)
                        probe_findings.append(f)

                probe_results.append(
                    OperationProbeResult(
                        url=norm.sanitized_url,
                        method=op.method,
                        status_code=status_code,
                        content_type=content_type,
                        auth_required=is_auth_required,
                        findings=item_findings,
                    )
                )
            except (SafeRequestError, TimeoutError, Exception) as exc:
                logger.debug("Safe probe failed for %s %s: %s", op.method, full_url, exc)
                probe_results.append(
                    OperationProbeResult(
                        url=norm.sanitized_url,
                        method=op.method,
                        status_code=0,
                        content_type="",
                        auth_required=False,
                    )
                )

        return probe_results, completeness, probe_findings


async def collect_api_validation(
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
    schema_url = ctx.get("schema_url")
    schema_content = ctx.get("schema_content")
    observed_endpoints = ctx.get("observed_endpoints") or []
    probe_operations = bool(ctx.get("probe_operations", False))

    validator = ApiContractValidator(
        base_url=base_url,
        target_domain=target_domain,
        http_client=http_client,
    )

    result = await validator.validate(
        schema_content=schema_content,
        schema_url=schema_url,
        observed_endpoints=observed_endpoints,
        probe_operations=probe_operations,
    )

    return result.as_collector_outcome()
