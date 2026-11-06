"""Passive Application Mapper Worker for BreachSignal.

Discovers application topology (pages, endpoints, forms, scripts, OpenAPI specs, auth surfaces)
through bounded, safe HTTP inspection without state-changing operations or offensive fuzzing.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Literal
from urllib.parse import urlparse

from backend.adaptive.app_contracts import (
    DiscoveredAuthSurfacePayload,
    DiscoveredEndpointPayload,
    DiscoveredFormPayload,
    DiscoveredOpenApiPayload,
    DiscoveredPagePayload,
    DiscoveredScriptPayload,
    FormInput,
    MappingFailurePayload,
    normalize_app_url,
)
from backend.collectors.base import CollectorOutcome
from backend.security import SafeRequestError, safe_request

logger = logging.getLogger(__name__)

NAME = "ApplicationMapper"

# Bounded regex patterns for static JavaScript endpoint extraction
_JS_FETCH_RE = re.compile(r"""(?:fetch|axios(?:\.[a-z]+)?)\s*\(\s*['"]([^'"]+)['"]""", re.IGNORECASE)
_JS_HTTP_VERBS_RE = re.compile(r"""\.(?:get|post|put|delete|head|options)\s*\(\s*['"]([^'"]+)['"]""", re.IGNORECASE)
_JS_API_PATH_RE = re.compile(r"""['"](/(?:api|v[0-9]+|rest|graphql|oauth|auth)/[a-zA-Z0-9_\-./]+)['"]""", re.IGNORECASE)
_JS_WS_RE = re.compile(r"""['"](wss?://[^\s'"]+)['"]""", re.IGNORECASE)

OPENAPI_CANDIDATE_PATHS = (
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/api/openapi.json",
    "/docs",
)


@dataclass(frozen=True)
class MappingLimits:
    max_pages: int = 15
    max_depth: int = 2
    max_scripts: int = 10
    max_endpoints: int = 50
    max_response_bytes: int = 262_144  # 256KB
    per_request_timeout: float = 5.0
    total_mapping_timeout: float = 30.0


class _PageHtmlParser(HTMLParser):
    """Safe streaming HTML parser extracting topology signals."""

    def __init__(self) -> None:
        super().__init__()
        self.title: str = ""
        self._in_title: bool = False
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None
        self.meta_refresh: str | None = None
        self.openapi_hints: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_dict = {k.lower(): (v or "").strip() for k, v in attrs}
        tag_lower = tag.lower()

        if tag_lower == "title":
            self._in_title = True
        elif tag_lower == "a":
            href = attr_dict.get("href")
            if href:
                self.links.append(href)
        elif tag_lower == "script":
            src = attr_dict.get("src")
            if src:
                self.scripts.append(src)
        elif tag_lower == "link":
            href = attr_dict.get("href")
            rel = attr_dict.get("rel", "").lower()
            mime = attr_dict.get("type", "").lower()
            if href:
                if "openapi" in mime or "swagger" in mime or "service-desc" in rel:
                    self.openapi_hints.append(href)
                elif rel in ("alternate", "canonical"):
                    self.links.append(href)
        elif tag_lower == "form":
            self._current_form = {
                "action": attr_dict.get("action", ""),
                "method": (attr_dict.get("method") or "GET").upper(),
                "inputs": [],
            }
        elif tag_lower == "input" and self._current_form is not None:
            inp_name = attr_dict.get("name", "")
            inp_type = (attr_dict.get("type") or "text").lower()
            required = "required" in attr_dict
            self._current_form["inputs"].append(
                FormInput(name=inp_name, type=inp_type, required=required)
            )
        elif tag_lower == "meta":
            http_equiv = attr_dict.get("http-equiv", "").lower()
            content = attr_dict.get("content", "")
            if http_equiv == "refresh" and "url=" in content.lower():
                try:
                    parts = content.split("url=", 1)
                    if len(parts) == 2:
                        self.meta_refresh = parts[1].strip("'\" ;")
                except Exception:
                    pass

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower == "title":
            self._in_title = False
        elif tag_lower == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data.strip()


@dataclass
class MappingResult:
    target: str
    pages: list[DiscoveredPagePayload] = field(default_factory=list)
    endpoints: list[DiscoveredEndpointPayload] = field(default_factory=list)
    forms: list[DiscoveredFormPayload] = field(default_factory=list)
    scripts: list[DiscoveredScriptPayload] = field(default_factory=list)
    openapi_docs: list[DiscoveredOpenApiPayload] = field(default_factory=list)
    auth_surfaces: list[DiscoveredAuthSurfacePayload] = field(default_factory=list)
    failures: list[MappingFailurePayload] = field(default_factory=list)
    completeness: Literal["COMPLETE", "PARTIAL", "LIMIT_REACHED", "FAILED"] = "COMPLETE"
    stats: dict[str, Any] = field(default_factory=dict)

    def as_collector_outcome(self, layer: int = 1) -> CollectorOutcome:
        """Convert mapping results into standard CollectorOutcome for pipeline ingestion."""
        status = "live"
        if self.completeness == "FAILED":
            status = "error"
        elif not self.pages and not self.endpoints:
            status = "skipped"

        total_findings = (
            len(self.pages)
            + len(self.endpoints)
            + len(self.forms)
            + len(self.scripts)
            + len(self.openapi_docs)
            + len(self.auth_surfaces)
        )

        details = {
            "target": self.target,
            "completeness": self.completeness,
            "total_findings": total_findings,
            "stats": self.stats,
            "pages_count": len(self.pages),
            "endpoints_count": len(self.endpoints),
            "forms_count": len(self.forms),
            "scripts_count": len(self.scripts),
            "openapi_count": len(self.openapi_docs),
            "auth_surfaces_count": len(self.auth_surfaces),
            "failures_count": len(self.failures),
            "pages": [p.model_dump() for p in self.pages],
            "endpoints": [e.model_dump() for e in self.endpoints],
            "forms": [f.model_dump() for f in self.forms],
            "scripts": [s.model_dump() for s in self.scripts],
            "openapi_docs": [o.model_dump() for o in self.openapi_docs],
            "auth_surfaces": [a.model_dump() for a in self.auth_surfaces],
            "failures": [fl.model_dump() for fl in self.failures],
        }

        notes = (
            f"Mapped {len(self.pages)} pages, {len(self.endpoints)} endpoints, "
            f"{len(self.forms)} forms, {len(self.openapi_docs)} OpenAPI documents ({self.completeness})."
        )

        return CollectorOutcome(
            name="ApplicationMapper",
            layer=layer,
            status=status,
            data_origin="LIVE",
            findings=[],
            details=details,
            notes=notes,
        )


HttpClient = Callable[..., dict[str, Any]]


class ApplicationMapper:
    """Safe, bounded application crawler & topology extractor."""

    def __init__(
        self,
        limits: MappingLimits | None = None,
        http_client: HttpClient | None = None,
    ) -> None:
        self.limits = limits or MappingLimits()
        self._http_client = http_client or safe_request

    def map_target(
        self,
        target: str,
        *,
        is_cancelled: Callable[[], bool] | None = None,
    ) -> MappingResult:
        """Execute bounded passive mapping on the given target domain or URL."""
        start_time = time.monotonic()
        clean_target = target.strip().lower()

        # Determine seed URL
        if clean_target.startswith(("http://", "https://")):
            parsed_seed = urlparse(clean_target)
            target_host = parsed_seed.hostname or clean_target
            seed_url = clean_target
        else:
            target_host = clean_target
            seed_url = f"https://{clean_target}"

        result = MappingResult(target=target_host)
        crawled_urls: set[str] = set()
        seen_endpoints: set[tuple[str, str]] = set()  # (method, path)
        seen_scripts: set[str] = set()
        frontier: deque[tuple[str, int]] = deque([(seed_url, 0)])

        limits_reached = False
        was_cancelled = False

        while frontier:
            if is_cancelled and is_cancelled():
                was_cancelled = True
                break

            if time.monotonic() - start_time >= self.limits.total_mapping_timeout:
                result.failures.append(
                    MappingFailurePayload(
                        target=target_host,
                        source_url=seed_url,
                        error_type="TIMEOUT",
                        message=f"Total mapping timeout of {self.limits.total_mapping_timeout}s exceeded.",
                    )
                )
                limits_reached = True
                break

            if len(result.pages) >= self.limits.max_pages:
                limits_reached = True
                break

            current_url, depth = frontier.popleft()
            norm = normalize_app_url(current_url, allowed_host=target_host)
            if not norm or not norm.is_same_origin:
                continue

            if norm.identity_url in crawled_urls:
                continue
            crawled_urls.add(norm.identity_url)

            # Perform bounded GET request
            try:
                response = self._http_client(
                    norm.sanitized_url,
                    method="GET",
                    timeout=self.limits.per_request_timeout,
                    max_bytes=self.limits.max_response_bytes,
                )
            except SafeRequestError as exc:
                err_msg = str(exc)
                err_type: Literal["SSRF_BLOCKED", "CONNECTION_ERROR", "TIMEOUT"] = (
                    "SSRF_BLOCKED" if "Destination resolves to a non-public" in err_msg or "Reserved" in err_msg
                    else "TIMEOUT" if "timeout" in err_msg.lower()
                    else "CONNECTION_ERROR"
                )
                result.failures.append(
                    MappingFailurePayload(
                        target=target_host,
                        source_url=norm.sanitized_url,
                        error_type=err_type,
                        message=err_msg,
                    )
                )
                continue
            except Exception as exc:
                result.failures.append(
                    MappingFailurePayload(
                        target=target_host,
                        source_url=norm.sanitized_url,
                        error_type="CONNECTION_ERROR",
                        message=f"Request failed: {exc}",
                    )
                )
                continue

            status = response.get("status", 0)
            headers = response.get("headers") or {}
            content_type = str(headers.get("content-type", "")).lower()
            body_text = str(response.get("text") or "")
            final_url = str(response.get("url") or norm.sanitized_url)

            # Record page observation
            parser = _PageHtmlParser()
            try:
                parser.feed(body_text)
            except Exception:
                pass  # HTML parser errors are non-fatal, continue with partial findings

            page_payload = DiscoveredPagePayload(
                target=target_host,
                source_url=norm.sanitized_url,
                discovered_url=final_url,
                status_code=status,
                content_type=content_type,
                title=parser.title,
                links_count=len(parser.links),
                forms_count=len(parser.forms),
                scripts_count=len(parser.scripts),
            )
            result.pages.append(page_payload)

            # Record page itself as an endpoint
            endpoint_key = ("GET", norm.path)
            if endpoint_key not in seen_endpoints and len(result.endpoints) < self.limits.max_endpoints:
                seen_endpoints.add(endpoint_key)
                result.endpoints.append(
                    DiscoveredEndpointPayload(
                        target=target_host,
                        source_url=final_url,
                        discovered_url=final_url,
                        method="GET",
                        path=norm.path,
                        content_type=content_type,
                        status_code=status,
                        is_api="json" in content_type,
                    )
                )

            # Process discovered forms
            for f in parser.forms:
                action = f.get("action") or norm.path
                norm_action = normalize_app_url(action, base_url=final_url, allowed_host=target_host)
                action_url = norm_action.sanitized_url if norm_action else action
                action_path = norm_action.path if norm_action else action
                f_method = f.get("method", "GET").upper()
                inputs = f.get("inputs", [])

                has_pw = any(inp.type == "password" for inp in inputs)
                has_file = any(inp.type == "file" for inp in inputs)
                is_auth = has_pw or any(token in action.lower() for token in ("login", "signin", "auth"))

                result.forms.append(
                    DiscoveredFormPayload(
                        target=target_host,
                        source_url=final_url,
                        action_url=action_url,
                        method=f_method,
                        inputs=inputs,
                        has_password_field=has_pw,
                        has_file_upload=has_file,
                        is_auth_surface=is_auth,
                    )
                )

                if is_auth:
                    result.auth_surfaces.append(
                        DiscoveredAuthSurfacePayload(
                            target=target_host,
                            source_url=final_url,
                            auth_type="LOGIN_FORM",
                            login_url=final_url,
                            form_action=action_url,
                            indicators=["password_input"] if has_pw else ["auth_action"],
                        )
                    )

                # Record form action endpoint
                f_endpoint_key = (f_method, action_path)
                if (
                    norm_action
                    and norm_action.is_same_origin
                    and f_endpoint_key not in seen_endpoints
                    and len(result.endpoints) < self.limits.max_endpoints
                ):
                    seen_endpoints.add(f_endpoint_key)
                    result.endpoints.append(
                        DiscoveredEndpointPayload(
                            target=target_host,
                            source_url=final_url,
                            discovered_url=action_url,
                            method=f_method,
                            path=action_path,
                            requires_auth_hint=is_auth,
                        )
                    )

            # Process discovered scripts
            for script_src in parser.scripts:
                norm_script = normalize_app_url(script_src, base_url=final_url, allowed_host=target_host)
                if not norm_script:
                    continue
                if norm_script.identity_url in seen_scripts:
                    continue
                seen_scripts.add(norm_script.identity_url)

                extracted_eps: list[tuple[str, str, str]] = []
                # Fetch same-origin scripts if within limits to extract API references
                if (
                    norm_script.is_same_origin
                    and len(result.scripts) < self.limits.max_scripts
                    and time.monotonic() - start_time < self.limits.total_mapping_timeout
                ):
                    try:
                        js_resp = self._http_client(
                            norm_script.sanitized_url,
                            method="GET",
                            timeout=self.limits.per_request_timeout,
                            max_bytes=self.limits.max_response_bytes,
                        )
                        js_text = str(js_resp.get("text") or "")
                        extracted_eps = self._extract_endpoints_from_js(js_text, target_host, final_url)
                        for ep_method, ep_path, ep_url in extracted_eps:
                            ep_key = (ep_method, ep_path)
                            if ep_key not in seen_endpoints and len(result.endpoints) < self.limits.max_endpoints:
                                seen_endpoints.add(ep_key)
                                result.endpoints.append(
                                    DiscoveredEndpointPayload(
                                        target=target_host,
                                        source_url=norm_script.sanitized_url,
                                        discovered_url=ep_url,
                                        method=ep_method,
                                        path=ep_path,
                                        is_api=True,
                                    )
                                )
                    except Exception:
                        pass

                result.scripts.append(
                    DiscoveredScriptPayload(
                        target=target_host,
                        source_url=final_url,
                        script_url=norm_script.sanitized_url,
                        is_external=not norm_script.is_same_origin,
                        endpoints_referenced=[f"{m} {p}" for m, p, _ in extracted_eps],
                    )
                )

            # Check explicit OpenAPI hints from HTML links
            for o_hint in parser.openapi_hints:
                norm_o = normalize_app_url(o_hint, base_url=final_url, allowed_host=target_host)
                if norm_o and norm_o.is_same_origin:
                    self._probe_openapi_endpoint(norm_o.sanitized_url, target_host, result)

            # Enqueue links for next depth level
            if depth < self.limits.max_depth:
                all_links = parser.links[:]
                if parser.meta_refresh:
                    all_links.append(parser.meta_refresh)
                for link in all_links:
                    norm_link = normalize_app_url(link, base_url=final_url, allowed_host=target_host)
                    if (
                        norm_link
                        and norm_link.is_same_origin
                        and norm_link.identity_url not in crawled_urls
                    ):
                        frontier.append((norm_link.sanitized_url, depth + 1))

        # Probe bounded OpenAPI candidates if none discovered so far
        if not result.openapi_docs and time.monotonic() - start_time < self.limits.total_mapping_timeout:
            for candidate in OPENAPI_CANDIDATE_PATHS:
                cand_url = f"https://{target_host}{candidate}"
                if self._probe_openapi_endpoint(cand_url, target_host, result):
                    break

        # Compute completion status
        duration = round(time.monotonic() - start_time, 3)
        result.stats = {
            "duration_seconds": duration,
            "pages_crawled": len(crawled_urls),
            "pages_discovered": len(result.pages),
            "endpoints_discovered": len(result.endpoints),
            "forms_discovered": len(result.forms),
            "scripts_inspected": len(result.scripts),
            "openapi_specs_found": len(result.openapi_docs),
            "auth_surfaces_found": len(result.auth_surfaces),
            "limits_reached": limits_reached,
        }

        if was_cancelled:
            result.completeness = "PARTIAL"
        elif not result.pages and result.failures:
            result.completeness = "FAILED"
        elif limits_reached:
            result.completeness = "LIMIT_REACHED"
        elif result.failures:
            result.completeness = "PARTIAL"
        else:
            result.completeness = "COMPLETE"

        return result

    def _extract_endpoints_from_js(
        self,
        js_code: str,
        target_host: str,
        base_url: str,
    ) -> list[tuple[str, str, str]]:
        """Safely extract API routes from JavaScript string literals without executing code."""
        findings: list[tuple[str, str, str]] = []
        candidates: set[tuple[str, str]] = set()

        for match in _JS_FETCH_RE.finditer(js_code):
            candidates.add(("GET", match.group(1)))
        for match in _JS_HTTP_VERBS_RE.finditer(js_code):
            candidates.add(("GET", match.group(1)))
        for match in _JS_API_PATH_RE.finditer(js_code):
            candidates.add(("GET", match.group(1)))

        for method, raw_path in candidates:
            # Ignore template literal placeholders or obvious non-paths
            if "$" in raw_path or "{" in raw_path or " " in raw_path:
                continue
            norm = normalize_app_url(raw_path, base_url=base_url, allowed_host=target_host)
            if norm and norm.is_same_origin:
                findings.append((method, norm.path, norm.sanitized_url))

        return findings

    def _probe_openapi_endpoint(
        self,
        url: str,
        target_host: str,
        result: MappingResult,
    ) -> bool:
        """Check if an endpoint exposes a valid OpenAPI/Swagger schema."""
        try:
            resp = self._http_client(
                url,
                method="GET",
                timeout=self.limits.per_request_timeout,
                max_bytes=self.limits.max_response_bytes,
            )
            if resp.get("status") == 200:
                text = str(resp.get("text") or "")
                data = json.loads(text)
                if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
                    version = str(data.get("openapi") or data.get("swagger") or "2.0")
                    info = data.get("info") or {}
                    title = str(info.get("title") or "OpenAPI Spec")
                    paths = data.get("paths") or {}
                    result.openapi_docs.append(
                        DiscoveredOpenApiPayload(
                            target=target_host,
                            source_url=url,
                            schema_url=url,
                            spec_version=version,
                            title=title,
                            endpoints_count=len(paths),
                        )
                    )
                    return True
        except Exception:
            pass
        return False


async def collect_app_mapping(
    domain: str,
    settings: Any = None,
    *,
    timeout_seconds: float = 30.0,
    http_client: HttpClient | None = None,
) -> CollectorOutcome:
    """Async collector entry point for Adaptive Intelligence execution."""
    limits = MappingLimits(total_mapping_timeout=float(timeout_seconds))
    mapper = ApplicationMapper(limits=limits, http_client=http_client)
    res = await asyncio.to_thread(mapper.map_target, domain)
    return res.as_collector_outcome()

