"""Authenticated Application Mapper Worker for BreachSignal v1.4.0.

Discovers application topology under specific authenticated personas
through bounded, safe HTTP inspection without state-changing operations
or unauthorized form submissions.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

from backend.adaptive.app_contracts import normalize_app_url
from backend.adaptive.auth_nav import (
    AuthenticatedNavigationContext,
    RequestClass,
    compute_response_fingerprint,
)
from backend.collectors.base import CollectorOutcome
from backend.security import SafeRequestError, safe_request

logger = logging.getLogger(__name__)

NAME = "AuthenticatedApplicationMapper"


@dataclass(frozen=True)
class AuthMappingLimits:
    max_pages: int = 20
    max_depth: int = 2
    max_redirects: int = 3
    max_response_bytes: int = 262_144  # 256KB
    per_request_timeout: float = 5.0
    total_timeout: float = 30.0


class _AuthHtmlParser(HTMLParser):
    """Safe streaming HTML parser extracting authenticated topology signals."""

    def __init__(self) -> None:
        super().__init__()
        self.title: str = ""
        self._in_title: bool = False
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None
        self.role_elements: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_dict = {k.lower(): (v or "").strip() for k, v in attrs}

        if tag.lower() == "title":
            self._in_title = True

        # Extract links
        if tag.lower() == "a" and "href" in attr_dict:
            href = attr_dict["href"]
            if href and not href.startswith(("javascript:", "mailto:", "tel:", "#")):
                self.links.append(href)

        # Extract role-indicative elements (e.g. data-role, data-permission, admin buttons)
        for k, v in attr_dict.items():
            if "role" in k or "permission" in k or "admin" in v.lower():
                self.role_elements.append(f"{tag}[{k}={v}]")

        # Extract forms (inventoried only, never submitted)
        if tag.lower() == "form":
            action = attr_dict.get("action", "")
            method = attr_dict.get("method", "GET").upper()
            self._current_form = {
                "action": action,
                "method": method,
                "inputs": [],
                "id": attr_dict.get("id"),
                "name": attr_dict.get("name"),
            }

        elif self._current_form is not None and tag.lower() in ("input", "textarea", "select", "button"):
            input_type = attr_dict.get("type", "text" if tag.lower() == "input" else tag.lower()).lower()
            name = attr_dict.get("name", "")
            self._current_form["inputs"].append({
                "tag": tag.lower(),
                "name": name,
                "type": input_type,
                "required": "required" in attr_dict,
            })

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False
        elif tag.lower() == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title and not self.title:
            self.title = data.strip()


@dataclass
class AuthenticatedMappingResult:
    target: str
    persona_id: str
    persona_role: str
    pages: list[dict[str, Any]] = field(default_factory=list)
    routes: list[dict[str, Any]] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    session_bound_resources: list[dict[str, Any]] = field(default_factory=list)
    role_elements: list[str] = field(default_factory=list)
    duration_ms: float = 0.0
    status: str = "COMPLETED"

    def as_collector_outcome(self) -> CollectorOutcome:
        findings = []
        for form in self.forms:
            if form.get("mutation_class") == RequestClass.MUTATION_CAPABLE.value:
                findings.append({
                    "id": f"mut-op-{hash(form.get('action')) % 1000000}",
                    "title": f"Mutation-capable form observed: {form.get('action')}",
                    "severity": "INFO",
                    "confidence": 1.0,
                    "details": form,
                })

        return CollectorOutcome(
            name=NAME,
            layer=8,
            status="ok" if self.status == "COMPLETED" else "partial",
            data_origin="LIVE",
            findings=findings,
            details={
                "target": self.target,
                "persona_id": self.persona_id,
                "persona_role": self.persona_role,
                "pages_count": len(self.pages),
                "routes_count": len(self.routes),
                "forms_count": len(self.forms),
                "pages": self.pages,
                "routes": self.routes,
                "forms": self.forms,
                "session_bound_resources": self.session_bound_resources,
                "role_elements": self.role_elements,
                "duration_ms": self.duration_ms,
            },
        )


class AuthenticatedApplicationMapper:
    """Performs safe, bounded, authenticated application discovery."""

    def __init__(
        self,
        nav_context: AuthenticatedNavigationContext,
        limits: AuthMappingLimits | None = None,
        http_client: Callable[..., Any] | None = None,
    ) -> None:
        self.nav_ctx = nav_context
        self.limits = limits or AuthMappingLimits()
        self.http_client = http_client or safe_request

    async def map_application(self, start_url: str) -> AuthenticatedMappingResult:
        start_time = time.monotonic()
        target = self.nav_ctx.target_domain
        persona_id = self.nav_ctx.persona_id
        persona_role = self.nav_ctx.persona_role.value

        if not self.nav_ctx.is_url_in_scope(start_url):
            return AuthenticatedMappingResult(
                target=target,
                persona_id=persona_id,
                persona_role=persona_role,
                status="TARGET_OUT_OF_SCOPE",
            )

        queue: deque[tuple[str, int]] = deque([(start_url, 0)])
        visited: set[str] = set()
        pages: list[dict[str, Any]] = []
        routes: dict[str, dict[str, Any]] = {}
        forms: list[dict[str, Any]] = []
        session_bound: list[dict[str, Any]] = []
        all_role_elements: set[str] = set()

        deadline = start_time + self.limits.total_timeout

        while queue and len(visited) < self.limits.max_pages:
            if time.monotonic() > deadline:
                break

            current_url, depth = queue.popleft()
            norm = normalize_app_url(current_url, allowed_host=target)
            if not norm or not norm.is_same_origin:
                continue

            normalized_url = str(norm.sanitized_url)
            identity_url = str(norm.identity_url)

            if identity_url in visited:
                continue

            visited.add(identity_url)

            try:
                headers = self.nav_ctx.build_navigation_headers(normalized_url)
            except Exception as e:
                logger.warning(f"Could not build auth headers for {normalized_url}: {e}")
                continue

            try:
                # Safe HTTP GET probe (strictly non-mutating)
                resp = await asyncio.to_thread(
                    self.http_client,
                    normalized_url,
                    method="GET",
                    headers=headers,
                    timeout=self.limits.per_request_timeout,
                    max_bytes=self.limits.max_response_bytes,
                    max_redirects=self.limits.max_redirects,
                )
            except SafeRequestError as e:
                logger.debug(f"Navigation request blocked or failed for {normalized_url}: {e}")
                continue
            except Exception as e:
                logger.debug(f"Request failed for {normalized_url}: {e}")
                continue

            # Handle both dict responses from safe_request and MockResponse objects
            if isinstance(resp, dict):
                status_code = int(resp.get("status") or resp.get("status_code") or 0)
                resp_headers = resp.get("headers") or {}
                text_body = str(resp.get("text") or "")
                raw_body = resp.get("body") or text_body.encode("utf-8")
            else:
                status_code = getattr(resp, "status_code", 0)
                resp_headers = getattr(resp, "headers", {})
                text_body = getattr(resp, "text", "")
                raw_body = getattr(resp, "content", b"")

            # Record route
            parsed = urlparse(normalized_url)
            route_path = parsed.path or "/"
            if route_path not in routes:
                routes[route_path] = {
                    "path": route_path,
                    "method": "GET",
                    "status_code": status_code,
                    "session_bound": True,
                    "persona_role": persona_role,
                }

            # Parse HTML if applicable
            content_type = str(resp_headers.get("content-type") or "").lower()
            if "html" in content_type:
                parser = _AuthHtmlParser()
                try:
                    parser.feed(text_body[: self.limits.max_response_bytes])
                except Exception:
                    pass

                page_rec = {
                    "url": normalized_url,
                    "title": parser.title,
                    "status_code": status_code,
                    "depth": depth,
                    "links_count": len(parser.links),
                    "forms_count": len(parser.forms),
                    "fingerprint": compute_response_fingerprint(text_body.encode("utf-8")),
                }
                pages.append(page_rec)
                all_role_elements.update(parser.role_elements)

                # Process forms with mutation boundary classification
                for form in parser.forms:
                    form_action = form.get("action") or normalized_url
                    full_action = urljoin(normalized_url, str(form_action))
                    method = str(form.get("method") or "GET").upper()
                    mut_class = (
                        RequestClass.MUTATION_CAPABLE.value
                        if method in ("POST", "PUT", "PATCH", "DELETE")
                        else RequestClass.SAFE_NAVIGATION.value
                    )
                    form_data = {
                        "page_url": normalized_url,
                        "action": full_action,
                        "method": method,
                        "inputs": form.get("inputs", []),
                        "mutation_class": mut_class,
                        "policy_requirement": "ACTION_REQUIRES_POLICY" if mut_class == RequestClass.MUTATION_CAPABLE.value else "SAFE",
                    }
                    forms.append(form_data)

                # Queue valid same-origin links if depth permitted
                if depth < self.limits.max_depth:
                    for link in parser.links:
                        full_link = urljoin(normalized_url, str(link))
                        if self.nav_ctx.is_url_in_scope(full_link):
                            norm_link = normalize_app_url(full_link, allowed_host=target)
                            if norm_link and norm_link.identity_url not in visited:
                                queue.append((str(norm_link.sanitized_url), depth + 1))

            else:
                # Non-HTML route (JSON or binary endpoint)
                pages.append({
                    "url": normalized_url,
                    "title": "",
                    "status_code": status_code,
                    "depth": depth,
                    "links_count": 0,
                    "forms_count": 0,
                    "content_type": content_type,
                    "fingerprint": compute_response_fingerprint(bytes(raw_body)[: self.limits.max_response_bytes]),
                })
                session_bound.append({
                    "url": normalized_url,
                    "content_type": content_type,
                    "persona_role": persona_role,
                })

        duration = (time.monotonic() - start_time) * 1000.0
        return AuthenticatedMappingResult(
            target=target,
            persona_id=persona_id,
            persona_role=persona_role,
            pages=pages,
            routes=list(routes.values()),
            forms=forms,
            session_bound_resources=session_bound,
            role_elements=sorted(all_role_elements),
            duration_ms=round(duration, 2),
            status="COMPLETED",
        )


async def collect_auth_app_mapping(
    target: str,
    settings: Any = None,
    *,
    context: dict[str, Any] | None = None,
    http_client: Any = None,
    timeout_seconds: float = 30.0,
) -> CollectorOutcome:
    """Async collector adapter for AuthenticatedApplicationMapper."""
    clean_target = target.strip()
    if clean_target.startswith(("http://", "https://")):
        parsed = urlparse(clean_target)
        target_domain = parsed.hostname or clean_target
        base_url = clean_target
    else:
        target_domain = clean_target
        base_url = f"https://{clean_target}"

    ctx = context or {}
    nav_ctx = ctx.get("nav_context")
    if not isinstance(nav_ctx, AuthenticatedNavigationContext):
        from backend.adaptive.auth_context import create_anonymous_context
        ac = ctx.get("auth_context")
        if not ac:
            ac = create_anonymous_context(target_domain)
        nav_ctx = AuthenticatedNavigationContext.create(ac)

    limits = ctx.get("limits") or AuthMappingLimits(total_timeout=float(timeout_seconds))
    mapper = AuthenticatedApplicationMapper(
        nav_context=nav_ctx,
        limits=limits,
        http_client=http_client,
    )
    result = await mapper.map_application(base_url)
    return result.as_collector_outcome()
