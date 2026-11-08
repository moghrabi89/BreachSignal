"""Credential/breach intelligence provider adapters."""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any

from backend.collectors import hibp
from backend.config import Settings
from backend.providers.contracts import (
    CoverageState,
    EvidenceOrigin,
    ProviderKind,
    ProviderResult,
    ProviderStatus,
    aggregate_coverage,
)
from backend.providers.transport import ProviderTransportError, provider_http_request
from backend.security import SafeRequestError, safe_request

_SHA1_RE = re.compile(r"^[A-Fa-f0-9]{40}$")


def _local_evidence(domain: str, db: Any | None) -> ProviderResult:
    started = time.perf_counter()
    if db is None:
        return ProviderResult(
            provider="local-evidence",
            kind=ProviderKind.BREACH,
            status=ProviderStatus.UNAVAILABLE,
            coverage=CoverageState.UNVERIFIED,
            origin=EvidenceOrigin.LOCAL,
            notes="Database context is unavailable.",
        )
    threats, _ = db.list_threats(domain=domain, origin="ALL", limit=500, offset=0)
    stealers, _ = db.list_stealers(domain=domain, origin="ALL", limit=200, offset=0)
    breach_ids = [
        str(row.get("id"))
        for row in threats
        if "breach" in str(row.get("source", "")).lower()
        or "credential" in str(row.get("title", "")).lower()
    ]
    stealer_ids = [str(row.get("id")) for row in stealers]
    observed = bool(breach_ids or stealer_ids)
    return ProviderResult(
        provider="local-evidence",
        kind=ProviderKind.BREACH,
        status=ProviderStatus.READY,
        coverage=(
            CoverageState.VERIFIED_EXPOSURE
            if observed
            else CoverageState.PARTIAL_COVERAGE
        ),
        origin=EvidenceOrigin.LOCAL,
        authoritative=observed,
        evidence=[
            {
                "breach_finding_ids": breach_ids[:100],
                "stealer_record_ids": stealer_ids[:100],
                "breach_count": len(breach_ids),
                "stealer_count": len(stealer_ids),
            }
        ],
        notes=(
            "Company-owned persisted evidence contains exposure records."
            if observed
            else "No local exposure record exists; local absence is not authoritative clean evidence."
        ),
        duration_ms=(time.perf_counter() - started) * 1000,
    )


async def _hibp(domain: str, settings: Settings) -> ProviderResult:
    started = time.perf_counter()
    if not settings.hibp_api_key:
        return ProviderResult(
            provider="hibp",
            kind=ProviderKind.BREACH,
            status=ProviderStatus.DISABLED,
            coverage=CoverageState.UNVERIFIED,
            origin=EvidenceOrigin.EXTERNAL_OPTIONAL,
            notes="HIBP_API_KEY is not configured.",
        )
    outcome = await hibp.collect(domain, settings)
    details = dict(outcome.details or {})
    authoritative = bool(
        details.get("breaches_authoritative")
        and details.get("domain_search_authoritative")
    )
    if outcome.findings:
        coverage = CoverageState.VERIFIED_EXPOSURE
    elif outcome.status == "ok" and authoritative:
        coverage = CoverageState.NO_RESULTS
    elif outcome.status == "ok":
        coverage = CoverageState.PARTIAL_COVERAGE
    else:
        coverage = CoverageState.UNVERIFIED
    return ProviderResult(
        provider="hibp",
        kind=ProviderKind.BREACH,
        status=(
            ProviderStatus.READY
            if outcome.status == "ok"
            else ProviderStatus.DEGRADED
        ),
        coverage=coverage,
        origin=EvidenceOrigin.EXTERNAL_OPTIONAL,
        authoritative=authoritative,
        evidence=[
            {
                "findings": list(outcome.findings),
                "query_status": details,
            }
        ],
        notes=outcome.notes,
        duration_ms=(time.perf_counter() - started) * 1000,
    )


def _misp(domain: str, settings: Settings) -> ProviderResult:
    started = time.perf_counter()
    if not settings.misp_url or not settings.misp_api_key:
        return ProviderResult(
            "misp",
            ProviderKind.BREACH,
            ProviderStatus.DISABLED,
            CoverageState.UNVERIFIED,
            EvidenceOrigin.EXTERNAL_FREE,
            notes="MISP_URL/MISP_API_KEY are not configured.",
        )
    try:
        response = provider_http_request(
            settings.misp_url.rstrip("/") + "/attributes/restSearch",
            settings,
            method="POST",
            payload={
                "returnFormat": "json",
                "type": "domain",
                "value": domain,
                "limit": 100,
            },
            headers={"Authorization": settings.misp_api_key},
        )
        if response["status"] != 200:
            raise ProviderTransportError(f"MISP returned HTTP {response['status']}")
        data = json.loads(response["text"] or "{}")
        attrs: list[Any] = []
        if isinstance(data, list):
            attrs = data
        elif isinstance(data, dict):
            response_data = data.get("response")
            if isinstance(response_data, list):
                attrs = response_data
            elif isinstance(response_data, dict):
                response_attrs = response_data.get("Attribute", [])
                if isinstance(response_attrs, list):
                    attrs = response_attrs
            if not attrs:
                root_attrs = data.get("Attribute", [])
                if isinstance(root_attrs, list):
                    attrs = root_attrs
        evidence = [
            {
                "id": str(item.get("id", "")),
                "type": str(item.get("type", "")),
                "value": str(item.get("value", ""))[:253],
                "category": str(item.get("category", ""))[:120],
            }
            for item in attrs[:100]
            if isinstance(item, dict)
        ]
        return ProviderResult(
            "misp",
            ProviderKind.BREACH,
            ProviderStatus.READY,
            CoverageState.OBSERVED_EVIDENCE if evidence else CoverageState.PARTIAL_COVERAGE,
            EvidenceOrigin.EXTERNAL_FREE,
            authoritative=False,
            evidence=evidence,
            notes=(
                f"MISP returned {len(evidence)} matching indicator(s)."
                if evidence
                else "MISP returned no domain indicator; this is not authoritative clean evidence."
            ),
            duration_ms=(time.perf_counter() - started) * 1000,
        )
    except (ProviderTransportError, json.JSONDecodeError) as exc:
        return ProviderResult(
            "misp",
            ProviderKind.BREACH,
            ProviderStatus.ERROR,
            CoverageState.UNVERIFIED,
            EvidenceOrigin.EXTERNAL_FREE,
            notes=str(exc),
            duration_ms=(time.perf_counter() - started) * 1000,
        )


def _opencti(domain: str, settings: Settings) -> ProviderResult:
    started = time.perf_counter()
    if not settings.opencti_url or not settings.opencti_token:
        return ProviderResult(
            "opencti",
            ProviderKind.BREACH,
            ProviderStatus.DISABLED,
            CoverageState.UNVERIFIED,
            EvidenceOrigin.EXTERNAL_FREE,
            notes="OPENCTI_URL/OPENCTI_TOKEN are not configured.",
        )
    endpoint = settings.opencti_url.rstrip("/")
    if not endpoint.endswith("/graphql"):
        endpoint += "/graphql"
    query = (
        "query ProviderSearch($search: String!) {"
        " indicators(first: 50, search: $search) { edges { node { id name pattern confidence } } }"
        " }"
    )
    try:
        response = provider_http_request(
            endpoint,
            settings,
            method="POST",
            payload={"query": query, "variables": {"search": domain}},
            headers={"Authorization": f"Bearer {settings.opencti_token}"},
        )
        if response["status"] != 200:
            raise ProviderTransportError(f"OpenCTI returned HTTP {response['status']}")
        data = json.loads(response["text"] or "{}")
        edges = data.get("data", {}).get("indicators", {}).get("edges", []) or []
        evidence: list[dict[str, Any]] = []
        for edge in edges[:50]:
            node = edge.get("node", {}) if isinstance(edge, dict) else {}
            if not isinstance(node, dict):
                continue
            evidence.append(
                {
                    "id": str(node.get("id", "")),
                    "name": str(node.get("name", ""))[:200],
                    "pattern": str(node.get("pattern", ""))[:1000],
                    "confidence": int(node.get("confidence") or 0),
                }
            )
        return ProviderResult(
            "opencti",
            ProviderKind.BREACH,
            ProviderStatus.READY,
            CoverageState.OBSERVED_EVIDENCE if evidence else CoverageState.PARTIAL_COVERAGE,
            EvidenceOrigin.EXTERNAL_FREE,
            evidence=evidence,
            notes=(
                f"OpenCTI returned {len(evidence)} indicator(s)."
                if evidence
                else "OpenCTI returned no indicator; this is not authoritative clean evidence."
            ),
            duration_ms=(time.perf_counter() - started) * 1000,
        )
    except (ProviderTransportError, json.JSONDecodeError) as exc:
        return ProviderResult(
            "opencti",
            ProviderKind.BREACH,
            ProviderStatus.ERROR,
            CoverageState.UNVERIFIED,
            EvidenceOrigin.EXTERNAL_FREE,
            notes=str(exc),
            duration_ms=(time.perf_counter() - started) * 1000,
        )


async def collect_domain(
    domain: str,
    settings: Settings,
    *,
    db: Any | None,
    include_hibp: bool,
) -> tuple[list[ProviderResult], CoverageState]:
    selected = settings.breach_provider
    tasks: list[Any] = []
    results: list[ProviderResult] = []

    if selected in {"auto", "local", "hybrid"}:
        results.append(_local_evidence(domain, db))
        if settings.misp_url:
            tasks.append(asyncio.to_thread(_misp, domain, settings))
        if settings.opencti_url:
            tasks.append(asyncio.to_thread(_opencti, domain, settings))
    if include_hibp and selected in {"auto", "hibp", "hybrid"}:
        tasks.append(_hibp(domain, settings))
    if tasks:
        results.extend(await asyncio.gather(*tasks))
    return results, aggregate_coverage(results)


def check_pwned_password_sha1(sha1_hash: str, settings: Settings) -> ProviderResult:
    started = time.perf_counter()
    candidate = sha1_hash.strip().upper()
    if not settings.pwned_passwords_enabled:
        return ProviderResult(
            "pwned-passwords",
            ProviderKind.BREACH,
            ProviderStatus.DISABLED,
            CoverageState.UNVERIFIED,
            EvidenceOrigin.EXTERNAL_FREE,
            notes="PWNED_PASSWORDS_ENABLED=false",
        )
    if not _SHA1_RE.fullmatch(candidate):
        raise ValueError("sha1_hash must be exactly 40 hexadecimal characters")
    prefix, suffix = candidate[:5], candidate[5:]
    url = settings.pwned_passwords_url.rstrip("/") + "/" + prefix
    try:
        response = safe_request(
            url,
            headers={"Add-Padding": "true"},
            timeout=settings.provider_timeout_seconds,
            max_bytes=2_000_000,
            max_redirects=0,
            require_https=True,
        )
    except SafeRequestError as exc:
        return ProviderResult(
            "pwned-passwords",
            ProviderKind.BREACH,
            ProviderStatus.ERROR,
            CoverageState.UNVERIFIED,
            EvidenceOrigin.EXTERNAL_FREE,
            notes=f"Pwned Passwords query failed: {exc}",
            duration_ms=(time.perf_counter() - started) * 1000,
        )
    if int(response["status"]) != 200:
        return ProviderResult(
            "pwned-passwords",
            ProviderKind.BREACH,
            ProviderStatus.ERROR,
            CoverageState.UNVERIFIED,
            EvidenceOrigin.EXTERNAL_FREE,
            notes=f"Pwned Passwords returned HTTP {response['status']}",
            duration_ms=(time.perf_counter() - started) * 1000,
        )
    count = 0
    for line in response["text"].splitlines():
        if ":" not in line:
            continue
        returned_suffix, raw_count = line.split(":", 1)
        if returned_suffix.strip().upper() == suffix:
            try:
                count = int(raw_count.strip())
            except ValueError:
                count = 0
            break
    return ProviderResult(
        "pwned-passwords",
        ProviderKind.BREACH,
        ProviderStatus.READY,
        CoverageState.VERIFIED_EXPOSURE if count > 0 else CoverageState.NO_RESULTS,
        EvidenceOrigin.EXTERNAL_FREE,
        authoritative=True,
        evidence=[{"pwned_count": count, "hash_prefix": prefix}],
        notes=(
            f"Hash observed {count} time(s) in Pwned Passwords."
            if count
            else "Hash prefix query completed and the SHA-1 suffix was not present."
        ),
        duration_ms=(time.perf_counter() - started) * 1000,
    )
