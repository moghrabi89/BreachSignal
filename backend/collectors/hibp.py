"""
Optional live Have I Been Pwned (HIBP) API v3 collector.

Queries the official HIBP API v3 (https://haveibeenpwned.com/API/v3) for:
1. Public data breaches associated with the target domain:
   GET /api/v3/breaches?domain={domain}
2. Breached email accounts across the domain (if HIBP domain search is verified/subscribed):
   GET /api/v3/breacheddomain/{domain}

Requires ``HIBP_API_KEY`` and a descriptive User-Agent header per HIBP v3 specifications.
When no API key is configured, the collector is reported as ``skipped`` rather than
fabricating results.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any
from urllib.parse import quote_plus

from backend.collectors.base import CollectorOutcome, build_finding
from backend.config import Settings
from backend.models import SeverityLevel, ThreatSource
from backend.security import SafeRequestError, safe_request

logger = logging.getLogger("BreachSignal.Collectors.HIBP")

# pragma: no cover - requires external network (HIBP API); behavioral tests mock safe_request
LAYER = 4
NAME = "Have I Been Pwned (live)"
HIBP_BASE_URL = "https://haveibeenpwned.com/api/v3"
USER_AGENT = "BreachSignal-CTI/1.1.0 (+https://breachsignal.local)"


def _query_domain_breaches(domain: str, api_key: str, timeout: float) -> list[dict[str, Any]]:
    """Retrieve public breaches where the target domain is recorded as breached."""
    encoded_domain = quote_plus(domain)
    url = f"{HIBP_BASE_URL}/breaches?domain={encoded_domain}"
    response = safe_request(
        url,
        method="GET",
        headers={
            "hibp-api-key": api_key,
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        },
        timeout=timeout,
        max_bytes=1_048_576,
        max_redirects=0,
    )
    if response["status"] == 401:
        raise SafeRequestError("HIBP rejected the configured API key (401)")
    if response["status"] == 429:
        raise SafeRequestError("HIBP rate limit exceeded (429)")
    if response["status"] == 404:
        return []
    if response["status"] != 200:
        raise SafeRequestError(f"HIBP breaches endpoint returned HTTP {response['status']}")

    try:
        data = json.loads(response["text"])
        return data if isinstance(data, list) else []
    except json.JSONDecodeError as exc:
        raise SafeRequestError("Failed to parse HIBP response as JSON") from exc


def _query_domain_search(domain: str, api_key: str, timeout: float) -> dict[str, list[str]]:
    """Retrieve breached email aliases via HIBP Domain Search.

    Returns a dict mapping {alias: [breaches]}. Returns an empty dict if the domain
    search is unverified (403), not found (404), or empty.
    """
    encoded_domain = quote_plus(domain)
    url = f"{HIBP_BASE_URL}/breacheddomain/{encoded_domain}"
    try:
        response = safe_request(
            url,
            method="GET",
            headers={
                "hibp-api-key": api_key,
                "User-Agent": USER_AGENT,
                "Accept": "application/json",
            },
            timeout=timeout,
            max_bytes=1_048_576,
            max_redirects=0,
        )
    except SafeRequestError:
        return {}

    if response["status"] == 401:
        raise SafeRequestError("HIBP rejected the configured API key (401)")
    if response["status"] == 429:
        raise SafeRequestError("HIBP rate limit exceeded (429)")
    if response["status"] in {403, 404}:
        # 403 means domain is not verified on the HIBP dashboard or subscription lacks domain search;
        # 404 means no breached accounts on domain. Both are handled gracefully.
        return {}
    if response["status"] != 200:
        return {}

    try:
        data = json.loads(response["text"])
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


def _collect_sync(
    domain: str, api_key: str, timeout: float
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    details: dict[str, Any] = {}

    # 1. Query corporate/platform breaches for this domain
    breaches = _query_domain_breaches(domain, api_key, timeout)
    details["breaches_count"] = len(breaches)

    for item in breaches:
        breach_name = str(item.get("Name", "Unknown"))
        title = str(item.get("Title", breach_name))
        pwn_count = int(item.get("PwnCount", 0) or 0)
        breach_date = str(item.get("BreachDate", "Unknown"))
        data_classes = item.get("DataClasses", []) or []
        is_verified = bool(item.get("IsVerified", False))
        is_sensitive = bool(item.get("IsSensitive", False))

        has_passwords = any("password" in str(dc).lower() for dc in data_classes)
        severity = (
            SeverityLevel.HIGH.value
            if (has_passwords or is_sensitive or pwn_count >= 100_000)
            else SeverityLevel.MEDIUM.value
        )

        exposed_summary = ", ".join(data_classes[:8])
        if len(data_classes) > 8:
            exposed_summary += f", and {len(data_classes) - 8} more"

        summary = (
            f"Data breach '{title}' recorded on {breach_date} affecting {pwn_count:,} accounts. "
            f"Compromised data classes: {exposed_summary}. "
            f"Verified: {is_verified}."
        )

        findings.append(
            build_finding(
                prefix="hibp",
                key=f"breach-{breach_name.lower()}",
                domain=domain,
                source=ThreatSource.DATA_BREACH.value,
                source_channel="HIBP v3 Public Breaches API",
                severity=severity,
                title=f"HIBP Data Breach: {title} ({pwn_count:,} accounts affected)",
                summary=summary,
                raw_payload=json.dumps(item, ensure_ascii=False),
                mitre="T1589.001 Gather Victim Identity Information: Credentials",
                confidence=0.95,
                remediation=(
                    "Investigate exposed user records, enforce password resets for affected "
                    "corporate accounts, and check whether credentials were reused across services."
                ),
                data_origin="LIVE",
                metadata={
                    "probe": "hibp",
                    "breach_name": breach_name,
                    "breach_date": breach_date,
                    "pwn_count": pwn_count,
                    "data_classes": data_classes,
                    "is_verified": is_verified,
                    "is_sensitive": is_sensitive,
                },
            )
        )

    # 2. Query breached accounts across the domain (Domain Search API)
    domain_search_data = _query_domain_search(domain, api_key, timeout)
    details["breached_aliases_count"] = len(domain_search_data)

    if domain_search_data:
        # Cap individual alias findings to 25 to avoid overwhelming the platform
        sorted_aliases = sorted(domain_search_data.items(), key=lambda x: len(x[1]), reverse=True)
        for alias, breach_names in sorted_aliases[:25]:
            account_email = f"{alias}@{domain}"
            breaches_str = ", ".join(breach_names[:6])
            findings.append(
                build_finding(
                    prefix="hibp",
                    key=f"account-{alias.lower()}",
                    domain=domain,
                    source=ThreatSource.DATA_BREACH.value,
                    source_channel="HIBP v3 Domain Search API",
                    severity=SeverityLevel.HIGH.value,
                    title=f"Compromised Corporate Email: {account_email}",
                    summary=(
                        f"Corporate address {account_email} appears in {len(breach_names)} "
                        f"breach incident(s): {breaches_str}."
                    ),
                    raw_payload=json.dumps({"account": account_email, "breaches": breach_names}),
                    mitre="T1552.001 Unsecured Credentials: Credentials In Files",
                    confidence=0.95,
                    remediation=(
                        f"Require immediate credential rotation for {account_email}, revoke active sessions, "
                        "and enforce multi-factor authentication (MFA)."
                    ),
                    data_origin="LIVE",
                    metadata={
                        "probe": "hibp_domain_search",
                        "account": account_email,
                        "breaches": breach_names,
                    },
                )
            )

    return findings, details


async def collect(domain: str, settings: Settings) -> CollectorOutcome:
    started = time.perf_counter()

    if not settings.hibp_api_key:
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="skipped",
            data_origin="NONE",
            notes="HIBP_API_KEY is not configured; live breach intelligence search was not performed.",
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    try:
        findings, details = await asyncio.to_thread(
            _collect_sync, domain, settings.hibp_api_key, settings.outbound_timeout_seconds
        )
    except (SafeRequestError, ValueError) as exc:
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="error",
            data_origin="LIVE",
            notes=f"HIBP collection failed: {exc}",
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    breaches_count = details.get("breaches_count", 0)
    aliases_count = details.get("breached_aliases_count", 0)

    notes = (
        f"HIBP query completed: {breaches_count} domain breach(es) and "
        f"{aliases_count} compromised corporate alias(es) found."
        if (breaches_count or aliases_count)
        else "HIBP query completed: no breaches found for this domain."
    )

    return CollectorOutcome(
        name=NAME,
        layer=LAYER,
        status="ok",
        data_origin="LIVE",
        findings=findings,
        notes=notes,
        duration_ms=(time.perf_counter() - started) * 1000,
        details=details,
    )

