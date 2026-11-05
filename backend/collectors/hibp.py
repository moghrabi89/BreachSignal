"""
Have I Been Pwned (HIBP) API v3 live collector.

Queries the official HIBP API v3 (https://haveibeenpwned.com/API/v3) for:
1. Public data breaches associated with the target domain:
   GET /api/v3/breaches?domain={domain}
2. Breached email accounts across the domain (if HIBP domain search is verified/subscribed):
   GET /api/v3/breacheddomain/{domain}

Evidence Integrity semantics:
- QUERY_FAILED != NO_BREACHES
- 403 != CLEAN
- 429 != CLEAN
- 5xx != CLEAN
Never reports "no breaches found" unless authoritative clean evidence is confirmed.

Requires ``HIBP_API_KEY`` and a descriptive User-Agent header per HIBP v3 specifications.
When no API key is configured, the collector is reported as ``skipped`` with ``NONE`` origin.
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

LAYER = 4
NAME = "Have I Been Pwned (live)"
HIBP_BASE_URL = "https://haveibeenpwned.com/api/v3"
USER_AGENT = "BreachSignal-CTI/1.1.1 (+https://breachsignal.local)"

# Structured query statuses
STATUS_SUCCESS = "SUCCESS"
STATUS_NO_RESULTS = "NO_RESULTS"
STATUS_UNVERIFIED = "UNVERIFIED"
STATUS_FORBIDDEN = "FORBIDDEN"
STATUS_RATE_LIMITED = "RATE_LIMITED"
STATUS_QUERY_FAILED = "QUERY_FAILED"
STATUS_SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
STATUS_UNAUTHORIZED = "UNAUTHORIZED"

CREDENTIAL_DATA_CLASS_TOKENS = ("password", "hash", "secret", "credential", "private key")


def _query_domain_breaches(
    domain: str, api_key: str, timeout: float
) -> tuple[list[dict[str, Any]], str, bool, str]:
    """Retrieve public breaches where the target domain is recorded as breached.

    Returns:
        (breaches, status_code_enum, is_authoritative, notes_detail)
    """
    encoded_domain = quote_plus(domain)
    url = f"{HIBP_BASE_URL}/breaches?domain={encoded_domain}"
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
    except SafeRequestError as exc:
        return [], STATUS_QUERY_FAILED, False, f"Network query failed: {exc}"

    status = response.get("status", 0)
    if status == 200:
        try:
            data = json.loads(response["text"])
            if isinstance(data, list) and len(data) > 0:
                return data, STATUS_SUCCESS, True, f"{len(data)} domain breach(es) found"
            return [], STATUS_NO_RESULTS, True, "Domain confirmed absent from HIBP breach catalog (clean)"
        except (json.JSONDecodeError, TypeError):
            return [], STATUS_QUERY_FAILED, False, "HIBP returned malformed JSON response"
    if status == 404:
        return [], STATUS_NO_RESULTS, True, "Domain confirmed absent from HIBP breach catalog (clean)"
    if status == 401:
        return [], STATUS_UNAUTHORIZED, False, "HIBP rejected the configured API key (401)"
    if status == 403:
        return [], STATUS_FORBIDDEN, False, "Access forbidden (403); query is non-authoritative"
    if status == 429:
        return [], STATUS_RATE_LIMITED, False, "HIBP rate limit exceeded (429); query is non-authoritative"
    if status in {500, 502, 503, 504}:
        return [], STATUS_SERVICE_UNAVAILABLE, False, f"HIBP service unavailable ({status}); non-authoritative"

    return [], STATUS_QUERY_FAILED, False, f"HIBP breaches endpoint returned unexpected HTTP {status}"


def _query_domain_search(
    domain: str, api_key: str, timeout: float
) -> tuple[dict[str, list[str]], str, bool, str]:
    """Retrieve breached email aliases via HIBP Domain Search.

    Returns:
        (aliases_dict, status_code_enum, is_authoritative, notes_detail)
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
    except SafeRequestError as exc:
        return {}, STATUS_QUERY_FAILED, False, f"Network query failed: {exc}"

    status = response.get("status", 0)
    if status == 200:
        try:
            data = json.loads(response["text"])
            if isinstance(data, dict) and len(data) > 0:
                return data, STATUS_SUCCESS, True, f"{len(data)} corporate alias(es) found"
            return {}, STATUS_NO_RESULTS, True, "Domain search confirmed no compromised corporate accounts"
        except (json.JSONDecodeError, TypeError):
            return {}, STATUS_QUERY_FAILED, False, "HIBP returned malformed JSON response"
    if status == 404:
        return {}, STATUS_NO_RESULTS, True, "No breached accounts found on domain (clean)"
    if status == 403:
        return {}, STATUS_UNVERIFIED, False, "Domain search unverified or forbidden (403); requires domain verification on HIBP dashboard"
    if status == 401:
        return {}, STATUS_UNAUTHORIZED, False, "HIBP rejected the configured API key (401)"
    if status == 429:
        return {}, STATUS_RATE_LIMITED, False, "HIBP rate limit exceeded (429); query is non-authoritative"
    if status in {500, 502, 503, 504}:
        return {}, STATUS_SERVICE_UNAVAILABLE, False, f"HIBP service unavailable ({status}); non-authoritative"

    return {}, STATUS_QUERY_FAILED, False, f"HIBP domain search endpoint returned unexpected HTTP {status}"


def _has_credential_exposure(data_classes: list[Any]) -> bool:
    """Return True only when evidence explicitly includes credentials, passwords or hashes."""
    for dc in data_classes:
        lowered = str(dc).lower()
        if any(token in lowered for token in CREDENTIAL_DATA_CLASS_TOKENS):
            return True
    return False


def _collect_sync(
    domain: str, api_key: str, timeout: float
) -> tuple[list[dict[str, Any]], dict[str, Any], str, str]:
    """Execute HIBP collection synchronously and return (findings, details, overall_status, notes)."""
    findings: list[dict[str, Any]] = []

    # 1. Query corporate/platform breaches for this domain
    breaches, breaches_status, breaches_authoritative, breaches_note = _query_domain_breaches(
        domain, api_key, timeout
    )

    # 2. Query breached accounts across the domain (Domain Search API)
    domain_search_data, ds_status, ds_authoritative, ds_note = _query_domain_search(
        domain, api_key, timeout
    )

    details: dict[str, Any] = {
        "breaches_status": breaches_status,
        "breaches_authoritative": breaches_authoritative,
        "breaches_count": len(breaches),
        "domain_search_status": ds_status,
        "domain_search_authoritative": ds_authoritative,
        "breached_aliases_count": len(domain_search_data),
    }

    # Generate findings for domain breaches
    for item in breaches:
        breach_name = str(item.get("Name", "Unknown"))
        title = str(item.get("Title", breach_name))
        pwn_count = int(item.get("PwnCount", 0) or 0)
        breach_date = str(item.get("BreachDate", "Unknown"))
        data_classes = item.get("DataClasses", []) or []
        is_verified = bool(item.get("IsVerified", False))
        is_sensitive = bool(item.get("IsSensitive", False))

        has_creds = _has_credential_exposure(data_classes)
        # Evidence-based MITRE mapping: T1589.001 only if passwords/credentials proven; otherwise T1589.002
        if has_creds:
            mitre = "T1589.001 Gather Victim Identity Information: Credentials"
            severity = SeverityLevel.HIGH.value
        else:
            mitre = "T1589.002 Gather Victim Identity Information: Email Addresses"
            severity = SeverityLevel.MEDIUM.value

        if is_sensitive or pwn_count >= 100_000:
            severity = SeverityLevel.HIGH.value

        exposed_summary = ", ".join(str(dc) for dc in data_classes[:8])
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
                mitre=mitre,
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
                    "has_credential_evidence": has_creds,
                    "is_verified": is_verified,
                    "is_sensitive": is_sensitive,
                },
            )
        )

    # Generate findings for breached domain search accounts
    if domain_search_data:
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
                    severity=SeverityLevel.MEDIUM.value,
                    title=f"Compromised Corporate Email: {account_email}",
                    summary=(
                        f"Corporate address {account_email} appears in {len(breach_names)} "
                        f"breach incident(s): {breaches_str}."
                    ),
                    raw_payload=json.dumps({"account": account_email, "breaches": breach_names}),
                    mitre="T1589.002 Gather Victim Identity Information: Email Addresses",
                    confidence=0.95,
                    remediation=(
                        f"Require credential verification for {account_email}, check login logs, "
                        "and enforce multi-factor authentication (MFA)."
                    ),
                    data_origin="LIVE",
                    metadata={
                        "probe": "hibp_domain_search",
                        "account": account_email,
                        "breaches": breach_names,
                        "has_credential_evidence": False,
                    },
                )
            )

    # Determine overall outcome status and notes with evidence integrity
    if findings:
        return findings, details, "ok", (
            f"HIBP query completed: {len(breaches)} domain breach(es) and "
            f"{len(domain_search_data)} compromised corporate alias(es) found."
        )

    # No findings: determine if clean is authoritative or if errors occurred
    if breaches_status == STATUS_RATE_LIMITED or ds_status == STATUS_RATE_LIMITED:
        return [], details, "error", "HIBP rate limit exceeded (429); query is non-authoritative."

    if breaches_status == STATUS_UNAUTHORIZED or ds_status == STATUS_UNAUTHORIZED:
        return [], details, "error", "HIBP authentication failed (401); query is non-authoritative."

    if breaches_status == STATUS_SERVICE_UNAVAILABLE or ds_status == STATUS_SERVICE_UNAVAILABLE:
        return [], details, "error", "HIBP service unavailable (5xx); query is non-authoritative."

    if breaches_status == STATUS_QUERY_FAILED and ds_status == STATUS_QUERY_FAILED:
        return [], details, "error", f"HIBP query failed: {breaches_note}; query is non-authoritative."

    if breaches_status == STATUS_FORBIDDEN:
        return [], details, "error", "HIBP access forbidden (403); query is non-authoritative."

    if breaches_status == STATUS_NO_RESULTS:
        if ds_status == STATUS_NO_RESULTS:
            return [], details, "ok", "HIBP query completed authoritatively: no breaches found."
        if ds_status == STATUS_UNVERIFIED:
            return [], details, "ok", (
                "HIBP query completed: no domain breaches found (domain search unverified "
                "on HIBP dashboard; email search non-authoritative)."
            )
        return [], details, "ok", f"HIBP query completed: no domain breaches found ({ds_note})."

    return [], details, "error", f"HIBP query failed non-authoritatively: {breaches_note}"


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
            details={
                "breaches_status": "SKIPPED",
                "breaches_authoritative": False,
                "domain_search_status": "SKIPPED",
                "domain_search_authoritative": False,
            },
        )

    findings, details, overall_status, notes = await asyncio.to_thread(
        _collect_sync, domain, settings.hibp_api_key, settings.outbound_timeout_seconds
    )

    return CollectorOutcome(
        name=NAME,
        layer=LAYER,
        status=overall_status,
        data_origin="LIVE",
        findings=findings,
        notes=notes,
        duration_ms=(time.perf_counter() - started) * 1000,
        details=details,
    )
