"""
Optional live urlscan.io collector.

Submits the target domain to urlscan.io for an active browser scan and reports
observable HTTP findings (page URL, malicious score, countries, ASNs). This is
an EXTERNAL active submission: the target is sent to a third-party service.
Requires ``URLSCAN_API_KEY`` and explicit opt-in via
``urlscan_enabled=true`` in the scan request. When neither is configured, the
collector is reported as ``skipped`` rather than fabricating results.

Visibility: scans are submitted as ``unlisted`` by default so the target is not
published publicly on urlscan.io. Public visibility requires explicit opt-in.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from backend.collectors.base import CollectorOutcome, build_finding
from backend.config import Settings
from backend.models import ScanRequest, SeverityLevel, ThreatSource
from backend.security import SafeRequestError, safe_request

# pragma: no cover - requires external network (urlscan.io API); behavioral tests
# mock the network layer.
LAYER = 3
NAME = "urlscan.io (external active scan)"
SUBMIT_URL = "https://urlscan.io/api/v1/scan/"
RESULT_URL_TEMPLATE = "https://urlscan.io/api/v1/result/{uuid}/"

# Polling configuration
_POLL_INTERVAL = 2.0
_MAX_POLL_ATTEMPTS = 15  # ~30 seconds total


def _submit(domain: str, api_key: str, timeout: float, public: bool = False) -> str | None:
    """Submit a domain to urlscan.io for scanning.

    Returns the scan UUID on success, None otherwise.
    """
    visibility = "public" if public else "unlisted"
    response = safe_request(
        SUBMIT_URL,
        method="POST",
        headers={
            "API-Key": api_key,
            "Content-Type": "application/json",
        },
        body=json.dumps(
            {"url": f"https://{domain}/", "visibility": visibility}
        ).encode("utf-8"),
        timeout=timeout,
        max_bytes=262_144,
    )
    if response["status"] not in (200, 201, 202):
        raise SafeRequestError(f"urlscan.io submission returned HTTP {response['status']}")
    data = json.loads(response["text"])
    return data.get("uuid") or data.get("task", {}).get("uuid")


def _fetch_result(uuid: str, timeout: float) -> dict[str, Any]:
    """Fetch a scan result from urlscan.io by UUID."""
    response = safe_request(
        RESULT_URL_TEMPLATE.format(uuid=uuid),
        timeout=timeout,
        max_bytes=4_194_304,
    )
    if response["status"] != 200:
        raise SafeRequestError(f"urlscan.io result fetch returned HTTP {response['status']}")
    return json.loads(response["text"])


async def collect(
    domain: str, settings: Settings, request: ScanRequest | None = None
) -> CollectorOutcome:
    started = time.perf_counter()
    timeout = settings.outbound_timeout_seconds
    api_key = settings.urlscan_api_key

    # Determine if urlscan is enabled: requires API key AND explicit opt-in.
    enabled = bool(api_key)
    if request is not None:
        enabled = enabled and bool(getattr(request, "urlscan_enabled", False))

    if not enabled:
        reason = (
            "URLSCAN_API_KEY is not configured; urlscan.io scan was not performed."
            if not api_key
            else "urlscan_enabled is false; external submission to urlscan.io was not performed."
        )
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="skipped",
            data_origin="NONE",
            notes=reason,
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    public = bool(getattr(request, "urlscan_public", False)) if request else False

    # api_key is guaranteed non-None here because enabled requires it
    assert api_key is not None

    try:
        uuid = await asyncio.to_thread(_submit, domain, api_key, timeout, public=public)
    except SafeRequestError as exc:
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="error",
            data_origin="LIVE",
            notes=f"urlscan.io submission failed: {exc}",
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    if not uuid:
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="error",
            data_origin="LIVE",
            notes="urlscan.io submission did not return a result UUID.",
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    # Bounded polling with backoff instead of a single sleep(1).
    result: dict[str, Any] | None = None
    last_error: str | None = None
    for _attempt in range(_MAX_POLL_ATTEMPTS):
        try:
            result = await asyncio.to_thread(_fetch_result, uuid, timeout)
            break
        except SafeRequestError as exc:
            last_error = str(exc)
            # 404 means the result is not ready yet; keep polling.
            if "404" in str(exc):
                await asyncio.sleep(_POLL_INTERVAL)
                continue
            # 429 means rate limited; back off and retry.
            if "429" in str(exc):
                await asyncio.sleep(_POLL_INTERVAL * 2)
                continue
            # Other errors: stop polling.
            break

    if result is None:
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="error",
            data_origin="LIVE",
            notes=f"urlscan.io result not available after polling: {last_error or 'unknown'}",
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    page = result.get("page", {}) or {}
    # urlscan result schema: verdicts are at the top level, not under lists
    verdicts = result.get("verdicts", {}) or {}
    overall = verdicts.get("overall", {}) or {}
    score = overall.get("score", 0)
    malicious = overall.get("malicious", False)

    # Also check lists.verdicts for compatibility with older response shapes
    if not verdicts:
        lists = result.get("lists", {}) or {}
        verdicts = lists.get("verdicts", {}) or {}
        overall = verdicts.get("overall", {}) or {}
        score = overall.get("score", 0)
        malicious = overall.get("malicious", False)

    details: dict[str, Any] = {
        "domain": domain,
        "scanned_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scan_uuid": uuid,
        "page_url": page.get("url"),
        "country": page.get("country"),
        "server": page.get("server"),
        "ips": page.get("ips", []),
        "malicious": malicious,
        "score": score,
        "request_count": page.get("requestsCount"),
        "visibility": "public" if public else "unlisted",
        "external_submission": True,
    }

    source = ThreatSource.SURFACE_OSINT.value
    channel = "urlscan.io external active scan API"

    findings: list[dict[str, Any]] = []

    if malicious:
        findings.append(
            build_finding(
                prefix="urlscan",
                key="malicious-page",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.HIGH.value,
                title="urlscan.io flagged the page as malicious",
                summary=(
                    f"urlscan.io scored the scanned page as malicious (score {score}). "
                    "Review the urlscan.io report for indicators before acting."
                ),
                raw_payload=json.dumps(details, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.7,
                remediation="Block access to the flagged URL at the edge and investigate the hosting infrastructure.",
                data_origin="LIVE",
                metadata={"probe": "urlscan", "score": score, "uuid": uuid},
            )
        )
    else:
        findings.append(
            build_finding(
                prefix="urlscan",
                key="scan-completed",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title="urlscan.io external scan completed",
                summary=(
                    f"An external urlscan.io scan of {domain} completed with score {score} "
                    "and no malicious verdict. The target was submitted to a third-party service."
                ),
                raw_payload=json.dumps(details, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.8,
                remediation="Re-scan periodically and monitor for new indicators in subsequent reports.",
                data_origin="LIVE",
                metadata={"probe": "urlscan", "score": score, "uuid": uuid},
            )
        )

    return CollectorOutcome(
        name=NAME,
        layer=LAYER,
        status="ok",
        data_origin="LIVE",
        findings=findings,
        notes=f"urlscan.io scan score={score} malicious={malicious} visibility={details['visibility']}",
        duration_ms=(time.perf_counter() - started) * 1000,
        details=details,
    )
