"""
Optional live urlscan.io collector.

Submits the target domain to urlscan.io for a passive scan and reports
observable HTTP findings (page URL, malicious score, countries, ASNs). Requires
``URLSCAN_API_KEY``; when unset the collector is reported as ``skipped`` rather
than fabricating results.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from backend.collectors.base import CollectorOutcome, build_finding
from backend.config import Settings
from backend.models import SeverityLevel, ThreatSource
from backend.security import SafeRequestError, safe_request

# pragma: no cover - requires external network (urlscan.io API); not exercised in CI
LAYER = 3
NAME = "urlscan.io (live scan)"
SUBMIT_URL = "https://urlscan.io/api/v1/scan/"
RESULT_URL_TEMPLATE = "https://urlscan.io/api/v1/result/{uuid}/"


def _submit(domain: str, api_key: str, timeout: float) -> str | None:
    response = safe_request(
        SUBMIT_URL,
        method="POST",
        headers={
            "API-Key": api_key,
            "Content-Type": "application/json",
        },
        body=json.dumps({"url": f"https://{domain}/", "public": "on"}).encode("utf-8"),
        timeout=timeout,
        max_bytes=262_144,
    )
    if response["status"] not in (200, 201, 202):
        raise SafeRequestError(f"urlscan.io submission returned HTTP {response['status']}")
    data = json.loads(response["text"])
    return data.get("uuid") or data.get("task", {}).get("uuid")


def _fetch_result(uuid: str, timeout: float) -> dict[str, Any]:
    response = safe_request(
        RESULT_URL_TEMPLATE.format(uuid=uuid),
        timeout=timeout,
        max_bytes=4_194_304,
    )
    if response["status"] != 200:
        raise SafeRequestError(f"urlscan.io result fetch returned HTTP {response['status']}")
    return json.loads(response["text"])


async def collect(
    domain: str, settings: Settings
) -> CollectorOutcome:  # pragma: no cover - requires external network
    started = time.perf_counter()
    timeout = settings.outbound_timeout_seconds
    api_key = settings.urlscan_api_key

    if not api_key:
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="skipped",
            data_origin="NONE",
            notes="URLSCAN_API_KEY is not configured; live urlscan.io scan was not performed.",
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    try:
        uuid = await asyncio.to_thread(_submit, domain, api_key, timeout)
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

    # Give the scanner a moment to finish; urlscan.io scans are usually quick.
    await asyncio.sleep(1.0)
    try:
        result = await asyncio.to_thread(_fetch_result, uuid, timeout)
    except SafeRequestError as exc:
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="error",
            data_origin="LIVE",
            notes=f"urlscan.io result fetch failed: {exc}",
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    page = result.get("page", {}) or {}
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
    }

    source = ThreatSource.SURFACE_OSINT.value
    channel = "urlscan.io passive scan API"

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
                title="urlscan.io passive scan completed",
                summary=(
                    f"A passive urlscan.io scan of {domain} completed with score {score} "
                    "and no malicious verdict."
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
        notes=f"urlscan.io scan score={score} malicious={malicious}",
        duration_ms=(time.perf_counter() - started) * 1000,
        details=details,
    )
