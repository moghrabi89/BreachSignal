"""
Live Surface OSINT collector.

This is the only collector that performs genuine outbound reconnaissance by
default. Every connection is SSRF-guarded and pinned to a validated public IP.
"""

from __future__ import annotations

import asyncio
import json
import logging
import ssl
import time
from typing import Any, cast

from backend.collectors.base import CollectorOutcome, build_finding, utc_now
from backend.config import Settings
from backend.models import SeverityLevel, ThreatSource
from backend.security import SafeRequestError, resolve_public_ips, safe_request, safe_tls_probe

# pragma: no cover - requires external network (DNS/TLS/HTTP probes); not exercised in CI
logger = logging.getLogger("BreachSignal.SurfaceOSINT")

LAYER = 1
NAME = "Live Surface OSINT (DNS / TLS / HTTP)"


def _probe_dns(domain: str) -> dict[str, Any]:
    addresses = resolve_public_ips(domain, 443)
    return {
        "status": "RESOLVED",
        "ip_addresses": addresses,
        "primary_ip": addresses[0],
    }


def _probe_tls(domain: str, timeout: float) -> dict[str, Any]:
    try:
        return safe_tls_probe(domain, 443, timeout=timeout)
    except SafeRequestError as exc:
        return {"status": "TLS_HANDSHAKE_FAILED", "error": str(exc)}


def _probe_http(domain: str, timeout: float) -> dict[str, Any]:
    last_error = "No HTTPS or HTTP endpoint responded"
    for scheme in ("https", "http"):
        try:
            response = safe_request(
                f"{scheme}://{domain}/",
                timeout=timeout,
                max_bytes=65_536,
                max_redirects=2,
            )
            headers = response["headers"]
            return {
                "scheme": scheme,
                "final_url": response["url"],
                "http_status": response["status"],
                "hsts_active": "strict-transport-security" in headers,
                "csp_active": "content-security-policy" in headers,
                "x_frame_options": headers.get("x-frame-options", "NOT_SET"),
                "x_content_type_options": headers.get("x-content-type-options", "NOT_SET"),
                "server_banner": headers.get("server", "MASKED"),
                "referrer_policy": headers.get("referrer-policy", "NOT_SET"),
                "permissions_policy": headers.get("permissions-policy", "NOT_SET"),
                "body_preview": response["text"][:512],
            }
        except SafeRequestError as exc:
            last_error = str(exc)
    return {"http_status": 0, "error": last_error}


def _certificate_days_remaining(not_after: str) -> float | None:
    if not not_after:
        return None
    try:
        expiry = ssl.cert_time_to_seconds(not_after)
    except (TypeError, ValueError):
        return None
    return (expiry - time.time()) / 86_400


def _build_findings(
    domain: str,
    dns: dict[str, Any],
    tls: dict[str, Any],
    http: dict[str, Any],
) -> list[dict[str, Any]]:
    source = ThreatSource.SURFACE_OSINT.value
    channel = "Live safe probe (pinned IP, no redirects to private networks)"
    findings: list[dict[str, Any]] = []

    if dns.get("status") != "RESOLVED":
        findings.append(
            build_finding(
                prefix="surface",
                key="dns-unresolved",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title="Domain did not resolve to a public address",
                summary="DNS resolution failed or returned only private/reserved addresses. No live exposure could be measured.",
                raw_payload=json.dumps({"dns": dns}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.95,
                remediation="Confirm the domain is correct and publicly resolvable before drawing conclusions.",
                data_origin="LIVE",
                metadata={"probe": "dns"},
            )
        )
        return findings

    if tls.get("status") != "ACTIVE_TLS":
        findings.append(
            build_finding(
                prefix="surface",
                key="tls-failure",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.LOW.value,
                title="TLS handshake could not be completed",
                summary=f"The HTTPS endpoint did not present a valid certificate chain: {tls.get('error', 'unknown error')}",
                raw_payload=json.dumps({"tls": tls}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.7,
                remediation="Verify certificate validity, chain completeness and TLS version support.",
                data_origin="LIVE",
                metadata={"probe": "tls"},
            )
        )
    else:
        days = _certificate_days_remaining(tls.get("valid_until", ""))
        if days is not None and days <= 45:
            severity = SeverityLevel.HIGH.value if days <= 14 else SeverityLevel.MEDIUM.value
            findings.append(
                build_finding(
                    prefix="surface",
                    key="cert-expiry",
                    domain=domain,
                    source=source,
                    source_channel=channel,
                    severity=severity,
                    title=f"TLS certificate expires in {max(0, int(days))} day(s)",
                    summary=f"The certificate for {domain} expires on {tls.get('valid_until')} and may cause an outage.",
                    raw_payload=json.dumps(
                        {
                            "issuer": tls.get("issuer_org"),
                            "subject": tls.get("subject_common_name"),
                            "valid_until": tls.get("valid_until"),
                            "days_remaining": round(days, 1),
                        },
                        ensure_ascii=False,
                    ),
                    mitre="T1595 Active Scanning",
                    confidence=0.99,
                    remediation="Renew the certificate and automate renewal monitoring.",
                    data_origin="LIVE",
                    metadata={"probe": "tls", "days_remaining": round(days, 1)},
                )
            )

    if http.get("http_status", 0) == 0:
        findings.append(
            build_finding(
                prefix="surface",
                key="http-failure",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title="No HTTP(S) response received",
                summary=f"The web endpoint did not respond: {http.get('error', 'timeout')}",
                raw_payload=json.dumps({"http": http}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.8,
                remediation="Confirm that the web service is expected to be reachable from the Internet.",
                data_origin="LIVE",
                metadata={"probe": "http"},
            )
        )
        return findings

    headers = {
        "hsts_active": http.get("hsts_active"),
        "csp_active": http.get("csp_active"),
        "x_frame_options": http.get("x_frame_options"),
        "x_content_type_options": http.get("x_content_type_options"),
        "referrer_policy": http.get("referrer_policy"),
        "permissions_policy": http.get("permissions_policy"),
        "server_banner": http.get("server_banner"),
        "http_status": http.get("http_status"),
        "final_url": http.get("final_url"),
    }

    checks: list[tuple[str, str, str, str, str]] = [
        (
            "hsts",
            "hsts_active",
            "MEDIUM",
            "HSTS is not enforced",
            "Add `Strict-Transport-Security` with a long max-age and includeSubDomains.",
        ),
        (
            "csp",
            "csp_active",
            "LOW",
            "Content-Security-Policy is missing",
            "Deploy a restrictive CSP to reduce script-injection impact.",
        ),
        (
            "xfo",
            "x_frame_options",
            "LOW",
            "X-Frame-Options is missing",
            "Set `X-Frame-Options: DENY` or use CSP frame-ancestors.",
        ),
        (
            "xcto",
            "x_content_type_options",
            "LOW",
            "X-Content-Type-Options is missing",
            "Set `X-Content-Type-Options: nosniff`.",
        ),
    ]
    for key, header_key, severity, title, remediation in checks:
        if http.get(header_key):
            continue
        findings.append(
            build_finding(
                prefix="surface",
                key=f"header-{key}",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=severity,
                title=title,
                summary=f"A live HTTPS probe of {domain} did not observe the required security header.",
                raw_payload=json.dumps({"headers": headers}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.9,
                remediation=remediation,
                data_origin="LIVE",
                metadata={"probe": "http", "header": header_key},
            )
        )

    banner = str(http.get("server_banner") or "MASKED")
    if banner not in {"MASKED", "NOT_SET", ""}:
        findings.append(
            build_finding(
                prefix="surface",
                key="server-banner",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title="Server banner discloses technology details",
                summary=f"The HTTP response advertises: {banner}",
                raw_payload=json.dumps(
                    {"server": banner, "url": http.get("final_url")}, ensure_ascii=False
                ),
                mitre="T1592 Gather Victim Host Information",
                confidence=0.85,
                remediation="Suppress or genericise the Server header at the edge.",
                data_origin="LIVE",
                metadata={"probe": "http", "server": banner},
            )
        )

    if int(http.get("http_status") or 0) >= 500:
        findings.append(
            build_finding(
                prefix="surface",
                key="http-5xx",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.LOW.value,
                title="Origin returned a server error",
                summary=f"The root URL returned HTTP {http.get('http_status')}.",
                raw_payload=json.dumps(
                    {"http_status": http.get("http_status"), "url": http.get("final_url")},
                    ensure_ascii=False,
                ),
                mitre="T1595 Active Scanning",
                confidence=0.8,
                remediation="Investigate origin health and avoid exposing stack traces.",
                data_origin="LIVE",
                metadata={"probe": "http"},
            )
        )

    return findings


async def collect(
    domain: str, settings: Settings
) -> CollectorOutcome:  # pragma: no cover - requires external network
    started = time.perf_counter()
    timeout = settings.outbound_timeout_seconds
    dns, tls, http = await asyncio.gather(
        asyncio.to_thread(_probe_dns, domain),
        asyncio.to_thread(_probe_tls, domain, timeout),
        asyncio.to_thread(_probe_http, domain, timeout),
        return_exceptions=True,
    )  # type: ignore[has-type]
    dns = cast(dict[str, Any], dns)  # type: ignore[has-type]
    tls = cast(dict[str, Any], tls)  # type: ignore[has-type]
    http = cast(dict[str, Any], http)  # type: ignore[has-type]

    if isinstance(dns, BaseException):
        dns = {"status": "UNRESOLVED", "error": str(dns), "ip_addresses": []}
    if isinstance(tls, BaseException):
        tls = {"status": "TLS_HANDSHAKE_FAILED", "error": str(tls)}
    if isinstance(http, BaseException):
        http = {"http_status": 0, "error": str(http)}

    findings = _build_findings(domain, dns, tls, http)
    all_failed = (
        dns.get("status") != "RESOLVED"
        and tls.get("status") != "ACTIVE_TLS"
        and http.get("http_status", 0) == 0
    )
    status = "error" if all_failed else "ok"
    return CollectorOutcome(
        name=NAME,
        layer=LAYER,
        status=status,
        data_origin="LIVE",
        findings=findings,
        notes=f"DNS={dns.get('status')} TLS={tls.get('status')} HTTP={http.get('http_status')}",
        duration_ms=(time.perf_counter() - started) * 1000,
        details=summary_payload(domain, dns, tls, http),
    )


def summary_payload(
    domain: str, dns: dict[str, Any], tls: dict[str, Any], http: dict[str, Any]
) -> dict[str, Any]:
    return {
        "domain": domain,
        "scanned_at_utc": utc_now(),
        "dns": dns,
        "ssl_tls": tls,
        "http_security": http,
    }
