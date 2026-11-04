"""
Live DNS hygiene collector.

Queries public DNS (via DNS-over-HTTPS to Cloudflare's public resolver) for the
email and certificate-authorisation records that protect a domain: MX, SPF,
DMARC and CAA. No API key is required. Results are informational hygiene
observations, not breach claims.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, cast
from urllib.parse import quote

from backend.collectors.base import CollectorOutcome, build_finding, utc_now
from backend.config import Settings
from backend.models import SeverityLevel, ThreatSource
from backend.security import SafeRequestError, safe_request

# pragma: no cover - requires external network (Cloudflare DoH); not exercised in CI
LAYER = 1
NAME = "DNS Hygiene (MX / SPF / DMARC / CAA)"
DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"


def _doh_query(name: str, rrtype: str, timeout: float) -> dict[str, Any]:
    """Run a single DNS-over-HTTPS query and return the parsed JSON payload."""
    url = DOH_ENDPOINT + "?name=" + quote(name, safe="") + "&type=" + rrtype
    response = safe_request(
        url,
        headers={"Accept": "application/dns-json"},
        timeout=min(timeout, 8.0),
        max_bytes=65_536,
    )
    if response["status"] != 200:
        raise SafeRequestError(f"DNS-over-HTTPS returned HTTP {response['status']}")
    return json.loads(response["text"])


def _txt_values(payload: dict[str, Any]) -> list[str]:
    values: list[str] = []
    for answer in payload.get("Answer", []) or []:
        if int(answer.get("type", 0)) != 16:
            continue
        value = str(answer.get("data", "")).strip()
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1].replace('\\"', '"')
        values.append(value)
    return values


def _mx_records(payload: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for answer in payload.get("Answer", []) or []:
        if int(answer.get("type", 0)) != 15:
            continue
        raw = str(answer.get("data", "")).strip()
        parts = raw.split(" ", 1)
        priority = int(parts[0]) if parts and parts[0].isdigit() else 0
        exchange = parts[1] if len(parts) > 1 else raw
        records.append({"priority": priority, "exchange": exchange})
    return records


def _caa_records(payload: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for answer in payload.get("Answer", []) or []:
        if int(answer.get("type", 0)) != 258:
            continue
        raw = str(answer.get("data", "")).strip()
        parts = raw.split(" ", 2)
        record: dict[str, Any] = {"flag": int(parts[0]) if parts and parts[0].isdigit() else 0}
        if len(parts) > 1:
            record["tag"] = parts[1]
        if len(parts) > 2:
            value = parts[2]
            if value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
            record["value"] = value
        records.append(record)
    return records


async def collect(
    domain: str, settings: Settings
) -> CollectorOutcome:  # pragma: no cover - requires external network
    started = time.perf_counter()
    timeout = settings.outbound_timeout_seconds

    mx_payload, spf_payload, dmarc_payload, caa_payload = await asyncio.gather(
        asyncio.to_thread(_doh_query, domain, "MX", timeout),
        asyncio.to_thread(_doh_query, domain, "TXT", timeout),
        asyncio.to_thread(_doh_query, f"_dmarc.{domain}", "TXT", timeout),
        asyncio.to_thread(_doh_query, domain, "CAA", timeout),
        return_exceptions=True,
    )  # type: ignore[has-type]
    # Type ignores: asyncio.gather with return_exceptions=True yields Any types
    mx_payload = cast(dict[str, Any], mx_payload)  # type: ignore[has-type]
    spf_payload = cast(dict[str, Any], spf_payload)  # type: ignore[has-type]
    dmarc_payload = cast(dict[str, Any], dmarc_payload)  # type: ignore[has-type]
    caa_payload = cast(dict[str, Any], caa_payload)  # type: ignore[has-type]

    def coerce(value: Any) -> Any:
        return value if not isinstance(value, BaseException) else None

    mx = coerce(mx_payload)
    spf = coerce(spf_payload)
    dmarc = coerce(dmarc_payload)
    caa = coerce(caa_payload)

    mx_records = _mx_records(mx) if mx else []
    spf_values = _txt_values(spf) if spf else []
    dmarc_values = _txt_values(dmarc) if dmarc else []
    caa_records = _caa_records(caa) if caa else []

    spf_value = next((v for v in spf_values if v.startswith("v=spf1")), None)
    dmarc_value = next((v for v in dmarc_values if v.startswith("v=DMARC1")), None)

    details: dict[str, Any] = {
        "domain": domain,
        "scanned_at_utc": utc_now(),
        "mx": mx_records,
        "spf": spf_values,
        "dmarc": dmarc_values,
        "caa": caa_records,
    }

    source = ThreatSource.SURFACE_OSINT.value
    channel = "Live DNS-over-HTTPS query (Cloudflare public resolver)"

    findings: list[dict[str, Any]] = []

    if not mx_records:
        findings.append(
            build_finding(
                prefix="dns-hygiene",
                key="no-mx",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.HIGH.value,
                title="No MX records published for the domain",
                summary=(
                    f"The domain {domain} publishes no MX records, so inbound e-mail "
                    "cannot be routed to a mail server. This may indicate a domain that "
                    "does not send or receive e-mail, or a misconfigured DNS zone."
                ),
                raw_payload=json.dumps({"mx": mx_records}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.95,
                remediation="Confirm whether e-mail is intended for this domain and publish MX records if so.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "MX"},
            )
        )
    else:
        findings.append(
            build_finding(
                prefix="dns-hygiene",
                key="mx-present",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title=f"{len(mx_records)} MX record(s) published",
                summary=(
                    f"The domain publishes {len(mx_records)} MX record(s) for inbound "
                    "e-mail routing."
                ),
                raw_payload=json.dumps({"mx": mx_records}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.95,
                remediation="Review MX priorities and confirm mail servers are hardened and monitored.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "MX", "count": len(mx_records)},
            )
        )

    if not spf_value:
        findings.append(
            build_finding(
                prefix="dns-hygiene",
                key="no-spf",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.MEDIUM.value,
                title="No SPF record published",
                summary=(
                    f"The domain {domain} publishes no SPF (v=spf1) TXT record, so "
                    "receiving systems cannot authenticate authorised senders."
                ),
                raw_payload=json.dumps({"spf": spf_values}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.9,
                remediation="Publish an SPF TXT record listing authorised e-mail sources and end with ~all or -all.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "SPF"},
            )
        )
    else:
        findings.append(
            build_finding(
                prefix="dns-hygiene",
                key="spf-present",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title="SPF record published",
                summary="The domain publishes an SPF TXT record for outbound e-mail authentication.",
                raw_payload=json.dumps({"spf": spf_value}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.9,
                remediation="Keep the SPF record within the 10 DNS lookup limit and review authorised senders periodically.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "SPF"},
            )
        )

    if not dmarc_value:
        findings.append(
            build_finding(
                prefix="dns-hygiene",
                key="no-dmarc",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.MEDIUM.value,
                title="No DMARC record published",
                summary=(
                    f"The domain {domain} publishes no DMARC (v=DMARC1) record at "
                    "_dmarc, so spoofed e-mail claiming to be from the domain is not "
                    "explicitly rejected or quarantined by receivers."
                ),
                raw_payload=json.dumps({"dmarc": dmarc_values}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.9,
                remediation="Publish a DMARC TXT record at _dmarc with a p=quarantine or p=reject policy and a reporting address.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "DMARC"},
            )
        )
    else:
        findings.append(
            build_finding(
                prefix="dns-hygiene",
                key="dmarc-present",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title="DMARC record published",
                summary="The domain publishes a DMARC record for outbound e-mail authentication and reporting.",
                raw_payload=json.dumps({"dmarc": dmarc_value}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.9,
                remediation="Move the DMARC policy toward p=reject and monitor aggregate/forensic reports.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "DMARC"},
            )
        )

    if not caa_records:
        findings.append(
            build_finding(
                prefix="dns-hygiene",
                key="no-caa",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.LOW.value,
                title="No CAA record published",
                summary=(
                    f"The domain {domain} publishes no CAA (Certification Authority "
                    "Authorization) record, so any public CA could issue certificates "
                    "for it."
                ),
                raw_payload=json.dumps({"caa": caa_records}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.85,
                remediation="Publish CAA records restricting certificate issuance to the CAs you use.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "CAA"},
            )
        )
    else:
        findings.append(
            build_finding(
                prefix="dns-hygiene",
                key="caa-present",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title=f"{len(caa_records)} CAA record(s) published",
                summary="The domain publishes CAA records restricting which certificate authorities may issue certificates.",
                raw_payload=json.dumps({"caa": caa_records}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.85,
                remediation="Review CAA records whenever changing certificate providers and monitor for unauthorised issuance.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "CAA", "count": len(caa_records)},
            )
        )

    any_ok = (
        not isinstance(mx_payload, BaseException)
        or not isinstance(spf_payload, BaseException)
        or not isinstance(dmarc_payload, BaseException)
        or not isinstance(caa_payload, BaseException)
    )
    status = "ok" if any_ok else "error"

    return CollectorOutcome(
        name=NAME,
        layer=LAYER,
        status=status,
        data_origin="LIVE",
        findings=findings,
        notes=(
            f"MX={len(mx_records)} SPF={'present' if spf_value else 'absent'} "
            f"DMARC={'present' if dmarc_value else 'absent'} CAA={len(caa_records)}"
        ),
        duration_ms=(time.perf_counter() - started) * 1000,
        details=details,
    )
