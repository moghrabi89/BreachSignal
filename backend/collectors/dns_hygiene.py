"""
Live DNS hygiene collector.

Queries public DNS (via DNS-over-HTTPS to Cloudflare's public resolver) for the
email and certificate-authorisation records that protect a domain: MX, SPF,
DMARC and CAA. No API key is required. Results are informational hygiene
observations, not breach claims.

Evidence integrity: a finding that a record is "absent" is only emitted when the
DNS query itself succeeded and returned an empty answer set. Query failures
(timeout, SERVFAIL, malformed response, network error) are reported separately
and never converted into "No X records" findings.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any
from urllib.parse import quote

from backend.collectors.base import CollectorOutcome, build_finding, utc_now
from backend.config import Settings
from backend.models import SeverityLevel, ThreatSource
from backend.security import SafeRequestError, safe_request

# pragma: no cover - requires external network (Cloudflare DoH); behavioral tests
# mock the network layer.
LAYER = 1
NAME = "DNS Hygiene (MX / SPF / DMARC / CAA)"
DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"


class DnsQueryResult:
    """Outcome of a single DNS query, distinguishing absence from failure."""

    def __init__(
        self,
        status: str,  # "PRESENT" | "ABSENT_CONFIRMED" | "NXDOMAIN" | "NOANSWER" | "TIMEOUT" | "QUERY_FAILED" | "MALFORMED_RESPONSE"
        records: list[dict[str, Any]] | None = None,
        error: str | None = None,
    ):
        self.status = status
        self.records = records or []
        self.error = error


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


def _classify_query_result(
    payload: Any, rrtype: str
) -> DnsQueryResult:
    """Classify a DoH response into PRESENT / ABSENT_CONFIRMED / NXDOMAIN / NOANSWER / error.

    ``payload`` may be a dict (successful parse) or a BaseException (query failure).
    """
    if isinstance(payload, BaseException):
        exc_type = type(payload).__name__
        msg = str(payload)
        if "timeout" in msg.lower() or "TIMEOUT" in exc_type.upper():
            return DnsQueryResult(status="TIMEOUT", error=msg)
        if "NXDOMAIN" in msg.upper():
            return DnsQueryResult(status="NXDOMAIN", error=msg)
        if "MALFORMED" in msg.upper():
            return DnsQueryResult(status="MALFORMED_RESPONSE", error=msg)
        return DnsQueryResult(status="QUERY_FAILED", error=msg)

    if not isinstance(payload, dict):
        return DnsQueryResult(status="MALFORMED_RESPONSE", error="Non-dict response")

    # Check the DNS response code
    status_code = int(payload.get("Status", 0) or 0)
    if status_code == 3:  # NXDOMAIN
        return DnsQueryResult(status="NXDOMAIN")
    if status_code != 0:
        return DnsQueryResult(
            status="QUERY_FAILED", error=f"DNS response code {status_code}"
        )

    answer = payload.get("Answer", []) or []
    if not answer:
        return DnsQueryResult(status="NOANSWER")

    # Filter answers by the requested record type
    records: list[dict[str, Any]] = []
    for ans in answer:
        if int(ans.get("type", 0) or 0) == _rrtype_code(rrtype):
            records.append(ans)

    if not records:
        # The query succeeded but no records of this type were returned
        return DnsQueryResult(status="ABSENT_CONFIRMED")

    return DnsQueryResult(status="PRESENT", records=records)


def _rrtype_code(rrtype: str) -> int:
    codes = {"MX": 15, "TXT": 16, "CAA": 258, "A": 1, "AAAA": 28}
    return codes.get(rrtype, 0)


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
) -> CollectorOutcome:
    started = time.perf_counter()
    timeout = settings.outbound_timeout_seconds

    # Run all four queries independently; each result is classified separately.
    mx_result, spf_result, dmarc_result, caa_result = await asyncio.gather(
        asyncio.to_thread(_doh_query, domain, "MX", timeout),
        asyncio.to_thread(_doh_query, domain, "TXT", timeout),
        asyncio.to_thread(_doh_query, f"_dmarc.{domain}", "TXT", timeout),
        asyncio.to_thread(_doh_query, domain, "CAA", timeout),
        return_exceptions=True,
    )  # type: ignore[assignment]

    mx_classified = _classify_query_result(mx_result, "MX")  # type: ignore
    spf_classified = _classify_query_result(spf_result, "TXT")  # type: ignore
    dmarc_classified = _classify_query_result(dmarc_result, "TXT")  # type: ignore
    caa_classified = _classify_query_result(caa_result, "CAA")  # type: ignore

    mx_records = _mx_records(mx_result) if isinstance(mx_result, dict) else []  # type: ignore
    spf_payload = spf_result if isinstance(spf_result, dict) else None  # type: ignore
    dmarc_payload = dmarc_result if isinstance(dmarc_result, dict) else None  # type: ignore
    caa_records = _caa_records(caa_result) if isinstance(caa_result, dict) else []  # type: ignore

    spf_values = _txt_values(spf_payload) if spf_payload else []
    dmarc_values = _txt_values(dmarc_payload) if dmarc_payload else []

    spf_value = next((v for v in spf_values if v.startswith("v=spf1")), None)
    dmarc_value = next((v for v in dmarc_values if v.startswith("v=DMARC1")), None)

    details: dict[str, Any] = {
        "domain": domain,
        "scanned_at_utc": utc_now(),
        "mx_status": mx_classified.status,
        "mx_records": mx_records,
        "spf_status": spf_classified.status,
        "spf_values": spf_values,
        "dmarc_status": dmarc_classified.status,
        "dmarc_values": dmarc_values,
        "caa_status": caa_classified.status,
        "caa_records": caa_records,
        "query_errors": {
            "mx": mx_classified.error,
            "spf": spf_classified.error,
            "dmarc": dmarc_classified.error,
            "caa": caa_classified.error,
        },
    }

    source = ThreatSource.SURFACE_OSINT.value
    channel = "Live DNS-over-HTTPS query (Cloudflare public resolver)"

    findings: list[dict[str, Any]] = []

    # --- MX ---
    if mx_classified.status == "PRESENT":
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
                    f"The domain {domain} publishes {len(mx_records)} MX record(s) "
                    "for inbound e-mail routing."
                ),
                raw_payload=json.dumps({"mx": mx_records}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.95,
                remediation="Review MX priorities and confirm mail servers are hardened and monitored.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "MX", "count": len(mx_records)},
            )
        )
    elif mx_classified.status == "ABSENT_CONFIRMED":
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
                    f"The domain {domain} publishes no MX records. DNS query succeeded "
                    "and confirmed absence; inbound e-mail cannot be routed to a mail server."
                ),
                raw_payload=json.dumps({"mx": [], "query_status": "ABSENT_CONFIRMED"}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.95,
                remediation="Confirm whether e-mail is intended for this domain and publish MX records if so.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "MX"},
            )
        )
    else:
        # Query failed or NXDOMAIN - do not emit a "No MX" finding
        findings.append(
            build_finding(
                prefix="dns-hygiene",
                key="mx-query-status",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title=f"MX query status: {mx_classified.status}",
                summary=(
                    f"MX lookup for {domain} returned status {mx_classified.status}. "
                    + (f"Error: {mx_classified.error}" if mx_classified.error else "")
                ),
                raw_payload=json.dumps(
                    {"mx": [], "query_status": mx_classified.status, "error": mx_classified.error},
                    ensure_ascii=False,
                ),
                mitre="T1595 Active Scanning",
                confidence=0.5,
                remediation="Re-check DNS resolution for this domain.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "MX", "query_status": mx_classified.status},
            )
        )

    # --- SPF ---
    if spf_value:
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
    elif spf_classified.status == "ABSENT_CONFIRMED":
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
                    f"The domain {domain} publishes no SPF (v=spf1) TXT record. "
                    "DNS query succeeded and confirmed absence."
                ),
                raw_payload=json.dumps(
                    {"spf": [], "query_status": "ABSENT_CONFIRMED"}, ensure_ascii=False
                ),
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
                key="spf-query-status",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title=f"SPF query status: {spf_classified.status}",
                summary=(
                    f"SPF lookup for {domain} returned status {spf_classified.status}. "
                    + (f"Error: {spf_classified.error}" if spf_classified.error else "")
                ),
                raw_payload=json.dumps(
                    {"spf": [], "query_status": spf_classified.status, "error": spf_classified.error},
                    ensure_ascii=False,
                ),
                mitre="T1595 Active Scanning",
                confidence=0.5,
                remediation="Re-check DNS resolution for this domain.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "SPF", "query_status": spf_classified.status},
            )
        )

    # --- DMARC ---
    if dmarc_value:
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
    elif dmarc_classified.status == "ABSENT_CONFIRMED":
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
                    "_dmarc. DNS query succeeded and confirmed absence."
                ),
                raw_payload=json.dumps(
                    {"dmarc": [], "query_status": "ABSENT_CONFIRMED"}, ensure_ascii=False
                ),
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
                key="dmarc-query-status",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title=f"DMARC query status: {dmarc_classified.status}",
                summary=(
                    f"DMARC lookup for {domain} returned status {dmarc_classified.status}. "
                    + (f"Error: {dmarc_classified.error}" if dmarc_classified.error else "")
                ),
                raw_payload=json.dumps(
                    {"dmarc": [], "query_status": dmarc_classified.status, "error": dmarc_classified.error},
                    ensure_ascii=False,
                ),
                mitre="T1595 Active Scanning",
                confidence=0.5,
                remediation="Re-check DNS resolution for this domain.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "DMARC", "query_status": dmarc_classified.status},
            )
        )

    # --- CAA ---
    if caa_records:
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
    elif caa_classified.status == "ABSENT_CONFIRMED":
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
                    "Authorization) record. DNS query succeeded and confirmed absence."
                ),
                raw_payload=json.dumps(
                    {"caa": [], "query_status": "ABSENT_CONFIRMED"}, ensure_ascii=False
                ),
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
                key="caa-query-status",
                domain=domain,
                source=source,
                source_channel=channel,
                severity=SeverityLevel.INFO.value,
                title=f"CAA query status: {caa_classified.status}",
                summary=(
                    f"CAA lookup for {domain} returned status {caa_classified.status}. "
                    + (f"Error: {caa_classified.error}" if caa_classified.error else "")
                ),
                raw_payload=json.dumps(
                    {"caa": [], "query_status": caa_classified.status, "error": caa_classified.error},
                    ensure_ascii=False,
                ),
                mitre="T1595 Active Scanning",
                confidence=0.5,
                remediation="Re-check DNS resolution for this domain.",
                data_origin="LIVE",
                metadata={"probe": "dns", "record": "CAA", "query_status": caa_classified.status},
            )
        )

    # Overall status: error only if ALL queries failed; ok if at least one succeeded.
    any_success = any(
        r.status in {"PRESENT", "ABSENT_CONFIRMED", "NOANSWER"}
        for r in (mx_classified, spf_classified, dmarc_classified, caa_classified)
    )
    any_failure = any(
        r.status in {"TIMEOUT", "QUERY_FAILED", "MALFORMED_RESPONSE", "NXDOMAIN"}
        for r in (mx_classified, spf_classified, dmarc_classified, caa_classified)
    )
    if not any_success:
        status = "error"
    elif any_failure:
        status = "degraded"
    else:
        status = "ok"

    return CollectorOutcome(
        name=NAME,
        layer=LAYER,
        status=status,
        data_origin="LIVE",
        findings=findings,
        notes=(
            f"MX={mx_classified.status} SPF={spf_classified.status} "
            f"DMARC={dmarc_classified.status} CAA={caa_classified.status}"
        ),
        duration_ms=(time.perf_counter() - started) * 1000,
        details=details,
    )
