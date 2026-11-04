"""
Certificate Transparency collector (live, no API key required).

Queries crt.sh for certificates that mention the target domain. CT logs are
public by design, so the result is an informational subdomain inventory rather
than a breach claim.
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

# pragma: no cover - requires external network (crt.sh); not exercised in CI
LAYER = 2
NAME = "Certificate Transparency (crt.sh)"


def _query(domain: str, timeout: float) -> dict[str, Any]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    response = safe_request(url, timeout=timeout, max_bytes=4_000_000, max_redirects=1)
    if response["status"] != 200:
        raise SafeRequestError(f"crt.sh returned HTTP {response['status']}")
    data = json.loads(response["text"])
    if not isinstance(data, list):
        raise SafeRequestError("Unexpected crt.sh response shape")

    names: set[str] = set()
    for entry in data:
        for raw_name in str(entry.get("name_value", "")).splitlines():
            name = raw_name.strip().lower().lstrip("*.").rstrip(".")
            if name.endswith("." + domain) or name == domain:
                names.add(name)
    return {"subdomains": sorted(names), "certificate_rows": len(data)}


async def collect(
    domain: str, settings: Settings
) -> CollectorOutcome:  # pragma: no cover - requires external network
    started = time.perf_counter()
    try:
        result = await asyncio.to_thread(_query, domain, settings.outbound_timeout_seconds + 2)
    except (SafeRequestError, json.JSONDecodeError, ValueError) as exc:
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="error",
            data_origin="LIVE",
            notes=f"Certificate Transparency lookup failed: {exc}",
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    subdomains: list[str] = result["subdomains"]
    findings: list[dict[str, Any]] = []
    if len(subdomains) > 1:
        findings.append(
            build_finding(
                prefix="ct",
                key="subdomain-inventory",
                domain=domain,
                source=ThreatSource.CERTIFICATE_TRANSPARENCY.value,
                source_channel="crt.sh certificate transparency logs",
                severity=SeverityLevel.INFO.value,
                title=f"{len(subdomains)} subdomain(s) disclosed in Certificate Transparency logs",
                summary=(
                    "Public CT logs reveal the external attack surface of the organisation. "
                    "This is expected for TLS but should be reviewed for forgotten or staging hosts."
                ),
                raw_payload=json.dumps({"subdomains": subdomains[:100]}, ensure_ascii=False),
                mitre="T1595 Active Scanning",
                confidence=0.95,
                remediation="Review the subdomain inventory, retire unused hosts and monitor newly issued certificates.",
                data_origin="LIVE",
                metadata={
                    "probe": "ct",
                    "subdomain_count": len(subdomains),
                    "subdomains": subdomains[:50],
                },
            )
        )

    return CollectorOutcome(
        name=NAME,
        layer=LAYER,
        status="ok",
        data_origin="LIVE",
        findings=findings,
        notes=f"{len(subdomains)} unique names across {result['certificate_rows']} certificate rows",
        duration_ms=(time.perf_counter() - started) * 1000,
        details={"subdomains": subdomains[:200], "certificate_rows": result["certificate_rows"]},
    )
