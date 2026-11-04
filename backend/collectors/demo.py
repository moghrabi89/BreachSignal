"""
Clearly-labelled simulated collectors.

These collectors do NOT crawl Tor, Telegram, Git repositories, paste sites or
stealer-log markets. They generate deterministic, realistic-looking demo
evidence so the UI and the scoring pipeline can be exercised offline. Every
record is marked ``SIMULATED`` and every finding title is prefixed ``[DEMO]``.
They are disabled automatically when ``DEMO_MODE=false``.
"""

from __future__ import annotations

import random
from typing import Any

from backend.collectors.base import CollectorOutcome, build_finding, utc_now
from backend.models import SeverityLevel, ThreatSource

MALWARE_FAMILIES = ["RedLine", "Vidar", "LummaC2", "Raccoon v2", "MetaStealer"]
COUNTRIES = ["Germany", "United Arab Emirates", "United Kingdom", "Brazil", "Poland"]
OS_NAMES = ["Windows 11 Pro", "Windows 10 Enterprise", "macOS Sonoma", "Ubuntu 22.04"]
AV_NAMES = ["Windows Defender", "CrowdStrike Falcon", "Kaspersky", "None detected"]
BROKERS = ["0xGhost", "NightHawk", "SilentBroker", "AccessKing"]


def _rng(domain: str, layer: int) -> random.Random:
    return random.Random(f"{domain}|{layer}|demo-v3")


def _finding(domain: str, layer: int, key: str, **kwargs: Any) -> dict[str, Any]:
    return build_finding(
        prefix=f"demo-l{layer}",
        key=key,
        domain=domain,
        data_origin="SIMULATED",
        metadata={"demo": True, "generator": f"demo-layer-{layer}"},
        **kwargs,
    )


def _demo_headers() -> str:
    return "Demo mode: simulated evidence, not collected from a live source"


def code_findings(domain: str) -> CollectorOutcome:
    rng = _rng(domain, 3)
    findings = [
        _finding(
            domain,
            3,
            "github-secret",
            source=ThreatSource.CODE_REPO.value,
            source_channel="[DEMO] GitHub public repository scan",
            severity=SeverityLevel.HIGH.value,
            title="[DEMO] Hard-coded API credential in a public repository",
            summary=(
                f"A simulated public commit under the {domain} namespace contains a "
                "long-lived cloud API key. In a real deployment this would be confirmed "
                "with the repository owner and the provider's key-scanning API."
            ),
            raw_payload=(
                f"[SIMULATED] repo: github.com/{domain.split('.')[0]}-infra/deploy\n"
                f"commit: {rng.randrange(10**11, 10**12)}\n"
                "match: AWS_SECRET_ACCESS_KEY=<redacted-demo-value>\n"
                f"{_demo_headers()}"
            ),
            mitre="T1552.001 Unsecured Credentials: Credentials In Files",
            confidence=0.55,
            remediation="Rotate the credential, purge repository history and enable secret scanning.",
        ),
        _finding(
            domain,
            3,
            "paste-mention",
            source=ThreatSource.PASTE_SITE.value,
            source_channel="[DEMO] Paste site keyword monitor",
            severity=SeverityLevel.MEDIUM.value,
            title="[DEMO] Brand and domain mentioned in a paste",
            summary=(
                f"A simulated paste mentions {domain} alongside a list of employee "
                "e-mail addresses. No password material is included."
            ),
            raw_payload=(
                f"[SIMULATED] paste id: demo-{rng.randrange(100000, 999999)}\n"
                f"keyword: {domain}\nrecords: 42 e-mail addresses\n{_demo_headers()}"
            ),
            mitre="T1598 Phishing for Information",
            confidence=0.45,
            remediation="Assess the paste content and warn exposed staff about targeted phishing.",
        ),
    ]
    return CollectorOutcome(
        name="Code & Paste Recon (simulated)",
        layer=3,
        status="simulated",
        data_origin="SIMULATED",
        findings=findings,
        notes="DEMO DATA: no GitHub, GitLab or paste-site API was queried.",
    )


def stealer_records(domain: str) -> list[dict[str, Any]]:
    rng = _rng(domain, 4)
    records: list[dict[str, Any]] = []
    for index in range(3):
        username = f"demo.user{index + 1}@{domain}"
        records.append(
            {
                "id": f"demo-stealer-{index + 1}-{domain}",
                "timestamp": utc_now(),
                "target_domain": domain,
                "username": username,
                "password_masked": "********",
                "compromised_service_url": f"https://{domain}/login",
                "stealer_malware_family": rng.choice(MALWARE_FAMILIES),
                "infected_machine_os": rng.choice(OS_NAMES),
                "infected_machine_ip": f"203.0.113.{rng.randrange(10, 250)}",
                "infected_machine_country": rng.choice(COUNTRIES),
                "antivirus_installed": rng.choice(AV_NAMES),
                "cookies_count": rng.randrange(5, 900),
                "autofill_count": rng.randrange(0, 40),
                "has_active_session": index == 0,
                "remediation_status": "PENDING",
                "data_origin": "SIMULATED",
                "severity": SeverityLevel.CRITICAL.value
                if index == 0
                else SeverityLevel.HIGH.value,
                "confidence": 0.98,
            }
        )
    return records


def iab_listings(domain: str) -> list[dict[str, Any]]:
    rng = _rng(domain, 7)
    listings: list[dict[str, Any]] = []
    for index in range(2):
        listings.append(
            {
                "id": f"demo-iab-{index + 1}-{domain}",
                "discovered_at": utc_now(),
                "broker_handle": rng.choice(BROKERS),
                "target_industry": "Financial Services",
                "target_country": "United Arab Emirates",
                "target_domain_hint": domain,
                "revenue_range": "$50M-$100M",
                "access_type": "VPN appliance with valid MFA session"
                if index == 0
                else "RDP exposed to the Internet",
                "privilege_level": "Domain Admin" if index == 0 else "Local Admin",
                "asking_price_usd": rng.choice([8000, 12000, 25000]),
                "asking_price_crypto": f"{rng.uniform(0.1, 0.6):.3f} BTC",
                "forum_origin": "[DEMO] Simulated IAB forum",
                "escrow_verified": index == 0,
                "mitre_kill_chain_stage": "Initial Access (TA0001)",
                "recommended_mitigation": "Invalidate all VPN sessions, enforce phishing-resistant MFA and rotate privileged credentials.",
                "data_origin": "SIMULATED",
                "severity": SeverityLevel.CRITICAL.value
                if index == 0
                else SeverityLevel.HIGH.value,
                "confidence": 0.9,
            }
        )
    return listings


def stealer_outcome(domain: str) -> CollectorOutcome:
    records = stealer_records(domain)
    findings = [
        _finding(
            domain,
            4,
            f"stealer-{index}",
            source=ThreatSource.STEALER_LOG.value,
            source_channel="[DEMO] Infostealer log marketplace",
            severity=record["severity"],
            title="[DEMO] Corporate credential present in an infostealer log",
            summary=(
                f"Simulated infostealer evidence for {record['username']} "
                f"({record['stealer_malware_family']}). Password material is never stored."
            ),
            raw_payload=(
                f"[SIMULATED] family={record['stealer_malware_family']} "
                f"os={record['infected_machine_os']} cookies={record['cookies_count']}\n"
                f"{_demo_headers()}"
            ),
            mitre="T1555.003 Credentials from Web Browsers",
            confidence=0.98,
            remediation="Force a password reset, revoke sessions and investigate the infected host.",
        )
        for index, record in enumerate(records)
    ]
    return CollectorOutcome(
        name="Stealer Log Monitor (simulated)",
        layer=4,
        status="simulated",
        data_origin="SIMULATED",
        findings=findings,
        notes="DEMO DATA: credentials are synthetic and masked.",
        details={"stealers": records},
    )


def teleint_findings(domain: str) -> CollectorOutcome:
    rng = _rng(domain, 5)
    findings = [
        _finding(
            domain,
            5,
            "telegram-sale",
            source=ThreatSource.TELEINT.value,
            source_channel="[DEMO] Telegram channel monitor",
            severity=SeverityLevel.HIGH.value,
            title="[DEMO] Access offer posted in a monitored channel",
            summary=(
                f"A simulated Telegram post offers access to a company matching {domain}. "
                "No live Telegram API was queried."
            ),
            raw_payload=(
                f"[SIMULATED] channel=demo_iab_{rng.randrange(100, 999)}\n"
                f"message: 'selling access to {domain} - VPN + mailbox'\n{_demo_headers()}"
            ),
            mitre="T1598 Phishing for Information",
            confidence=0.6,
            remediation="Correlate with VPN and mailbox audit logs; verify no unauthorised sessions exist.",
        ),
        _finding(
            domain,
            5,
            "discord-mention",
            source=ThreatSource.TELEINT.value,
            source_channel="[DEMO] Discord OSINT monitor",
            severity=SeverityLevel.LOW.value,
            title="[DEMO] Domain discussed in an underground Discord server",
            summary=f"A simulated Discord message references {domain} in a credential-trading context.",
            raw_payload=f"[SIMULATED] server=demo-market\n{_demo_headers()}",
            mitre="T1593 Search Open Websites/Domains",
            confidence=0.4,
            remediation="Monitor for follow-up activity; avoid engaging with the actors.",
        ),
    ]
    return CollectorOutcome(
        name="TELEINT Monitor (simulated)",
        layer=5,
        status="simulated",
        data_origin="SIMULATED",
        findings=findings,
        notes="DEMO DATA: no Telegram/Discord API was queried.",
    )


def tor_findings(domain: str) -> CollectorOutcome:
    rng = _rng(domain, 6)
    findings = [
        _finding(
            domain,
            6,
            "tor-thread",
            source=ThreatSource.DARKNET_FORUM.value,
            source_channel="[DEMO] Tor forum crawler",
            severity=SeverityLevel.HIGH.value,
            title="[DEMO] Threat actor claims access to the organisation",
            summary=(
                f"A simulated Tor forum thread claims to hold {domain} data. "
                "No onion service was contacted."
            ),
            raw_payload=(
                f"[SIMULATED] thread=demo-{rng.randrange(10000, 99999)}\n"
                f"claim: 'initial access to {domain}'\n{_demo_headers()}"
            ),
            mitre="T1590 Gather Victim Network Information",
            confidence=0.5,
            remediation="Treat as unverified; check for matching intrusions in EDR and identity logs.",
        ),
        _finding(
            domain,
            6,
            "tor-leak",
            source=ThreatSource.DARKNET_FORUM.value,
            source_channel="[DEMO] Tor leak-site monitor",
            severity=SeverityLevel.MEDIUM.value,
            title="[DEMO] Organisation listed on a leak-site watch page",
            summary=f"A simulated leak-site page lists {domain} without published samples.",
            raw_payload=f"[SIMULATED] page=demo-leak\n{_demo_headers()}",
            mitre="T1657 Financial Theft",
            confidence=0.35,
            remediation="Do not contact the actors; preserve evidence and validate the claim internally.",
        ),
    ]
    return CollectorOutcome(
        name="Darknet Crawler (simulated)",
        layer=6,
        status="simulated",
        data_origin="SIMULATED",
        findings=findings,
        notes="DEMO DATA: Tor is not used and no onion service is contacted.",
    )


def iab_outcome(domain: str) -> CollectorOutcome:
    listings = iab_listings(domain)
    findings = [
        _finding(
            domain,
            7,
            f"iab-{index}",
            source=ThreatSource.INITIAL_ACCESS_BROKER.value,
            source_channel="[DEMO] IAB marketplace",
            severity=listing["severity"],
            title="[DEMO] Initial-access broker listing matches the organisation",
            summary=(
                f"A simulated broker ({listing['broker_handle']}) offers "
                f"{listing['access_type']} for ${listing['asking_price_usd']:,}."
            ),
            raw_payload=(
                f"[SIMULATED] broker={listing['broker_handle']} "
                f"access={listing['access_type']} price=${listing['asking_price_usd']}\n"
                f"{_demo_headers()}"
            ),
            mitre="T1078 Valid Accounts",
            confidence=0.9,
            remediation=listing["recommended_mitigation"],
        )
        for index, listing in enumerate(listings)
    ]
    return CollectorOutcome(
        name="Initial Access Broker Tracker (simulated)",
        layer=7,
        status="simulated",
        data_origin="SIMULATED",
        findings=findings,
        notes="DEMO DATA: listings are synthetic.",
        details={"iab_listings": listings},
    )
