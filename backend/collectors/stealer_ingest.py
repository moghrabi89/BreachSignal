"""
Parser for manually supplied infostealer log excerpts.

Real functionality: parses the common ``URL / USER / PASS`` block format and
``email:password`` lines, extracts the target domain and stores only a masked
password marker. Plaintext passwords are never persisted or returned.

URL handling: both ``URL: https://...`` labelled lines and raw bare URLs are
supported. The original observed URL is preserved verbatim; the normalised
host/domain is stored separately. No scheme, port, or path is silently dropped.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlsplit

from backend.collectors.base import stable_id, utc_now
from backend.models import SeverityLevel, normalize_domain

MAX_RECORDS = 500
_LABELLED_URL_RE = re.compile(r"URL:\s*(\S+)", re.IGNORECASE)
_RAW_URL_RE = re.compile(
    r"\b(https?://[^\s]+)", re.IGNORECASE
)
_USER_RE = re.compile(r"USER(?:NAME)?:\s*(\S+)", re.IGNORECASE)
_PASS_RE = re.compile(r"PASS(?:WORD)?:\s*(.+)", re.IGNORECASE)
_LINE_CRED_RE = re.compile(r"^([^\s:]+@[^\s:]+):(.+)$")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _domain_from_url(url: str) -> str:
    try:
        host = (urlsplit(url if "://" in url else "https://" + url).hostname or "").lower()
    except ValueError:
        return ""
    try:
        return normalize_domain(host)
    except ValueError:
        return ""


def _domain_from_email(email: str) -> str:
    if "@" not in email:
        return ""
    try:
        return normalize_domain(email.rsplit("@", 1)[1])
    except ValueError:
        return ""


def _extract_url(block: str) -> str:
    """Extract a URL from a block, preferring an explicit URL: label.

    Falls back to the first raw https/http URL found in the block. The returned
    URL is preserved verbatim (scheme, port, path all intact).
    """
    labelled = _LABELLED_URL_RE.search(block)
    if labelled:
        return labelled.group(1).strip()
    raw = _RAW_URL_RE.search(block)
    if raw:
        return raw.group(1).strip()
    return ""


def _record(domain: str, username: str, url: str, raw: str, source: str) -> dict[str, Any]:
    fingerprint = hashlib.sha256(f"{domain}|{username}|{url}".encode()).hexdigest()[:16]
    ip_match = _IP_RE.search(raw)
    # Normalised host/domain derived from the URL (or email fallback)
    host = _domain_from_url(url) if url else ""
    return {
        "id": stable_id("ingest", domain, username, url),
        "timestamp": utc_now(),
        "target_domain": domain,
        "username": username[:320],
        "password_masked": "********",
        "compromised_service_url": (url or f"https://{domain}/")[:500],
        "observed_url": url[:500] if url else "",
        "host": host,
        "stealer_malware_family": source[:120] or "Manual upload",
        "infected_machine_os": "Unknown (manual upload)",
        "infected_machine_ip": ip_match.group(0) if ip_match else "",
        "infected_machine_country": "Unknown",
        "antivirus_installed": "Unknown",
        "cookies_count": 0,
        "autofill_count": 0,
        "has_active_session": False,
        "remediation_status": "PENDING",
        "data_origin": "MANUAL",
        "fingerprint": fingerprint,
        "severity": SeverityLevel.HIGH.value,
        "confidence": 0.75,
        "evidence": "manual-upload",
    }


def parse_stealer_text(
    text: str, source: str = "Manual upload"
) -> tuple[list[dict[str, Any]], int]:
    """Return (records, skipped_count)."""
    records: list[dict[str, Any]] = []
    skipped = 0
    seen: set[str] = set()

    blocks = re.split(r"\n\s*\n", (text or "").strip())[: MAX_RECORDS * 2]
    for block in blocks:
        if len(records) >= MAX_RECORDS:
            break
        url = _extract_url(block)
        user_match = _USER_RE.search(block)
        pass_match = _PASS_RE.search(block)
        username = user_match.group(1).strip() if user_match else ""
        password = pass_match.group(1).strip() if pass_match else ""

        if not username or not password:
            for line in block.splitlines():
                match = _LINE_CRED_RE.match(line.strip())
                if match:
                    username, password = match.group(1), match.group(2)
                    break

        if not username or not password:
            skipped += 1
            continue
        if len(password) > 512 or len(username) > 320:
            skipped += 1
            continue

        domain = _domain_from_url(url) or _domain_from_email(username)
        if not domain:
            skipped += 1
            continue

        record = _record(domain, username, url, block, source)
        if record["id"] in seen:
            skipped += 1
            continue
        seen.add(record["id"])
        records.append(record)

    return records, skipped
