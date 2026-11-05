"""
Entity extraction for OSINT / DARKINT text.

Extracts domains, e-mails, IPv4 addresses, CVEs and crypto wallets while
filtering out file extensions and invalid addresses. Input is bounded to keep
worst-case CPU predictable.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

MAX_TEXT_LENGTH = 100_000


class ThreatEntityExtractor:
    EMAIL_REGEX = re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b")
    DOMAIN_REGEX = re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"
    )
    CANDIDATE_IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    CVE_REGEX = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
    BTC_REGEX = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
    XMR_REGEX = re.compile(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")

    EXCLUDED_FILE_EXTENSIONS = {
        "js",
        "css",
        "py",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "html",
        "json",
        "xml",
        "ts",
        "jsx",
        "tsx",
        "md",
        "txt",
        "pdf",
        "zip",
        "tar",
        "gz",
        "exe",
        "dll",
        "so",
        "bin",
        "sh",
        "bat",
        "env",
        "log",
        "lock",
        "yml",
        "yaml",
        "toml",
        "sql",
        "php",
        "asp",
        "aspx",
        "jsp",
        "c",
        "cpp",
        "h",
        "ico",
        "woff",
        "woff2",
        "map",
        "bundle",
        "min",
        "vue",
        "scss",
        "less",
    }

    DARKNET_SLANG = {
        "rdp": "Remote Desktop Protocol (Port 3389) Access",
        "da": "Domain Administrator Privilege",
        "logs": "Infostealer Exfiltrated Credentials & Cookies",
        "drop": "Targeted Data Leak Dump",
        "stealer": "Malware variant designed for credential exfiltration",
        "fud": "Fully Undetectable malware binary",
        "escrow": "Cryptographic mediator guaranteeing underground transactions",
        "c2": "Command & Control server infrastructure",
        "whale": "High Net Worth / C-Suite Corporate Target",
        "vpn access": "Initial corporate network foothold via VPN Gateway",
        "webshell": "Persistent web backdoor installed on target webserver",
    }

    THREAT_ACTORS = {
        "lockbit": {
            "name": "LockBit 3.0 (Black)",
            "origin": "Eastern Europe",
            "technique": "T1486 Data Encrypted for Impact",
        },
        "blackcat": {
            "name": "ALPHV / BlackCat",
            "origin": "Transnational",
            "technique": "T1486 Data Encrypted for Impact",
        },
        "clop": {
            "name": "TA505 / CLOP",
            "origin": "Russian-speaking",
            "technique": "T1190 Exploit Public-Facing Application",
        },
        "redline": {
            "name": "RedLine Stealer Group",
            "origin": "Underground MaaS",
            "technique": "T1555 Credentials from Password Stores",
        },
        "lumma": {
            "name": "LummaC2 Stealer Group",
            "origin": "Underground MaaS",
            "technique": "T1539 Steal Web Session Cookie",
        },
        "raccoon": {
            "name": "Raccoon Stealer v2",
            "origin": "Underground MaaS",
            "technique": "T1552 Unsecured Credentials",
        },
    }

    @classmethod
    def validate_domain(cls, domain: str) -> bool:
        value = (domain or "").strip().lower().rstrip(".")
        parts = value.split(".")
        if len(parts) < 2 or len(value) > 253:
            return False
        if any(
            not part or len(part) > 63 or part.startswith("-") or part.endswith("-")
            for part in parts
        ):
            return False
        tld = parts[-1]
        if tld in cls.EXCLUDED_FILE_EXTENSIONS:
            return False
        if not tld.isalpha() or len(tld) < 2:
            return False
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return True
        return False

    @classmethod
    def validate_ip(cls, candidate: str) -> bool:
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            return False
        return ip.version == 4

    @classmethod
    def extract_entities(cls, text: str) -> dict[str, Any]:
        text = (text or "")[:MAX_TEXT_LENGTH]
        emails = sorted(set(cls.EMAIL_REGEX.findall(text)))
        raw_domains = set(cls.DOMAIN_REGEX.findall(text))
        raw_domains.update(email.split("@", 1)[1] for email in emails)
        domains = sorted(domain for domain in raw_domains if cls.validate_domain(domain))

        raw_ips = set(cls.CANDIDATE_IP_REGEX.findall(text))
        ips = sorted(ip for ip in raw_ips if cls.validate_ip(ip))

        cves = sorted({cve.upper() for cve in cls.CVE_REGEX.findall(text)})
        btc_wallets = sorted(set(cls.BTC_REGEX.findall(text)))
        xmr_wallets = sorted(set(cls.XMR_REGEX.findall(text)))

        lower_text = text.lower()
        # Threat actor matching uses word boundaries to avoid substring
        # false positives (e.g. "lock" matching "lockbit" or "bit" matching
        # "blackcat"). Each actor key is matched as a whole word.
        actors: list[dict[str, str]] = []
        for key, info in cls.THREAT_ACTORS.items():
            if re.search(r"\b" + re.escape(key) + r"\b", lower_text):
                actors.append({**info, "match_type": "MENTION", "matched_key": key})
        slang = {
            slang.upper(): meaning
            for slang, meaning in cls.DARKNET_SLANG.items()
            if re.search(r"\b" + re.escape(slang) + r"\b", lower_text)
        }

        return {
            "emails": emails,
            "domains": domains,
            "ips": ips,
            "cves": cves,
            "crypto_wallets": {"btc": btc_wallets, "xmr": xmr_wallets},
            "detected_threat_actors": actors,
            "decoded_slang": slang,
        }
