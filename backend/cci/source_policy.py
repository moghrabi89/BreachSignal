"""Deterministic CCI source policy and source-identity normalization."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from backend.cci.contracts import SourceAccessClass, SourcePolicyDecision

_TRACKING_QUERY_KEYS = {"fbclid", "gclid", "msclkid"}

_SENSITIVE_QUERY_KEYS = {
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "authorization",
    "code",
    "key",
    "password",
    "secret",
    "session",
    "signature",
    "token",
}


@dataclass(frozen=True)
class SourcePolicyResult:
    decision: SourcePolicyDecision
    reason: str


def canonicalize_source_reference(reference: str, access_class: SourceAccessClass) -> str:
    value = reference.strip()
    if value.startswith("urn:breachsignal:"):
        if access_class not in {
            SourceAccessClass.USER_SUPPLIED_LICENSED,
            SourceAccessClass.AUTHORIZED_OBSERVED_ENV,
        }:
            raise ValueError(
                "BreachSignal URNs are reserved for user-supplied or explicitly authorized sources"
            )
        if any(character.isspace() for character in value):
            raise ValueError("canonical_reference URN must not contain whitespace")
        return value

    split = urlsplit(value)
    if split.scheme.lower() != "https":
        raise ValueError("canonical_reference must use HTTPS or an authorized BreachSignal URN")
    if not split.hostname:
        raise ValueError("canonical_reference must include a hostname")
    if split.username or split.password:
        raise ValueError("canonical_reference must not contain embedded credentials")
    if split.fragment:
        raise ValueError("canonical_reference must not contain a URL fragment")

    hostname = split.hostname.rstrip(".").lower()
    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise ValueError("localhost references are not valid external CCI sources")
    try:
        address = ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise ValueError("non-global IP literals are not valid external CCI sources")

    normalized_query: list[tuple[str, str]] = []
    for key, value in parse_qsl(split.query, keep_blank_values=True):
        lowered = key.strip().lower()
        normalized_key = lowered.replace("-", "_")
        if (
            lowered in _SENSITIVE_QUERY_KEYS
            or normalized_key in _SENSITIVE_QUERY_KEYS
            or lowered == "sig"
            or any(
                marker in normalized_key
                for marker in ("token", "secret", "password", "signature", "credential")
            )
        ):
            raise ValueError("canonical_reference query must not contain credential-like parameters")
        if lowered.startswith("utm_") or lowered in _TRACKING_QUERY_KEYS:
            continue
        normalized_query.append((key, value))
    normalized_query.sort(key=lambda item: (item[0].lower(), item[1]))

    try:
        port = split.port
    except ValueError as exc:
        raise ValueError("canonical_reference contains an invalid port") from exc

    host = hostname
    if ":" in hostname and not hostname.startswith("["):
        host = f"[{hostname}]"
    netloc = host if port in {None, 443} else f"{host}:{port}"
    path = "" if split.path == "/" else split.path.rstrip("/")
    query = urlencode(normalized_query, doseq=True)
    return urlunsplit(("https", netloc, path, query, ""))


def evaluate_source_policy(access_class: SourceAccessClass) -> SourcePolicyResult:
    if access_class == SourceAccessClass.RESTRICTED_PROHIBITED:
        return SourcePolicyResult(
            SourcePolicyDecision.BLOCK,
            "Restricted/prohibited source class cannot enter the CCI registry.",
        )
    if access_class == SourceAccessClass.PUBLIC_SECONDARY:
        return SourcePolicyResult(
            SourcePolicyDecision.ALLOW_WITH_RESTRICTIONS,
            "Secondary source is retained as a lead/corroboration source, not primary authority.",
        )
    if access_class in {
        SourceAccessClass.USER_SUPPLIED_LICENSED,
        SourceAccessClass.AUTHORIZED_OBSERVED_ENV,
    }:
        return SourcePolicyResult(
            SourcePolicyDecision.ALLOW_WITH_RESTRICTIONS,
            "Use remains bounded by the recorded license/authorization scope.",
        )
    return SourcePolicyResult(
        SourcePolicyDecision.ALLOW,
        "Source class is permitted for metadata registration under the Phase 0 source policy.",
    )

def source_ttl_days(source: dict[str, Any]) -> int:
    """Return the frozen Phase 0 TTL for one persisted source."""
    access = str(source["access_class"])
    source_type = str(source["source_type"])
    if access == SourceAccessClass.PUBLIC_STANDARD_RESEARCH.value:
        return 365
    if access in {
        SourceAccessClass.OPEN_SOURCE_LICENSED.value,
        SourceAccessClass.USER_SUPPLIED_LICENSED.value,
        SourceAccessClass.AUTHORIZED_OBSERVED_ENV.value,
        SourceAccessClass.PUBLIC_SECONDARY.value,
    }:
        return 30
    if (
        access == SourceAccessClass.PUBLIC_PRIMARY.value
        and source_type == "DOCUMENTATION"
    ):
        return 60
    return 30

