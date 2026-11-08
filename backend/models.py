"""Validated request/response models for the BreachSignal API."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_RESERVED_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa", ".onion")


def normalize_domain(value: str) -> str:
    """Normalise user input and reject anything that is not a public FQDN."""
    if not isinstance(value, str):
        raise ValueError("Domain must be a string")
    candidate = value.strip().lower()
    for prefix in ("https://", "http://"):
        if candidate.startswith(prefix):
            candidate = candidate[len(prefix) :]
    candidate = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    candidate = candidate.rstrip(".")
    if not candidate:
        raise ValueError("Domain is required")
    if candidate.isdigit() or "." not in candidate:
        raise ValueError("A fully-qualified domain name is required")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not accepted; provide a domain name")
    if candidate.endswith(_RESERVED_SUFFIXES):
        raise ValueError("Reserved/onion hostnames are not accepted by the scanner")
    try:
        ascii_domain = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Domain contains invalid international characters") from exc
    if not _DOMAIN_RE.fullmatch(ascii_domain):
        raise ValueError("Invalid domain name")
    return ascii_domain


class SeverityLevel(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ThreatSource(StrEnum):
    SURFACE_OSINT = "Surface OSINT (DNS/TLS/HTTP)"
    CERTIFICATE_TRANSPARENCY = "Certificate Transparency"
    DARKNET_FORUM = "Darknet Forum (Tor/I2P)"
    TELEINT = "TELEINT (Telegram/Discord)"
    STEALER_LOG = "Stealer Log (RedLine/Vidar/Lumma)"
    INITIAL_ACCESS_BROKER = "Initial Access Broker (IAB)"
    CODE_REPO = "Code Repository (GitHub/GitLab)"
    PASTE_SITE = "Paste Site (Pastebin/Ghostbin)"
    EXPOSED_BUCKET = "Exposed Bucket (S3/Azure Blob)"
    CARDING_DUMP = "Carding & Financial Dump"
    DATA_BREACH = "Data Breach (Have I Been Pwned)"


class DataOrigin(StrEnum):
    LIVE = "LIVE"
    MANUAL = "MANUAL"
    SIMULATED = "SIMULATED"


class Criticality(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ThreatFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=3, max_length=80)
    timestamp: str
    target_domain: str
    target_entity: str
    source: ThreatSource
    source_channel: str = Field(min_length=1, max_length=200)
    severity: SeverityLevel
    risk_score: float = Field(ge=0.0, le=100.0)
    original_risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    title: str = Field(min_length=3, max_length=200)
    summary: str = Field(min_length=3, max_length=2000)
    raw_payload_snippet: str = Field(max_length=4000)
    mitre_attack_technique: str = Field(max_length=120)
    confidence: float = Field(ge=0.0, le=1.0)
    remediation_action: str = Field(max_length=1000)
    status: str = Field(default="ACTIVE", max_length=64)
    data_origin: DataOrigin = DataOrigin.LIVE
    metadata: dict[str, Any] = Field(default_factory=dict)


class StealerCredential(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    timestamp: str
    target_domain: str
    username: str = Field(max_length=320)
    password_masked: str = Field(max_length=32)
    compromised_service_url: str = Field(max_length=500)
    stealer_malware_family: str = Field(max_length=120)
    infected_machine_os: str = Field(max_length=120)
    infected_machine_ip: str = Field(max_length=64)
    infected_machine_country: str = Field(max_length=120)
    antivirus_installed: str = Field(max_length=120)
    cookies_count: int = Field(default=0, ge=0)
    autofill_count: int = Field(default=0, ge=0)
    has_active_session: bool = False
    remediation_status: str = "PENDING"
    data_origin: DataOrigin = DataOrigin.MANUAL


class InitialAccessListing(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    discovered_at: str
    broker_handle: str = Field(max_length=120)
    target_industry: str = Field(max_length=120)
    target_country: str = Field(max_length=120)
    target_domain_hint: str = Field(max_length=200)
    revenue_range: str = Field(max_length=120)
    access_type: str = Field(max_length=200)
    privilege_level: str = Field(max_length=200)
    asking_price_usd: int = Field(ge=0)
    asking_price_crypto: str = Field(max_length=120)
    forum_origin: str = Field(max_length=200)
    escrow_verified: bool = False
    mitre_kill_chain_stage: str = Field(max_length=200)
    recommended_mitigation: str = Field(max_length=1000)
    data_origin: DataOrigin = DataOrigin.MANUAL


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    domain: str
    organization_name: str = Field(min_length=1, max_length=120)
    industry: str = Field(default="Commercial Enterprise", max_length=120)
    criticality: Criticality = Criticality.CRITICAL
    created_at: str
    monitored_keywords: list[str] = Field(default_factory=list, max_length=50)
    total_threats_detected: int = Field(default=0, ge=0)
    average_risk_score: float = Field(default=0.0, ge=0.0, le=100.0)
    data_origin: DataOrigin = DataOrigin.LIVE
    verification_status: str = "UNVERIFIED"
    verified_at: str | None = None


class AssetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str
    organization_name: str = Field(min_length=1, max_length=120)
    industry: str = Field(default="Commercial Enterprise", max_length=120)
    criticality: Criticality = Criticality.HIGH
    monitored_keywords: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        return normalize_domain(value)

    @field_validator("monitored_keywords")
    @classmethod
    def _keywords(cls, values: list[str]) -> list[str]:
        cleaned = []
        for value in values:
            item = value.strip().lower()[:64]
            if item and item not in cleaned:
                cleaned.append(item)
        return cleaned


AdaptivePolicyProfile = Literal[
    "LOCAL_SAFE",
    "AUTHORIZED_VALIDATION",
    "AUTHENTICATED_APP_VALIDATION",
    "DAST_INJECTION_VALIDATION",
    "BUSINESS_LOGIC_VALIDATION",
    "CONTROLLED_EXPLOITABILITY",
    "CONTINUOUS_RETEST",
]

class AdaptiveExecutionGrantCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domain: str
    policy_profile: AdaptivePolicyProfile
    mutation_allowed: bool = False
    reason: str = Field(min_length=10, max_length=500)
    ttl_minutes: int = Field(default=30, ge=1, le=1440)

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        return normalize_domain(value)

RuntimeCredentialType = Literal["SESSION_COOKIE", "BEARER_TOKEN", "API_KEY"]


class RuntimeAuthPersonaRequest(BaseModel):
    """Ephemeral target-application credential supplied only for one authorized scan."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    credential_type: RuntimeCredentialType
    credential: SecretStr = Field(repr=False)
    persona_role: Literal[
        "STANDARD_USER",
        "PRIVILEGED_USER",
        "ADMINISTRATOR",
        "CUSTOM",
    ] = "STANDARD_USER"
    role_hint: str = Field(default="standard", min_length=1, max_length=80)
    header_name: str = Field(default="Authorization", min_length=1, max_length=120)
    cookie_name: str = Field(default="session", min_length=1, max_length=120)
    expires_at: str | None = Field(default=None, max_length=64)


class AdaptiveRuntimeContextRequest(BaseModel):
    """Memory-only execution material. This object is excluded from ScanRequest serialization."""

    model_config = ConfigDict(extra="forbid")

    owner_context: RuntimeAuthPersonaRequest | None = None
    challenger_contexts: list[RuntimeAuthPersonaRequest] = Field(default_factory=list, max_length=8)
    unauthorized_contexts: list[RuntimeAuthPersonaRequest] = Field(default_factory=list, max_length=8)
    rfi_probe_url: str | None = Field(default=None, max_length=2048)
    rfi_canary_marker: SecretStr | None = Field(default=None, repr=False)

    @model_validator(mode="after")
    def _rfi_pair(self) -> AdaptiveRuntimeContextRequest:
        has_url = bool((self.rfi_probe_url or "").strip())
        has_marker = bool(
            self.rfi_canary_marker
            and self.rfi_canary_marker.get_secret_value().strip()
        )
        if has_url != has_marker:
            raise ValueError("rfi_probe_url and rfi_canary_marker must be supplied together")
        if has_url and not str(self.rfi_probe_url).startswith(("http://", "https://")):
            raise ValueError("rfi_probe_url must use http:// or https://")
        return self


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str
    organization_name: str | None = Field(default=None, max_length=120)
    criticality: Criticality = Criticality.HIGH
    deep_scan_surface: bool = True
    deep_scan_code: bool = True
    deep_scan_paste: bool = True
    deep_scan_stealers: bool = True
    deep_scan_teleint: bool = True
    deep_scan_darknet: bool = True
    deep_scan_iab: bool = True
    urlscan_enabled: bool = False
    urlscan_public: bool = False
    hibp_enabled: bool = True
    include_simulated: bool = False
    scope_preset: AdaptivePolicyProfile | None = None
    policy_profile: AdaptivePolicyProfile | None = None
    execution_grant_id: str | None = Field(default=None, max_length=120)
    runtime_context: AdaptiveRuntimeContextRequest | None = Field(
        default=None,
        exclude=True,
        repr=False,
    )

    @model_validator(mode="after")
    def _consistent_policy_profile(self) -> ScanRequest:
        if self.scope_preset and self.policy_profile and self.scope_preset != self.policy_profile:
            raise ValueError(
                "scope_preset and policy_profile must match when both are supplied"
            )
        return self

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        return normalize_domain(value)

    @field_validator("organization_name")
    @classmethod
    def _org(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = " ".join(value.split())
        return cleaned[:120] or None


class AnalystOverrideRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_score: float = Field(ge=1.0, le=100.0)
    reason: str = Field(min_length=5, max_length=500)


class RemediationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm: bool = False
    action: Literal["RECORD_ONLY", "WEBHOOK"] = "RECORD_ONLY"
    target_url: str | None = Field(default=None, max_length=2048)
    dry_run: bool = True


class PwnedPasswordHashRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sha1_hash: str = Field(pattern=r"^[A-Fa-f0-9]{40}$")


class ProviderNotificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=120)
    message: str = Field(min_length=1, max_length=2000)
    metadata: dict[str, Any] = Field(default_factory=dict)


class WebhookTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=8, max_length=2048)
    integration_type: Literal["SIEM", "Slack", "Teams", "SOAR", "Generic"] = "Generic"


class StealerIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=5, max_length=200_000)
    source: str = Field(default="Manual upload", max_length=120)


class ApiKeyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(min_length=1, max_length=80)
    role: Literal["admin", "analyst", "viewer"] = "viewer"
    expires_in_days: int = Field(default=0, ge=0, le=3650)


class IABImportItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    broker_handle: str = Field(min_length=1, max_length=120)
    target_domain_hint: str = Field(min_length=3, max_length=200)
    target_industry: str = Field(default="Unknown", max_length=120)
    target_country: str = Field(default="Unknown", max_length=120)
    revenue_range: str = Field(default="Unknown", max_length=120)
    access_type: str = Field(min_length=1, max_length=200)
    privilege_level: str = Field(default="Unknown", max_length=200)
    asking_price_usd: int = Field(default=0, ge=0)
    asking_price_crypto: str = Field(default="", max_length=120)
    forum_origin: str = Field(default="Manual import", max_length=200)
    escrow_verified: bool = False
    mitre_kill_chain_stage: str = Field(default="Initial Access (TA0001)", max_length=200)
    recommended_mitigation: str = Field(
        default="Validate the claim and review authentication logs.", max_length=1000
    )
    source_reference: str = Field(default="", max_length=500)


class IABImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[IABImportItem] = Field(min_length=1, max_length=500)
    source: str = Field(default="Manual import", max_length=120)


class Paginated(BaseModel):
    items: list[dict[str, Any]]
    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)


def utc_now_iso() -> str:
    return datetime.utcnow().replace(tzinfo=None).isoformat() + "Z"
