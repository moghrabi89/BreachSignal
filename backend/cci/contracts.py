"""Strict contracts for BreachSignal CCI reference/source registry."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class SourceType(StrEnum):
    DOCUMENTATION = "DOCUMENTATION"
    REPOSITORY = "REPOSITORY"
    STANDARD = "STANDARD"
    RESEARCH = "RESEARCH"
    USER_SUPPLIED = "USER_SUPPLIED"
    AUTHORIZED_ENVIRONMENT = "AUTHORIZED_ENVIRONMENT"
    OTHER = "OTHER"


class SourceAccessClass(StrEnum):
    PUBLIC_PRIMARY = "PUBLIC_PRIMARY"
    OPEN_SOURCE_LICENSED = "OPEN_SOURCE_LICENSED"
    PUBLIC_STANDARD_RESEARCH = "PUBLIC_STANDARD_RESEARCH"
    PUBLIC_SECONDARY = "PUBLIC_SECONDARY"
    USER_SUPPLIED_LICENSED = "USER_SUPPLIED_LICENSED"
    AUTHORIZED_OBSERVED_ENV = "AUTHORIZED_OBSERVED_ENV"
    RESTRICTED_PROHIBITED = "RESTRICTED_PROHIBITED"


class SourcePolicyDecision(StrEnum):
    ALLOW = "ALLOW"
    ALLOW_WITH_RESTRICTIONS = "ALLOW_WITH_RESTRICTIONS"
    BLOCK = "BLOCK"


class SourceHealthState(StrEnum):
    UNKNOWN = "UNKNOWN"
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    UNAVAILABLE = "UNAVAILABLE"
    BLOCKED = "BLOCKED"


class SourceFreshnessState(StrEnum):
    UNKNOWN = "UNKNOWN"
    CURRENT = "CURRENT"
    STALE = "STALE"
    EXPIRED = "EXPIRED"


class ReferenceSourceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=200)
    source_type: SourceType
    access_class: SourceAccessClass
    canonical_reference: str = Field(min_length=5, max_length=2048)
    license_identifier: str = Field(default="", max_length=200)
    provenance: str = Field(min_length=3, max_length=2000)
    notes: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def validate_license_requirements(self) -> ReferenceSourceCreate:
        if self.access_class in {
            SourceAccessClass.OPEN_SOURCE_LICENSED,
            SourceAccessClass.USER_SUPPLIED_LICENSED,
        } and not self.license_identifier:
            raise ValueError(
                "license_identifier is required for licensed open-source or user-supplied sources"
            )
        return self


class ReferenceSource(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    natural_key: str
    name: str
    source_type: SourceType
    access_class: SourceAccessClass
    canonical_reference: str
    license_identifier: str
    provenance: str
    health_state: SourceHealthState
    freshness_state: SourceFreshnessState
    policy_decision: SourcePolicyDecision
    policy_reason: str
    last_successful_read_at: datetime | None = None
    last_checked_at: datetime | None = None
    fresh_until: datetime | None = None
    notes: str
    created_by: str
    created_at: datetime
    updated_at: datetime


class ReferenceSourcePage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ReferenceSource]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CciSourceSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_sources: int = Field(ge=0)
    by_access_class: dict[str, int]
    by_health_state: dict[str, int]
    by_freshness_state: dict[str, int]
    by_policy_decision: dict[str, int]
    schema_version: int = Field(ge=1)



class CapabilityCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    canonical_name: str = Field(min_length=2, max_length=200)
    version: str = Field(
        default="1.0",
        min_length=1,
        max_length=64,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._+\-]*$",
    )
    behavior_scope: str = Field(min_length=3, max_length=1000)
    parent_id: str = Field(min_length=6, max_length=64)
    ovp_class_id: str = Field(pattern=r"^OVP-(0[1-9]|1[0-7])$")
    aliases: list[str] = Field(default_factory=list, max_length=25)
    description: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def validate_alias_inputs(self) -> CapabilityCreate:
        if any(not alias.strip() for alias in self.aliases):
            raise ValueError("aliases must not contain empty values")
        if any(len(alias) > 200 for alias in self.aliases):
            raise ValueError("aliases must not exceed 200 characters")
        return self


class CapabilityAliasCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    alias: str = Field(min_length=1, max_length=200)


class CciCapability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    natural_key: str
    canonical_name: str
    normalized_name: str
    version: str
    behavior_scope: str
    parent_id: str | None = None
    ovp_class_id: str
    immutable_ovp_root: bool
    description: str
    created_by: str
    created_at: datetime
    updated_at: datetime
    aliases: list[str]


class CapabilityPage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[CciCapability]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CapabilityResolution(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    normalized_query: str
    matched_by: str = Field(pattern=r"^(CANONICAL|ALIAS)$")
    capability: CciCapability
