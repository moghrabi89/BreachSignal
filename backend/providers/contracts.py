"""Provider contracts for local-first/open-source intelligence integrations."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class ProviderKind(StrEnum):
    BREACH = "BREACH"
    WEB_INTELLIGENCE = "WEB_INTELLIGENCE"
    REPOSITORY = "REPOSITORY"
    AUDIT = "AUDIT"
    NOTIFICATION = "NOTIFICATION"


class ProviderStatus(StrEnum):
    READY = "READY"
    CONFIGURED = "CONFIGURED"
    DEGRADED = "DEGRADED"
    DISABLED = "DISABLED"
    UNAVAILABLE = "UNAVAILABLE"
    ERROR = "ERROR"


class CoverageState(StrEnum):
    VERIFIED_EXPOSURE = "VERIFIED_EXPOSURE"
    OBSERVED_EVIDENCE = "OBSERVED_EVIDENCE"
    NO_RESULTS = "NO_RESULTS"
    PARTIAL_COVERAGE = "PARTIAL_COVERAGE"
    UNVERIFIED = "UNVERIFIED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class EvidenceOrigin(StrEnum):
    LOCAL = "LOCAL"
    EXTERNAL_FREE = "EXTERNAL_FREE"
    EXTERNAL_OPTIONAL = "EXTERNAL_OPTIONAL"
    MANUAL = "MANUAL"


@dataclass(frozen=True)
class ProviderHealth:
    provider: str
    kind: ProviderKind
    status: ProviderStatus
    origin: EvidenceOrigin
    capabilities: tuple[str, ...] = ()
    notes: str = ""
    selected: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "kind": self.kind.value,
            "status": self.status.value,
            "origin": self.origin.value,
            "capabilities": list(self.capabilities),
            "notes": self.notes,
            "selected": self.selected,
        }


@dataclass
class ProviderResult:
    provider: str
    kind: ProviderKind
    status: ProviderStatus
    coverage: CoverageState
    origin: EvidenceOrigin
    authoritative: bool = False
    evidence: list[dict[str, Any]] = field(default_factory=list)
    notes: str = ""
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "kind": self.kind.value,
            "status": self.status.value,
            "coverage": self.coverage.value,
            "origin": self.origin.value,
            "authoritative": self.authoritative,
            "evidence": self.evidence,
            "notes": self.notes,
            "duration_ms": round(float(self.duration_ms), 1),
        }


def aggregate_coverage(results: list[ProviderResult]) -> CoverageState:
    """Aggregate conservatively: absence from partial sources never means CLEAN."""
    if any(item.coverage == CoverageState.VERIFIED_EXPOSURE for item in results):
        return CoverageState.VERIFIED_EXPOSURE
    if any(item.coverage == CoverageState.OBSERVED_EVIDENCE for item in results):
        return CoverageState.OBSERVED_EVIDENCE

    usable = [
        item
        for item in results
        if item.status in {ProviderStatus.READY, ProviderStatus.DEGRADED}
    ]
    authoritative = [item for item in usable if item.authoritative]
    if authoritative and all(
        item.coverage == CoverageState.NO_RESULTS for item in authoritative
    ):
        non_authoritative = [item for item in usable if not item.authoritative]
        if all(
            item.coverage
            in {
                CoverageState.NO_RESULTS,
                CoverageState.NOT_APPLICABLE,
                CoverageState.PARTIAL_COVERAGE,
            }
            for item in non_authoritative
        ):
            return CoverageState.NO_RESULTS

    if usable:
        return CoverageState.PARTIAL_COVERAGE
    return CoverageState.UNVERIFIED

