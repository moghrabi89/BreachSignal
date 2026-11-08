"""BreachSignal provider architecture."""

from backend.providers.contracts import (
    CoverageState,
    EvidenceOrigin,
    ProviderHealth,
    ProviderKind,
    ProviderResult,
    ProviderStatus,
)
from backend.providers.registry import ProviderRegistry

__all__ = [
    "CoverageState",
    "EvidenceOrigin",
    "ProviderHealth",
    "ProviderKind",
    "ProviderRegistry",
    "ProviderResult",
    "ProviderStatus",
]
