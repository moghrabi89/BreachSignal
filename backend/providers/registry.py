"""Provider health/capability discovery registry."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from backend.config import Settings
from backend.providers import audit, notifications
from backend.providers.command import binary_available, safe_existing_paths
from backend.providers.contracts import (
    EvidenceOrigin,
    ProviderHealth,
    ProviderKind,
    ProviderStatus,
)


def _tool_health(
    name: str,
    kind: ProviderKind,
    *,
    enabled: bool,
    selected: bool,
    capabilities: tuple[str, ...],
) -> ProviderHealth:
    status = (
        ProviderStatus.DISABLED
        if not enabled
        else ProviderStatus.READY
        if binary_available(name)
        else ProviderStatus.UNAVAILABLE
    )
    return ProviderHealth(
        name,
        kind,
        status,
        EvidenceOrigin.LOCAL,
        capabilities,
        f"{name} local binary {'available' if status == ProviderStatus.READY else 'not active'}.",
        selected,
    )


def _playwright_health(settings: Settings) -> ProviderHealth:
    root = Path(__file__).resolve().parents[2]
    script = root / "e2e" / "provider_playwright.mjs"
    module = root / "e2e" / "node_modules" / "playwright"
    status = (
        ProviderStatus.DISABLED
        if not settings.playwright_enabled
        else ProviderStatus.READY
        if binary_available("node") and script.is_file() and module.exists()
        else ProviderStatus.UNAVAILABLE
    )
    return ProviderHealth(
        "playwright",
        ProviderKind.WEB_INTELLIGENCE,
        status,
        EvidenceOrigin.LOCAL,
        ("chromium-dom", "network-observation"),
        "Requires Node, bounded provider script, and Playwright module/browser runtime.",
        settings.web_intel_provider in {"auto", "local", "hybrid"},
    )


class ProviderRegistry:
    def __init__(self, settings: Settings, db: Any | None = None) -> None:
        self.settings = settings
        self.db = db

    def snapshot(self) -> dict[str, Any]:
        s = self.settings
        health: list[ProviderHealth] = [
            ProviderHealth(
                "local-evidence",
                ProviderKind.BREACH,
                ProviderStatus.READY if self.db is not None else ProviderStatus.UNAVAILABLE,
                EvidenceOrigin.LOCAL,
                ("persisted-breach-evidence", "stealer-evidence"),
                "Company-owned persisted evidence; negative local lookup is partial coverage.",
                s.breach_provider in {"auto", "local", "hybrid"},
            ),
            ProviderHealth(
                "pwned-passwords",
                ProviderKind.BREACH,
                ProviderStatus.CONFIGURED if s.pwned_passwords_enabled else ProviderStatus.DISABLED,
                EvidenceOrigin.EXTERNAL_FREE,
                ("sha1-k-anonymity-password-check",),
                "Configured free k-anonymity hash check; READY is established by an executed query.",
                False,
            ),
            ProviderHealth(
                "hibp",
                ProviderKind.BREACH,
                ProviderStatus.CONFIGURED if s.hibp_api_key else ProviderStatus.DISABLED,
                EvidenceOrigin.EXTERNAL_OPTIONAL,
                ("domain-breaches", "domain-search"),
                "Optional global HIBP enrichment.",
                s.breach_provider in {"auto", "hibp", "hybrid"} and bool(s.hibp_api_key),
            ),
            ProviderHealth(
                "misp",
                ProviderKind.BREACH,
                ProviderStatus.CONFIGURED if s.misp_url and s.misp_api_key else ProviderStatus.DISABLED,
                EvidenceOrigin.EXTERNAL_FREE,
                ("domain-indicator-search",),
                "Self-hosted/community MISP adapter.",
                s.breach_provider in {"auto", "local", "hybrid"} and bool(s.misp_url),
            ),
            ProviderHealth(
                "opencti",
                ProviderKind.BREACH,
                ProviderStatus.CONFIGURED if s.opencti_url and s.opencti_token else ProviderStatus.DISABLED,
                EvidenceOrigin.EXTERNAL_FREE,
                ("indicator-search",),
                "Self-hosted OpenCTI GraphQL adapter.",
                s.breach_provider in {"auto", "local", "hybrid"} and bool(s.opencti_url),
            ),
            ProviderHealth(
                "urlscan",
                ProviderKind.WEB_INTELLIGENCE,
                ProviderStatus.CONFIGURED if s.urlscan_api_key else ProviderStatus.DISABLED,
                EvidenceOrigin.EXTERNAL_OPTIONAL,
                ("global-historical-observation", "active-submission"),
                "Optional external enrichment; never treated as equivalent to local tooling.",
                s.web_intel_provider in {"auto", "urlscan", "hybrid"} and bool(s.urlscan_api_key),
            ),
            ProviderHealth(
                "github",
                ProviderKind.REPOSITORY,
                ProviderStatus.CONFIGURED if s.github_token else ProviderStatus.DISABLED,
                EvidenceOrigin.EXTERNAL_FREE,
                ("public-code-search",),
                "GitHub token is optional and free; local repository providers remain available.",
                s.repository_provider in {"auto", "github", "hybrid"} and bool(s.github_token),
            ),
            ProviderHealth(
                "local-repository",
                ProviderKind.REPOSITORY,
                ProviderStatus.READY if safe_existing_paths(s.repository_paths) else ProviderStatus.UNAVAILABLE,
                EvidenceOrigin.LOCAL,
                ("git-grep", "owned-repository-analysis"),
                "Configured owned repository paths only.",
                s.repository_provider in {"auto", "local", "hybrid"},
            ),
        ]
        health.extend(
            [
                _tool_health(
                    "httpx",
                    ProviderKind.WEB_INTELLIGENCE,
                    enabled=s.httpx_enabled,
                    selected=s.web_intel_provider in {"auto", "local", "hybrid"},
                    capabilities=("http-metadata", "technology-observation"),
                ),
                _tool_health(
                    "nuclei",
                    ProviderKind.WEB_INTELLIGENCE,
                    enabled=s.nuclei_enabled,
                    selected=s.web_intel_provider in {"auto", "local", "hybrid"},
                    capabilities=("exposure", "misconfiguration", "technology"),
                ),
                _tool_health(
                    "zap-baseline.py",
                    ProviderKind.WEB_INTELLIGENCE,
                    enabled=s.zap_enabled,
                    selected=s.web_intel_provider in {"auto", "local", "hybrid"},
                    capabilities=("passive-baseline",),
                ),
                _tool_health(
                    "gowitness",
                    ProviderKind.WEB_INTELLIGENCE,
                    enabled=s.gowitness_enabled,
                    selected=s.web_intel_provider in {"auto", "local", "hybrid"},
                    capabilities=("browser-capture",),
                ),
                _playwright_health(s),
                _tool_health(
                    "gitleaks",
                    ProviderKind.REPOSITORY,
                    enabled=s.gitleaks_enabled,
                    selected=s.repository_provider in {"auto", "local", "hybrid"},
                    capabilities=("secret-detection",),
                ),
                _tool_health(
                    "trufflehog",
                    ProviderKind.REPOSITORY,
                    enabled=s.trufflehog_enabled,
                    selected=s.repository_provider in {"auto", "local", "hybrid"},
                    capabilities=("secret-detection", "verification"),
                ),
                _tool_health(
                    "semgrep",
                    ProviderKind.REPOSITORY,
                    enabled=s.semgrep_enabled,
                    selected=s.repository_provider in {"auto", "local", "hybrid"},
                    capabilities=("static-analysis",),
                ),
            ]
        )
        health.extend(audit.health(s))
        health.extend(notifications.health(s))
        items = [item.to_dict() for item in health]
        return {
            "architecture": "provider-v1",
            "defaults": {
                "breach": s.breach_provider,
                "web_intelligence": s.web_intel_provider,
                "repository": s.repository_provider,
                "audit_anchor": s.audit_anchor_provider,
                "notification": s.notification_provider,
            },
            "items": items,
            "summary": {
                "ready": sum(item["status"] == ProviderStatus.READY.value for item in items),
                "configured": sum(
                    item["status"] == ProviderStatus.CONFIGURED.value for item in items
                ),
                "degraded": sum(item["status"] == ProviderStatus.DEGRADED.value for item in items),
                "unavailable": sum(item["status"] == ProviderStatus.UNAVAILABLE.value for item in items),
                "disabled": sum(item["status"] == ProviderStatus.DISABLED.value for item in items),
            },
        }

