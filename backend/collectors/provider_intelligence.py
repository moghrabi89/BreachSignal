"""Collector adapters that feed provider results into the existing scan/evidence pipeline."""

from __future__ import annotations

from typing import Any

from backend.collectors.base import CollectorOutcome, build_finding
from backend.config import Settings
from backend.models import ScanRequest, SeverityLevel, ThreatSource
from backend.providers import breach, repository, web
from backend.providers.contracts import CoverageState, ProviderResult, ProviderStatus

BREACH_NAME = "Breach Intelligence Providers"
WEB_NAME = "Local Web Intelligence Providers"
REPOSITORY_NAME = "Repository Intelligence Providers"


def _provider_details(results: list[ProviderResult], coverage: CoverageState) -> dict[str, Any]:
    return {
        "coverage_state": coverage.value,
        "provider_results": [item.to_dict() for item in results],
        "false_clean_prohibited": True,
    }


def _status(results: list[ProviderResult]) -> str:
    if any(item.status == ProviderStatus.ERROR for item in results):
        return "error"
    if any(item.status in {ProviderStatus.READY, ProviderStatus.DEGRADED} for item in results):
        return "ok"
    return "skipped"


def _embedded_findings(results: list[ProviderResult]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for result in results:
        for evidence in result.evidence:
            rows = evidence.get("findings") if isinstance(evidence, dict) else None
            if isinstance(rows, list):
                findings.extend(row for row in rows if isinstance(row, dict))
    return findings


def _web_findings(domain: str, results: list[ProviderResult]) -> list[dict[str, Any]]:
    findings = _embedded_findings(results)
    severity_map = {
        "CRITICAL": SeverityLevel.CRITICAL.value,
        "HIGH": SeverityLevel.HIGH.value,
        "MEDIUM": SeverityLevel.MEDIUM.value,
        "LOW": SeverityLevel.LOW.value,
        "INFO": SeverityLevel.INFO.value,
        "INFORMATIONAL": SeverityLevel.INFO.value,
    }
    for result in results:
        if result.provider not in {"nuclei", "zap-baseline"}:
            continue
        for index, item in enumerate(result.evidence[:200]):
            raw_severity = str(item.get("severity") or item.get("riskdesc") or "INFO").upper()
            severity = next(
                (value for key, value in severity_map.items() if raw_severity.startswith(key)),
                SeverityLevel.INFO.value,
            )
            findings.append(
                build_finding(
                    prefix=f"provider-{result.provider}",
                    key=f"{item.get('template_id') or item.get('pluginid') or index}",
                    domain=domain,
                    source=ThreatSource.SURFACE_OSINT.value,
                    source_channel=f"Local provider: {result.provider}",
                    severity=severity,
                    title=str(item.get("name") or f"{result.provider} observation"),
                    summary=(
                        "Local provider observation on an authorised target. "
                        "Treat informational/passive output as evidence, not a global clean verdict."
                    ),
                    raw_payload=str(
                        {
                            key: value
                            for key, value in item.items()
                            if key not in {"secret", "raw", "request", "response"}
                        }
                    ),
                    mitre="T1595",
                    confidence=0.75,
                    remediation="Validate the observation and remediate the affected configuration if confirmed.",
                    data_origin="LIVE",
                    metadata={"provider": result.provider, "coverage_state": result.coverage.value},
                )
            )
    return findings


def _repository_findings(domain: str, results: list[ProviderResult]) -> list[dict[str, Any]]:
    findings = _embedded_findings(results)
    for result in results:
        if result.provider != "local-repository":
            continue
        for index, item in enumerate(result.evidence[:200]):
            if item.get("tool") not in {"gitleaks", "trufflehog", "semgrep"}:
                continue
            findings.append(
                build_finding(
                    prefix="provider-repository",
                    key=f"{item.get('tool')}-{index}-{item.get('path') or item.get('file')}",
                    domain=domain,
                    source=ThreatSource.CODE_REPO.value,
                    source_channel=f"Owned repository provider: {item.get('tool')}",
                    severity=(
                        SeverityLevel.HIGH.value
                        if item.get("tool") in {"gitleaks", "trufflehog"}
                        else SeverityLevel.MEDIUM.value
                    ),
                    title=f"{item.get('tool')} repository finding",
                    summary="Sanitized local repository finding; raw secrets are never persisted.",
                    raw_payload=str(item),
                    mitre="T1552.001",
                    confidence=0.85,
                    remediation="Review the referenced file/rule and rotate any confirmed exposed secret.",
                    data_origin="LIVE",
                    metadata={"provider": result.provider, "secret_redacted": True},
                )
            )
    return findings


async def collect_breach_intelligence(
    domain: str,
    settings: Settings,
    request: ScanRequest,
    db: Any | None = None,
) -> CollectorOutcome:
    results, coverage = await breach.collect_domain(
        domain,
        settings,
        db=db,
        include_hibp=bool(request.hibp_enabled),
    )
    findings = _embedded_findings(results)
    return CollectorOutcome(
        name=BREACH_NAME,
        layer=4,
        status=_status(results),
        data_origin="LIVE" if results else "NONE",
        findings=findings,
        notes=(
            f"Breach provider aggregate coverage: {coverage.value}. "
            "PARTIAL_COVERAGE/UNVERIFIED are never interpreted as CLEAN."
        ),
        details=_provider_details(results, coverage),
    )


async def collect_web_intelligence(
    domain: str, settings: Settings, request: ScanRequest
) -> CollectorOutcome:
    results, coverage = await web.collect_domain(domain, settings, request)
    return CollectorOutcome(
        name=WEB_NAME,
        layer=3,
        status=_status(results),
        data_origin="LIVE" if results else "NONE",
        findings=_web_findings(domain, results),
        notes=f"Web provider aggregate coverage: {coverage.value}.",
        details=_provider_details(results, coverage),
    )


async def collect_repository_intelligence(
    domain: str, settings: Settings
) -> CollectorOutcome:
    results, coverage = await repository.collect_domain(domain, settings)
    return CollectorOutcome(
        name=REPOSITORY_NAME,
        layer=3,
        status=_status(results),
        data_origin="LIVE" if results else "NONE",
        findings=_repository_findings(domain, results),
        notes=f"Repository provider aggregate coverage: {coverage.value}.",
        details=_provider_details(results, coverage),
    )
