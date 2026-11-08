"""Repository intelligence providers for GitHub and owned local repositories."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
from pathlib import Path
from typing import Any

from backend.collectors import github_live
from backend.config import Settings
from backend.providers.command import binary_available, run_command, safe_existing_paths
from backend.providers.contracts import (
    CoverageState,
    EvidenceOrigin,
    ProviderKind,
    ProviderResult,
    ProviderStatus,
    aggregate_coverage,
)


def _safe_trufflehog_source(row: dict[str, Any]) -> str:
    metadata = row.get("SourceMetadata", {})
    data = metadata.get("Data", {}) if isinstance(metadata, dict) else {}
    if not isinstance(data, dict):
        return "owned-repository"
    for section_name in ("Filesystem", "Git"):
        section = data.get(section_name, {})
        if not isinstance(section, dict):
            continue
        for key in ("file", "path", "repository", "commit"):
            value = section.get(key)
            if value:
                return str(value)[:500]
    return "owned-repository"


def _local_repository(domain: str, settings: Settings) -> ProviderResult:
    started = time.perf_counter()
    roots = safe_existing_paths(settings.repository_paths)
    if not roots:
        return ProviderResult(
            "local-repository",
            ProviderKind.REPOSITORY,
            ProviderStatus.UNAVAILABLE,
            CoverageState.UNVERIFIED,
            EvidenceOrigin.LOCAL,
            notes="No configured REPOSITORY_PATHS are available.",
        )

    evidence: list[dict[str, Any]] = []
    for root in roots:
        if (root / ".git").exists() and binary_available("git"):
            result = run_command(
                ["git", "-C", str(root), "grep", "-n", "-I", "-F", domain],
                timeout=settings.provider_command_timeout_seconds,
            )
            for line in result["stdout"].splitlines()[:200]:
                path, _, rest = line.partition(":")
                line_no, _, _content = rest.partition(":")
                evidence.append(
                    {
                        "tool": "git-grep",
                        "repository": root.name,
                        "path": path[:500],
                        "line": line_no[:20],
                        "match": "target-domain-reference",
                    }
                )

        if settings.gitleaks_enabled and binary_available("gitleaks"):
            with tempfile.TemporaryDirectory(prefix="breachsignal-gitleaks-") as tmp:
                report = Path(tmp) / "gitleaks.json"
                run_command(
                    [
                        "gitleaks",
                        "detect",
                        "--source",
                        str(root),
                        "--report-format",
                        "json",
                        "--report-path",
                        str(report),
                        "--redact",
                        "--exit-code",
                        "0",
                        "--no-banner",
                    ],
                    timeout=settings.provider_command_timeout_seconds,
                )
                if report.exists():
                    try:
                        rows = json.loads(report.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        rows = []
                    for row in rows[:200] if isinstance(rows, list) else []:
                        evidence.append(
                            {
                                "tool": "gitleaks",
                                "repository": root.name,
                                "rule_id": str(row.get("RuleID", ""))[:120],
                                "file": str(row.get("File", ""))[:500],
                                "start_line": row.get("StartLine"),
                                "description": str(row.get("Description", ""))[:300],
                                "secret_redacted": True,
                            }
                        )

        if settings.trufflehog_enabled and binary_available("trufflehog"):
            result = run_command(
                ["trufflehog", "filesystem", "--json", "--no-update", str(root)],
                timeout=settings.provider_command_timeout_seconds,
            )
            for line in result["stdout"].splitlines()[:500]:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(row, dict):
                    continue
                evidence.append(
                    {
                        "tool": "trufflehog",
                        "repository": root.name,
                        "detector": str(row.get("DetectorName", ""))[:160],
                        "verified": bool(row.get("Verified", False)),
                        "source": _safe_trufflehog_source(row),
                        "secret_redacted": True,
                    }
                )

        if settings.semgrep_enabled and settings.semgrep_config and binary_available("semgrep"):
            result = run_command(
                [
                    "semgrep",
                    "--json",
                    "--config",
                    settings.semgrep_config,
                    str(root),
                ],
                timeout=settings.provider_command_timeout_seconds,
            )
            try:
                rows = json.loads(result["stdout"] or "{}").get("results", [])
            except json.JSONDecodeError:
                rows = []
            for row in rows[:200]:
                extra = row.get("extra", {}) if isinstance(row, dict) else {}
                start = row.get("start", {}) if isinstance(row, dict) else {}
                evidence.append(
                    {
                        "tool": "semgrep",
                        "repository": root.name,
                        "check_id": str(row.get("check_id", ""))[:200],
                        "path": str(row.get("path", ""))[:500],
                        "line": start.get("line"),
                        "severity": str(extra.get("severity", ""))[:40],
                        "message": str(extra.get("message", ""))[:500],
                    }
                )

    return ProviderResult(
        "local-repository",
        ProviderKind.REPOSITORY,
        ProviderStatus.READY,
        CoverageState.OBSERVED_EVIDENCE if evidence else CoverageState.PARTIAL_COVERAGE,
        EvidenceOrigin.LOCAL,
        evidence=evidence[:500],
        notes=(
            f"Local repository providers returned {len(evidence)} sanitized evidence record(s)."
            if evidence
            else "Owned repositories were inspected; absence is not equivalent to public-code clean coverage."
        ),
        duration_ms=(time.perf_counter() - started) * 1000,
    )


async def _github(domain: str, settings: Settings) -> ProviderResult:
    started = time.perf_counter()
    outcome = await github_live.collect(domain, settings)
    return ProviderResult(
        "github",
        ProviderKind.REPOSITORY,
        (
            ProviderStatus.DISABLED
            if outcome.status == "skipped"
            else ProviderStatus.READY
            if outcome.status == "ok"
            else ProviderStatus.DEGRADED
        ),
        (
            CoverageState.OBSERVED_EVIDENCE
            if outcome.findings
            else CoverageState.PARTIAL_COVERAGE
            if outcome.status == "ok"
            else CoverageState.UNVERIFIED
        ),
        EvidenceOrigin.EXTERNAL_FREE,
        evidence=[{"findings": list(outcome.findings), "details": outcome.details}],
        notes=outcome.notes,
        duration_ms=(time.perf_counter() - started) * 1000,
    )


async def collect_domain(
    domain: str, settings: Settings
) -> tuple[list[ProviderResult], CoverageState]:
    selected = settings.repository_provider
    tasks: list[Any] = []
    if selected in {"auto", "local", "hybrid"}:
        tasks.append(asyncio.to_thread(_local_repository, domain, settings))
    if selected in {"auto", "github", "hybrid"} and settings.github_token:
        tasks.append(_github(domain, settings))
    results = list(await asyncio.gather(*tasks)) if tasks else []
    return results, aggregate_coverage(results)
