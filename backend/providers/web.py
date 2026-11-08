"""Local-first web intelligence providers with optional urlscan enrichment."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
from pathlib import Path
from typing import Any

from backend.collectors import urlscan
from backend.config import Settings
from backend.models import ScanRequest
from backend.providers.command import binary_available, run_command
from backend.providers.contracts import (
    CoverageState,
    EvidenceOrigin,
    ProviderKind,
    ProviderResult,
    ProviderStatus,
    aggregate_coverage,
)


def _result_from_command(
    provider: str,
    command: dict[str, Any],
    evidence: list[dict[str, Any]],
    notes: str,
) -> ProviderResult:
    if command["status"] == "UNAVAILABLE":
        status = ProviderStatus.UNAVAILABLE
        coverage = CoverageState.UNVERIFIED
    elif command["status"] == "TIMEOUT":
        status = ProviderStatus.DEGRADED
        coverage = CoverageState.PARTIAL_COVERAGE
    elif command["status"] == "ERROR" and not evidence:
        status = ProviderStatus.DEGRADED
        coverage = CoverageState.PARTIAL_COVERAGE
    else:
        status = ProviderStatus.READY
        coverage = (
            CoverageState.OBSERVED_EVIDENCE if evidence else CoverageState.PARTIAL_COVERAGE
        )
    return ProviderResult(
        provider=provider,
        kind=ProviderKind.WEB_INTELLIGENCE,
        status=status,
        coverage=coverage,
        origin=EvidenceOrigin.LOCAL,
        evidence=evidence,
        notes=notes,
        duration_ms=float(command.get("duration_ms") or 0),
    )


def _httpx(domain: str, settings: Settings) -> ProviderResult:
    command = run_command(
        [
            "httpx",
            "-u",
            f"https://{domain}",
            "-json",
            "-silent",
            "-follow-redirects",
            "-timeout",
            str(max(1, int(settings.provider_timeout_seconds))),
        ],
        timeout=settings.provider_command_timeout_seconds,
    )
    evidence: list[dict[str, Any]] = []
    for line in command["stdout"].splitlines()[:20]:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        evidence.append(
            {
                "url": str(item.get("url", ""))[:1000],
                "status_code": item.get("status_code"),
                "title": str(item.get("title", ""))[:200],
                "webserver": str(item.get("webserver", ""))[:120],
                "tech": list(item.get("tech", []) or [])[:50],
            }
        )
    return _result_from_command(
        "httpx",
        command,
        evidence,
        "Local HTTP metadata probe; absence is not a global historical clean signal.",
    )


def _nuclei(domain: str, settings: Settings) -> ProviderResult:
    command = run_command(
        [
            "nuclei",
            "-u",
            f"https://{domain}",
            "-jsonl",
            "-silent",
            "-rl",
            "5",
            "-c",
            "2",
            "-timeout",
            str(max(1, int(settings.provider_timeout_seconds))),
            "-tags",
            "tech,exposure,misconfig",
            "-etags",
            "fuzz,intrusive,dos,bruteforce",
        ],
        timeout=settings.provider_command_timeout_seconds,
    )
    evidence: list[dict[str, Any]] = []
    for line in command["stdout"].splitlines()[:500]:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info", {}) if isinstance(item.get("info"), dict) else {}
        evidence.append(
            {
                "template_id": str(item.get("template-id", ""))[:160],
                "name": str(info.get("name", ""))[:200],
                "severity": str(info.get("severity", "info")).upper()[:20],
                "matched_at": str(item.get("matched-at", ""))[:1000],
                "type": str(item.get("type", ""))[:80],
            }
        )
    return _result_from_command(
        "nuclei",
        command,
        evidence,
        "Nuclei is restricted to technology/exposure/misconfiguration tags; intrusive/fuzz/DoS/bruteforce tags are excluded.",
    )


def _zap(domain: str, settings: Settings) -> ProviderResult:
    if not binary_available("zap-baseline.py"):
        return ProviderResult(
            "zap-baseline",
            ProviderKind.WEB_INTELLIGENCE,
            ProviderStatus.UNAVAILABLE,
            CoverageState.UNVERIFIED,
            EvidenceOrigin.LOCAL,
            notes="zap-baseline.py is not installed.",
        )
    with tempfile.TemporaryDirectory(prefix="breachsignal-zap-") as tmp:
        report = Path(tmp) / "zap.json"
        command = run_command(
            [
                "zap-baseline.py",
                "-t",
                f"https://{domain}",
                "-J",
                str(report),
                "-I",
                "-m",
                "1",
                "-T",
                "2",
            ],
            timeout=max(settings.provider_command_timeout_seconds, 150.0),
        )
        evidence: list[dict[str, Any]] = []
        if report.exists():
            try:
                data = json.loads(report.read_text(encoding="utf-8"))
                for site in data.get("site", []) or []:
                    for alert in site.get("alerts", []) or []:
                        evidence.append(
                            {
                                "pluginid": str(alert.get("pluginid", ""))[:40],
                                "name": str(alert.get("name", ""))[:200],
                                "riskdesc": str(alert.get("riskdesc", ""))[:120],
                                "count": len(alert.get("instances", []) or []),
                            }
                        )
            except (OSError, json.JSONDecodeError):
                pass
    return _result_from_command(
        "zap-baseline",
        command,
        evidence,
        "OWASP ZAP baseline/passive scan; no active attack scan is invoked.",
    )


def _gowitness(domain: str, settings: Settings) -> ProviderResult:
    command = run_command(
        ["gowitness", "scan", "single", "--url", f"https://{domain}", "--write-none"],
        timeout=settings.provider_command_timeout_seconds,
    )
    evidence = (
        [{"target": f"https://{domain}", "captured": True}]
        if command["status"] == "OK"
        else []
    )
    return _result_from_command(
        "gowitness",
        command,
        evidence,
        "Local browser capture metadata; screenshot bytes are not persisted by BreachSignal.",
    )


def _playwright(domain: str, settings: Settings) -> ProviderResult:
    script = Path(__file__).resolve().parents[2] / "e2e" / "provider_playwright.mjs"
    if not script.exists() or not binary_available("node"):
        return ProviderResult(
            "playwright",
            ProviderKind.WEB_INTELLIGENCE,
            ProviderStatus.UNAVAILABLE,
            CoverageState.UNVERIFIED,
            EvidenceOrigin.LOCAL,
            notes="Node/Playwright provider script is unavailable.",
        )
    command = run_command(
        [
            "node",
            str(script),
            f"https://{domain}",
            str(max(1000, int(settings.provider_timeout_seconds * 1000))),
        ],
        timeout=settings.provider_command_timeout_seconds,
    )
    evidence: list[dict[str, Any]] = []
    if command["status"] == "OK":
        try:
            item = json.loads(command["stdout"].strip())
            evidence.append(
                {
                    "url": str(item.get("url", ""))[:1000],
                    "title": str(item.get("title", ""))[:200],
                    "status": item.get("status"),
                    "requests": int(item.get("requests") or 0),
                }
            )
        except json.JSONDecodeError:
            pass
    return _result_from_command(
        "playwright",
        command,
        evidence,
        "Local Chromium observation; browser execution remains bounded and same-target.",
    )


async def _urlscan(domain: str, settings: Settings, request: ScanRequest) -> ProviderResult:
    started = time.perf_counter()
    outcome = await urlscan.collect(domain, settings, request)
    if outcome.status == "skipped":
        status = ProviderStatus.DISABLED
        coverage = CoverageState.UNVERIFIED
    elif outcome.status == "ok":
        status = ProviderStatus.READY
        coverage = (
            CoverageState.OBSERVED_EVIDENCE
            if outcome.findings
            else CoverageState.PARTIAL_COVERAGE
        )
    else:
        status = ProviderStatus.DEGRADED
        coverage = CoverageState.UNVERIFIED
    return ProviderResult(
        "urlscan",
        ProviderKind.WEB_INTELLIGENCE,
        status,
        coverage,
        EvidenceOrigin.EXTERNAL_OPTIONAL,
        authoritative=False,
        evidence=[{"findings": list(outcome.findings), "details": outcome.details}],
        notes=outcome.notes,
        duration_ms=(time.perf_counter() - started) * 1000,
    )


async def collect_domain(
    domain: str, settings: Settings, request: ScanRequest
) -> tuple[list[ProviderResult], CoverageState]:
    selected = settings.web_intel_provider
    tasks: list[Any] = []
    if selected in {"auto", "local", "hybrid"}:
        if settings.httpx_enabled:
            tasks.append(asyncio.to_thread(_httpx, domain, settings))
        if settings.nuclei_enabled:
            tasks.append(asyncio.to_thread(_nuclei, domain, settings))
        if settings.zap_enabled:
            tasks.append(asyncio.to_thread(_zap, domain, settings))
        if settings.gowitness_enabled:
            tasks.append(asyncio.to_thread(_gowitness, domain, settings))
        if settings.playwright_enabled:
            tasks.append(asyncio.to_thread(_playwright, domain, settings))
    if request.urlscan_enabled and selected in {"auto", "urlscan", "hybrid"}:
        tasks.append(_urlscan(domain, settings, request))
    results = list(await asyncio.gather(*tasks)) if tasks else []
    return results, aggregate_coverage(results)
