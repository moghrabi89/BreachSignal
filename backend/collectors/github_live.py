"""
Optional live GitHub code-search collector.

Requires ``GITHUB_TOKEN`` (the code-search API is authenticated-only). It only
reads public repository metadata; it never clones or downloads repository
content. When no token is configured the collector is reported as ``skipped``
rather than fabricating results.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any
from urllib.parse import quote_plus

from backend.collectors.base import CollectorOutcome, build_finding
from backend.config import Settings
from backend.models import SeverityLevel, ThreatSource
from backend.security import SafeRequestError, safe_request

# pragma: no cover - requires external network (GitHub API); not exercised in CI
LAYER = 3
NAME = "GitHub Code Search (live)"


def _search(domain: str, token: str, timeout: float) -> dict[str, Any]:
    query = quote_plus(f'"{domain}" (password OR secret OR token)')
    response = safe_request(
        f"https://api.github.com/search/code?q={query}&per_page=5",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        timeout=timeout,
        max_bytes=524_288,
        max_redirects=0,
    )
    if response["status"] == 401:
        raise SafeRequestError("GitHub rejected the configured token (401)")
    if response["status"] == 403:
        raise SafeRequestError("GitHub code-search rate limit or permission denied (403)")
    if response["status"] != 200:
        raise SafeRequestError(f"GitHub returned HTTP {response['status']}")
    return json.loads(response["text"])


async def collect(
    domain: str, settings: Settings
) -> CollectorOutcome:  # pragma: no cover - requires external network
    started = time.perf_counter()
    if not settings.github_token:
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="skipped",
            data_origin="NONE",
            notes="GITHUB_TOKEN is not configured; live code search was not performed.",
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    try:
        payload = await asyncio.to_thread(
            _search, domain, settings.github_token, settings.outbound_timeout_seconds
        )
    except (SafeRequestError, json.JSONDecodeError, ValueError) as exc:
        return CollectorOutcome(
            name=NAME,
            layer=LAYER,
            status="error",
            data_origin="LIVE",
            notes=f"GitHub code search failed: {exc}",
            duration_ms=(time.perf_counter() - started) * 1000,
        )

    findings: list[dict[str, Any]] = []
    items = payload.get("items", []) if isinstance(payload, dict) else []
    for item in items[:5]:
        repository = item.get("repository", {}) or {}
        repo_name = repository.get("full_name", "unknown/repository")
        path = item.get("path", "unknown")
        html_url = item.get("html_url", "")
        findings.append(
            build_finding(
                prefix="github",
                key=f"code-{repo_name}-{path}",
                domain=domain,
                source=ThreatSource.CODE_REPO.value,
                source_channel="GitHub public code search API",
                severity=SeverityLevel.MEDIUM.value,
                title="Domain referenced in a public GitHub code result",
                summary=(
                    f"The target domain appears in {repo_name}/{path}. The snippet was not "
                    "downloaded; a human must confirm whether a real secret is exposed."
                ),
                raw_payload=json.dumps(
                    {"repository": repo_name, "path": path, "url": html_url}, ensure_ascii=False
                ),
                mitre="T1552.001 Unsecured Credentials: Credentials In Files",
                confidence=0.5,
                remediation="Review the repository, confirm whether a secret is present, rotate it and purge history if needed.",
                data_origin="LIVE",
                metadata={
                    "probe": "github",
                    "repository": repo_name,
                    "path": path,
                    "url": html_url,
                },
            )
        )

    return CollectorOutcome(
        name=NAME,
        layer=LAYER,
        status="ok",
        data_origin="LIVE",
        findings=findings,
        notes=f"GitHub code search returned {len(items)} item(s); no content was downloaded.",
        duration_ms=(time.perf_counter() - started) * 1000,
        details={"items_count": len(items)},
    )
