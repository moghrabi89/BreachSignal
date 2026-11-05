"""Prometheus-compatible counters for the BreachSignal API."""

from __future__ import annotations

import re
import threading
from collections import defaultdict

_LOCK = threading.Lock()
_REQUESTS: dict[tuple[str, str, int], int] = defaultdict(int)
_DURATION_SUM = 0.0
_DURATION_COUNT = 0
_RATE_LIMITED = 0
_SCANS: dict[str, int] = defaultdict(int)

# Route template patterns for cardinality bounding.
# FastAPI route templates are applied when available; otherwise regex heuristics
# collapse common dynamic identifier patterns.
_ID_SEGMENT_PATTERNS = [
    re.compile(r"/scans/scan-[0-9a-fA-F]+"),
    re.compile(r"/assets/[^/]+"),
    re.compile(r"/threats/[^/]+"),
    re.compile(r"/stealers/[^/]+"),
    re.compile(r"/iab/[^/]+"),
    re.compile(r"/admin/keys/[^/]+"),
    re.compile(r"/dlq/[^/]+"),
    re.compile(r"/api/adaptive/runs/[^/]+"),
    re.compile(r"/api/adaptive/entities/[^/]+"),
    re.compile(r"/api/[0-9a-fA-F]{8,}"),
]


def normalize_path(path: str) -> str:
    """Collapse high-cardinality identifiers to keep metric labels bounded.

    Uses route-template-style collapsing for known dynamic segments, falling
    back to a generic UUID/hex identifier pattern.
    """
    if path.startswith("/static/"):
        return "/static/*"

    collapsed = path
    for pattern in _ID_SEGMENT_PATTERNS:
        collapsed = pattern.sub(lambda m: m.group(0).rsplit("/", 1)[0] + "/{id}", collapsed)

    # Generic fallback: collapse UUID/hex segments longer than 8 chars
    collapsed = re.sub(r"/[0-9a-fA-F]{8,}", "/{id}", collapsed)

    return collapsed.rstrip("/") or "/"


def record_request(method: str, path: str, status: int, duration: float) -> None:
    global _DURATION_SUM, _DURATION_COUNT
    with _LOCK:
        _REQUESTS[(method.upper(), normalize_path(path), status)] += 1
        _DURATION_SUM += duration
        _DURATION_COUNT += 1


def record_rate_limited() -> None:
    global _RATE_LIMITED
    with _LOCK:
        _RATE_LIMITED += 1


def record_scan(origin: str) -> None:
    with _LOCK:
        _SCANS[origin] += 1


def render_prometheus(db_stats: dict[str, int]) -> str:
    lines: list[str] = []
    with _LOCK:
        lines.extend(
            [
                "# HELP breachsignal_requests_total HTTP requests served.",
                "# TYPE breachsignal_requests_total counter",
            ]
        )
        for (method, path, status), count in sorted(_REQUESTS.items()):
            lines.append(
                f'breachsignal_requests_total{{method="{method}",path="{path}",status="{status}"}} {count}'
            )
        lines.extend(
            [
                "# HELP breachsignal_request_duration_seconds_sum Total request time.",
                "# TYPE breachsignal_request_duration_seconds_sum counter",
                f"breachsignal_request_duration_seconds_sum {_DURATION_SUM:.6f}",
                "# HELP breachsignal_request_duration_seconds_count Requests timed.",
                "# TYPE breachsignal_request_duration_seconds_count counter",
                f"breachsignal_request_duration_seconds_count {_DURATION_COUNT}",
                "# HELP breachsignal_rate_limited_total Requests rejected by the rate limiter.",
                "# TYPE breachsignal_rate_limited_total counter",
                f"breachsignal_rate_limited_total {_RATE_LIMITED}",
                "# HELP breachsignal_scans_total Recon scans executed by data origin.",
                "# TYPE breachsignal_scans_total counter",
            ]
        )
        for origin, count in sorted(_SCANS.items()):
            lines.append(f'breachsignal_scans_total{{origin="{origin}"}} {count}')
        for name, value in sorted(db_stats.items()):
            lines.extend(
                [
                    f"# HELP breachsignal_{name} BreachSignal datastore metric.",
                    f"# TYPE breachsignal_{name} gauge",
                    f"breachsignal_{name} {value}",
                ]
            )
    return "\n".join(lines) + "\n"
