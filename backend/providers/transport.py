"""HTTP transport for explicitly allowlisted self-hosted providers."""

from __future__ import annotations

import http.client
import json
import ssl
from typing import Any
from urllib.parse import urlsplit

from backend.config import Settings


class ProviderTransportError(RuntimeError):
    pass


def _host_allowed(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    candidate = host.lower().rstrip(".")
    for raw in allowed_hosts:
        allowed = raw.lower().strip().rstrip(".")
        if allowed and (candidate == allowed or candidate.endswith("." + allowed)):
            return True
    return False


def provider_http_request(
    url: str,
    settings: Settings,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float | None = None,
    max_bytes: int = 1_048_576,
) -> dict[str, Any]:
    """Call a self-hosted provider only when its host is explicitly allowlisted."""
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ProviderTransportError("Provider URL must use http or https")
    if parts.username or parts.password:
        raise ProviderTransportError("Provider URLs may not embed credentials")
    host = (parts.hostname or "").lower()
    if not host or not _host_allowed(host, settings.provider_allowed_hosts):
        raise ProviderTransportError(
            "Provider host is not listed in PROVIDER_ALLOWED_HOSTS"
        )
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ProviderTransportError("Invalid provider port") from exc
    if port < 1 or port > 65535:
        raise ProviderTransportError("Invalid provider port")

    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    body = (
        json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if payload is not None
        else None
    )
    request_headers = {
        "User-Agent": "BreachSignal-Provider/1.10",
        "Accept": "application/json",
        **(headers or {}),
    }
    if body is not None:
        request_headers.setdefault("Content-Type", "application/json")

    conn: http.client.HTTPConnection
    request_timeout = timeout or settings.provider_timeout_seconds
    if scheme == "https":
        conn = http.client.HTTPSConnection(
            host,
            port=port,
            timeout=request_timeout,
            context=ssl.create_default_context(),
        )
    else:
        if not settings.provider_allow_insecure_http:
            raise ProviderTransportError(
                "HTTP self-hosted provider requires PROVIDER_ALLOW_INSECURE_HTTP=true"
            )
        conn = http.client.HTTPConnection(host, port=port, timeout=request_timeout)

    try:
        conn.request(method.upper(), path, body=body, headers=request_headers)
        response = conn.getresponse()
        data = response.read(max_bytes)
        return {
            "status": int(response.status),
            "headers": {k.lower(): v for k, v in response.getheaders()},
            "text": data.decode("utf-8", errors="replace"),
        }
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise ProviderTransportError(f"Provider request failed: {exc}") from exc
    finally:
        conn.close()
