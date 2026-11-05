"""
Security primitives: authentication, rate limiting, SSRF-safe outbound calls,
security headers and request-body limits.

Design rules
------------
* Never trust a hostname supplied by a user: resolve it and require every
  resolved address to be globally routable before connecting.
* Pin the validated IP for the actual connection while keeping the hostname
  for TLS SNI and the HTTP Host header (defeats DNS-rebinding).
* Follow redirects manually and re-validate every hop.
* API keys are compared in constant time and are never accepted in a URL.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import socket
import ssl
import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Any
from urllib.parse import urljoin, urlsplit

from fastapi import Request

from backend.config import Settings

logger = logging.getLogger("BreachSignal.Security")

MAX_REDIRECTS = 3
ALLOWED_PORTS = {80, 443}


class SafeRequestError(RuntimeError):
    """Raised when an outbound request is unsafe or fails."""


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(ip.is_global)


def resolve_public_ips(
    host: str, port: int = 443
) -> list[str]:  # pragma: no cover - requires external network
    """Resolve a hostname and reject it unless *all* addresses are public."""
    host = (host or "").strip().lower().rstrip(".")
    if not host or "." not in host:
        raise SafeRequestError("Hostname is not a fully-qualified public domain")
    if host.endswith((".local", ".internal", ".localhost", ".home.arpa")):
        raise SafeRequestError("Reserved hostnames are not allowed")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SafeRequestError(f"DNS resolution failed: {exc}") from exc

    addresses = sorted({str(info[4][0]) for info in infos})
    if not addresses:
        raise SafeRequestError("Hostname did not resolve to any address")
    blocked = [ip for ip in addresses if not is_public_ip(ip)]
    if blocked:
        raise SafeRequestError("Destination resolves to a non-public address and is blocked")
    return addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self) -> None:  # type: ignore[override]
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        ip: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip

    def connect(self) -> None:  # type: ignore[override]
        raw = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)  # type: ignore[attr-defined]


def safe_request(  # pragma: no cover - requires external network
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 6.0,
    max_bytes: int = 131_072,
    max_redirects: int = MAX_REDIRECTS,
    require_https: bool = False,
) -> dict[str, Any]:
    """
    Perform an SSRF-safe HTTP(S) request.

    Returns a dict with status, headers, text/body, final URL and pinned IP.
    """
    current = url
    current_method = method.upper()
    current_body = body
    request_headers = {
        "User-Agent": "BreachSignal-CTI/0.1.0 (+https://breachsignal.local)",
        "Accept": "*/*",
        "Accept-Encoding": "identity",
        "Connection": "close",
        **(headers or {}),
    }
    sensitive_headers = {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-breachsignal-signature",
        "x-breachsignal-timestamp",
        "x-breachsignal-nonce",
        "hibp-api-key",
    }
    current_origin: tuple[str, str, int] | None = None

    for _hop in range(max_redirects + 1):
        parts = urlsplit(current)
        scheme = (parts.scheme or "").lower()
        if scheme not in {"http", "https"}:
            raise SafeRequestError("Only http/https URLs are allowed")
        if require_https and scheme != "https":
            raise SafeRequestError("HTTPS is required for this destination")
        if parts.username or parts.password:
            raise SafeRequestError("URLs with embedded credentials are not allowed")

        host = (parts.hostname or "").lower()
        try:
            port = parts.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise SafeRequestError("Invalid port") from exc
        if port not in ALLOWED_PORTS:
            raise SafeRequestError("Only ports 80 and 443 are allowed")

        origin = (scheme, host, port)
        if current_origin is None:
            current_origin = origin
        elif origin != current_origin:
            # Credentials must never follow a redirect to a different origin.
            for key in list(request_headers):
                if key.lower() in sensitive_headers:
                    request_headers.pop(key, None)
            current_origin = origin

        ips = resolve_public_ips(host, port)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query

        context = ssl.create_default_context()
        conn: http.client.HTTPConnection
        if scheme == "https":
            conn = _PinnedHTTPSConnection(host, ips[0], port, timeout, context)
        else:
            conn = _PinnedHTTPConnection(host, ips[0], port, timeout)

        try:
            conn.request(current_method, path, body=current_body, headers=request_headers)
            response = conn.getresponse()
            payload = response.read(max_bytes)
            response_headers = {k.lower(): v for k, v in response.getheaders()}
            status = response.status
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise SafeRequestError(f"Outbound request failed: {exc}") from exc
        finally:
            try:
                conn.close()
            except Exception:  # pragma: no cover - best effort
                pass

        if status in {301, 302, 303, 307, 308} and response_headers.get("location"):
            if _hop >= max_redirects:
                raise SafeRequestError("Too many redirects")
            current = urljoin(current, response_headers["location"])
            if status == 303:
                current_method = "GET"
                current_body = None
            continue

        return {
            "status": status,
            "headers": response_headers,
            "body": payload,
            "text": payload.decode("utf-8", errors="replace"),
            "url": current,
            "ip": ips[0],
        }

    raise SafeRequestError("Redirect limit exceeded")


def safe_tls_probe(
    host: str, port: int = 443, timeout: float = 6.0
) -> dict[str, Any]:  # pragma: no cover - requires external network
    """Inspect the TLS certificate while pinning the validated IP."""
    ips = resolve_public_ips(host, port)
    context = ssl.create_default_context()
    try:
        with socket.create_connection((ips[0], port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                cipher = tls.cipher()
                version = tls.version()
    except (OSError, ssl.SSLError) as exc:
        raise SafeRequestError(f"TLS handshake failed: {exc}") from exc

    subject = dict(item[0] for item in cert.get("subject", ()))  # type: ignore[misc]
    issuer = dict(item[0] for item in cert.get("issuer", ()))  # type: ignore[misc]
    sans = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]  # type: ignore[str-unpack]
    return {
        "status": "ACTIVE_TLS",
        "ip": ips[0],
        "tls_version": version,
        "cipher_suite": cipher[0] if cipher else "Unknown",
        "subject_common_name": subject.get("commonName", host),
        "issuer_org": issuer.get("organizationName", "Unknown Issuer"),
        "valid_from": cert.get("notBefore", ""),
        "valid_until": cert.get("notAfter", ""),
        "sans_count": len(sans),
        "sans_sample": sans[:10],
    }


def safe_webhook_post(  # pragma: no cover - requires external network
    url: str,
    payload: dict[str, Any],
    settings: Settings,
    extra_headers: dict[str, str] | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    """Validate the destination and deliver a JSON webhook with no redirects.

    A delivery is successful only when the remote end returns HTTP 2xx. Any
    other status is a failure and must be dead-lettered by the caller; the
    platform never reports an external action that did not happen.
    """
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if settings.webhook_allowed_hosts:
        allowed = any(
            host == item or host.endswith("." + item) for item in settings.webhook_allowed_hosts
        )
        if not allowed:
            raise SafeRequestError("Webhook destination is not in WEBHOOK_ALLOWED_HOSTS")
    elif not settings.allow_unlisted_webhooks:
        raise SafeRequestError(
            "Webhook destinations must be explicitly listed in WEBHOOK_ALLOWED_HOSTS "
            "(or set ALLOW_UNLISTED_WEBHOOKS=true for a controlled test environment)"
        )

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    response = safe_request(
        url,
        method="POST",
        body=body,
        headers={"Content-Type": "application/json", **(extra_headers or {})},
        timeout=timeout if timeout is not None else settings.outbound_timeout_seconds,
        max_bytes=16_384,
        max_redirects=0,
        require_https=not settings.allow_insecure_webhooks,
    )
    status = int(response["status"])
    return {
        "status_code": status,
        "delivered": 200 <= status < 300,
        "response_preview": response["text"][:200],
        "ip": response["ip"],
    }


class RateLimiter:
    """Thread-safe sliding-window limiter with bounded memory."""

    def __init__(self, limit: int, window_seconds: float = 60.0, max_keys: int = 20_000):
        self.limit = limit
        self.window = window_seconds
        self.max_keys = max_keys
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._calls = 0

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            bucket = self._hits[key]
            while bucket and now - bucket[0] >= self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                retry_after = max(1, int(self.window - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            self._calls += 1
            if self._calls % 1000 == 0 or len(self._hits) > self.max_keys:
                self._cleanup(now)
            return True, 0

    def _cleanup(self, now: float) -> None:
        stale = [
            key
            for key, bucket in self._hits.items()
            if not bucket or now - bucket[-1] >= self.window
        ]
        for key in stale:
            self._hits.pop(key, None)
        while len(self._hits) > self.max_keys:
            self._hits.pop(next(iter(self._hits)))


def client_ip(request: Request, settings: Settings) -> str:
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            candidate = forwarded.split(",")[0].strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                pass
    return request.client.host if request.client else "unknown"


def sign_payload(
    secret: str,
    body: bytes,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> str:
    """Sign a payload.

    When ``timestamp`` and ``nonce`` are supplied the signature binds the body
    to a time window and a one-time value, defeating replay attacks.
    """
    material = body
    if timestamp is not None:
        material = f"{timestamp}.{nonce or ''}.".encode() + body
    return "sha256=" + hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


def verify_signature(
    secret: str,
    body: bytes,
    signature: str | None,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> bool:
    if not signature:
        return False
    expected = sign_payload(secret, body, timestamp=timestamp, nonce=nonce)
    return hmac.compare_digest(expected, signature.strip())


class BodyTooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    """Reject oversized request bodies, including chunked uploads."""

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])
        }
        try:
            declared = int(headers.get("content-length", "0"))
        except ValueError:
            declared = 0
        if declared > self.max_bytes:
            # Drain a bounded amount of the declared body before replying so that
            # ordinary clients receive the 413 instead of a TCP reset. Bodies far
            # larger than the limit are rejected immediately; they are untrusted
            # and must not be buffered indefinitely.
            if declared <= max(self.max_bytes * 8, 65_536):
                try:
                    await asyncio.wait_for(self._drain(receive), timeout=1.0)
                except Exception:
                    # The client may stall or disconnect; still return 413.
                    pass
            await self._reject(send)
            return

        total = 0
        started = False

        async def send_wrapper(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        async def receive_wrapper():
            nonlocal total
            message = await receive()
            if message["type"] == "http.request":
                total += len(message.get("body", b""))
                if total > self.max_bytes:
                    raise BodyTooLarge()
            return message

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except BodyTooLarge:
            if not started:
                await self._reject(send)

    @staticmethod
    async def _drain(receive, limit: int = 65_536) -> None:
        total = 0
        while total < limit:
            message = await receive()
            if message["type"] != "http.request":
                return
            total += len(message.get("body", b""))
            if not message.get("more_body", False):
                return

    @staticmethod
    async def _reject(send) -> None:
        payload = b'{"detail":"Request body too large"}'
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode()),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})


class SecurityHeadersMiddleware:
    def __init__(self, app, settings: Settings):
        self.app = app
        self.settings = settings
        csp = (
            "default-src 'self'; base-uri 'self'; object-src 'none'; "
            "frame-ancestors 'none'; img-src 'self' data:; "
            "font-src 'self'; "
            "style-src 'self'; "
            "script-src 'self'; connect-src 'self'; form-action 'self'"
        )
        if settings.is_production:
            csp += "; upgrade-insecure-requests"
        self.headers = {
            b"content-security-policy": csp.encode(),
            b"x-content-type-options": b"nosniff",
            b"x-frame-options": b"DENY",
            b"referrer-policy": b"strict-origin-when-cross-origin",
            b"permissions-policy": b"camera=(), microphone=(), geolocation=(), payment=()",
            b"cross-origin-opener-policy": b"same-origin",
            b"cross-origin-resource-policy": b"same-origin",
        }
        # Swagger UI loads its assets from a CDN. Only the documentation route
        # receives the relaxed policy; the application itself stays strict.
        docs_csp = (
            "default-src 'self'; base-uri 'self'; object-src 'none'; "
            "frame-ancestors 'none'; img-src 'self' data: https://fastapi.tiangolo.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "connect-src 'self'; form-action 'self'"
        )
        self.docs_headers = {**self.headers, b"content-security-policy": docs_csp.encode()}
        if settings.is_production:
            self.headers[b"strict-transport-security"] = (
                b"max-age=31536000; includeSubDomains; preload"
            )
            self.docs_headers[b"strict-transport-security"] = (
                b"max-age=31536000; includeSubDomains; preload"
            )

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        selected = (
            self.docs_headers
            if path.startswith("/api/docs") or path.startswith("/api/openapi")
            else self.headers
        )

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {key.lower() for key, _ in headers}
                for key, value in selected.items():
                    if key not in existing:
                        headers.append((key, value))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


class RequestContextMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = uuid.uuid4().hex[:16]
        scope.setdefault("state", {})["request_id"] = request_id
        started = time.perf_counter()
        status_code = 500

        async def send_wrapper(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode()))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            duration = time.perf_counter() - started
            path = scope.get("path", "")
            method = scope.get("method", "")
            try:
                from backend import metrics

                metrics.record_request(method, path, status_code, duration)
            except Exception:  # pragma: no cover - metrics must never break requests
                pass
            logger.info(
                "request",
                extra={
                    "request_id": request_id,
                    "method": method,
                    "path": path,
                    "status": status_code,
                    "duration_ms": round(duration * 1000, 2),
                },
            )
