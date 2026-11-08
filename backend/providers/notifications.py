"""Notification provider adapters with retry and durable idempotency."""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from backend.config import Settings
from backend.providers.command import binary_available, run_command
from backend.providers.contracts import (
    EvidenceOrigin,
    ProviderHealth,
    ProviderKind,
    ProviderStatus,
)
from backend.providers.transport import ProviderTransportError, provider_http_request
from backend.security import safe_webhook_post


def health(settings: Settings) -> list[ProviderHealth]:
    selected = settings.notification_provider
    return [
        ProviderHealth(
            "ntfy",
            ProviderKind.NOTIFICATION,
            ProviderStatus.CONFIGURED if settings.ntfy_url and settings.ntfy_topic else ProviderStatus.DISABLED,
            EvidenceOrigin.EXTERNAL_FREE,
            ("push", "self-hosted"),
            "ntfy HTTP provider",
            selected == "ntfy",
        ),
        ProviderHealth(
            "gotify",
            ProviderKind.NOTIFICATION,
            ProviderStatus.CONFIGURED if settings.gotify_url and settings.gotify_token else ProviderStatus.DISABLED,
            EvidenceOrigin.EXTERNAL_FREE,
            ("push", "self-hosted"),
            "Gotify HTTP provider",
            selected == "gotify",
        ),
        ProviderHealth(
            "apprise",
            ProviderKind.NOTIFICATION,
            (
                ProviderStatus.READY
                if settings.apprise_config_path and binary_available("apprise")
                else ProviderStatus.UNAVAILABLE
            ),
            EvidenceOrigin.LOCAL,
            ("multi-channel",),
            "Apprise CLI using a config file; destination secrets are not passed on the command line.",
            selected == "apprise",
        ),
        ProviderHealth(
            "webhook",
            ProviderKind.NOTIFICATION,
            ProviderStatus.CONFIGURED if settings.notification_webhook_url else ProviderStatus.DISABLED,
            EvidenceOrigin.EXTERNAL_OPTIONAL,
            ("generic-webhook",),
            "Generic notification webhook; distinct from SOAR remediation execution.",
            selected == "webhook",
        ),
    ]


def _idempotency_key(provider: str, title: str, message: str, metadata: dict[str, Any]) -> str:
    material = json.dumps(
        {"provider": provider, "title": title, "message": message, "metadata": metadata},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _deliver_once(
    provider: str,
    settings: Settings,
    *,
    title: str,
    message: str,
    metadata: dict[str, Any],
    idempotency_key: str,
) -> dict[str, Any]:
    headers = {"X-BreachSignal-Idempotency-Key": idempotency_key}
    if provider == "ntfy":
        if not settings.ntfy_url or not settings.ntfy_topic:
            raise ValueError("ntfy requires NTFY_URL and NTFY_TOPIC")
        if settings.ntfy_token:
            headers["Authorization"] = f"Bearer {settings.ntfy_token}"
        return provider_http_request(
            settings.ntfy_url,
            settings,
            method="POST",
            payload={
                "topic": settings.ntfy_topic,
                "title": title,
                "message": message,
                "tags": ["warning"],
            },
            headers=headers,
            timeout=settings.notification_timeout_seconds,
        )
    if provider == "gotify":
        if not settings.gotify_url or not settings.gotify_token:
            raise ValueError("Gotify requires GOTIFY_URL and GOTIFY_TOKEN")
        headers["X-Gotify-Key"] = settings.gotify_token
        return provider_http_request(
            settings.gotify_url.rstrip("/") + "/message",
            settings,
            method="POST",
            payload={"title": title, "message": message, "priority": 5, "extras": metadata},
            headers=headers,
            timeout=settings.notification_timeout_seconds,
        )
    if provider == "apprise":
        if not settings.apprise_config_path:
            raise ValueError("Apprise requires APPRISE_CONFIG_PATH")
        result = run_command(
            [
                "apprise",
                "-c",
                settings.apprise_config_path,
                "-t",
                title,
                "-b",
                message,
            ],
            timeout=settings.notification_timeout_seconds,
        )
        return {
            "status": 200 if result["status"] == "OK" else 500,
            "text": result["stdout"][:500],
        }
    if provider == "webhook":
        if not settings.notification_webhook_url:
            raise ValueError("notification webhook URL is not configured")
        result = safe_webhook_post(
            settings.notification_webhook_url,
            {"title": title, "message": message, "metadata": metadata},
            settings,
            headers,
            settings.notification_timeout_seconds,
        )
        return {"status": int(result.get("status_code") or 0), "text": result.get("response_preview", "")}
    raise ValueError(f"Unsupported notification provider: {provider}")


def send(
    db: Any,
    settings: Settings,
    *,
    title: str,
    message: str,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    provider = settings.notification_provider
    if provider == "none":
        return {"status": "DISABLED", "provider": provider, "delivered": False}

    safe_metadata = dict(metadata or {})
    key = _idempotency_key(provider, title, message, safe_metadata)
    reserved = db.reserve_provider_delivery(
        provider=provider,
        kind="NOTIFICATION",
        idempotency_key=key,
        details={"title": title, "metadata": safe_metadata},
    )
    if not reserved:
        return {
            "status": "DEDUPLICATED",
            "provider": provider,
            "delivered": False,
            "idempotency_key": key,
        }

    last_error = ""
    attempts = max(1, settings.notification_retry_attempts)
    for attempt in range(attempts):
        try:
            response = _deliver_once(
                provider,
                settings,
                title=title,
                message=message,
                metadata=safe_metadata,
                idempotency_key=key,
            )
            status = int(response.get("status") or 0)
            if 200 <= status < 300:
                db.complete_provider_delivery(
                    idempotency_key=key,
                    status="DELIVERED",
                    details={"attempts": attempt + 1, "remote_status": status},
                )
                return {
                    "status": "DELIVERED",
                    "provider": provider,
                    "delivered": True,
                    "attempts": attempt + 1,
                    "idempotency_key": key,
                }
            last_error = f"provider returned HTTP {status}"
        except (ProviderTransportError, RuntimeError, ValueError) as exc:
            last_error = str(exc)
        if attempt + 1 < attempts:
            time.sleep(min(2.0, 0.25 * (2**attempt)))

    db.complete_provider_delivery(
        idempotency_key=key,
        status="FAILED",
        details={"attempts": attempts, "error": last_error[:500]},
    )
    return {
        "status": "FAILED",
        "provider": provider,
        "delivered": False,
        "attempts": attempts,
        "error": last_error,
        "idempotency_key": key,
    }

