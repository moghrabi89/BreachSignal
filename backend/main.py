"""
FastAPI application factory and HTTP surface.

Security invariants:
* every state-changing or data-bearing API route requires an API key;
* the API key is never accepted in a URL;
* demo mode is restricted to reserved test domains by default;
* outbound requests are SSRF-guarded;
* responses carry a strict CSP and anti-framing headers.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import secrets
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi import Path as ApiPath
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend import metrics
from backend.adaptive import EvidenceGraphService, ObservationNormalizer, stable_adaptive_id
from backend.adaptive.api import (
    AdaptiveEntityDetail,
    AdaptivePage,
    AdaptiveRunDetail,
    adaptive_decision_payload,
    adaptive_entity_payload,
    adaptive_hypothesis_payload,
    adaptive_observation_payload,
    adaptive_relationship_payload,
    adaptive_run_payload,
)
from backend.auth import (
    CSRF_COOKIE,
    DEFAULT_TENANT,
    ROLE_ADMIN,
    ROLE_ANALYST,
    SESSION_COOKIE,
    Principal,
    audit_actor,
    csrf_cookie_settings,
    generate_api_key,
    generate_csrf_token,
    get_current_principal,
    hash_password,
    make_auth_dependency,
    require_role,
    session_cookie_settings,
    set_current_principal,
    validate_csrf_token,
    verify_password,
)
from backend.cci.api import build_cci_router
from backend.collectors.base import stable_id
from backend.collectors.stealer_ingest import parse_stealer_text
from backend.config import ConfigError, Settings, load_settings
from backend.database import Database
from backend.engine.stix_generator import STIX21BundleGenerator, validate_bundle
from backend.logging_config import configure_logging
from backend.models import (
    AdaptiveExecutionGrantCreate,
    AnalystOverrideRequest,
    ApiKeyCreate,
    AssetCreate,
    IABImportRequest,
    Paginated,
    ProviderNotificationRequest,
    PwnedPasswordHashRequest,
    RemediationRequest,
    ScanRequest,
    StealerIngestRequest,
    WebhookTestRequest,
    normalize_domain,
)
from backend.providers import ProviderRegistry
from backend.providers.audit import anchor as anchor_audit_provider
from backend.providers.breach import check_pwned_password_sha1
from backend.providers.notifications import send as send_provider_notification
from backend.security import (
    BodySizeLimitMiddleware,
    RateLimiter,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
    safe_request,
    safe_webhook_post,
    sign_payload,
    verify_signature,
)
from backend.seed import seed_demo_data
from backend.services.scan_service import run_scan

logger = logging.getLogger("BreachSignal.API")


class DatabaseEventBus:
    """
    Cross-process event bus backed by the SQLite database.

    This is intentionally not a message broker: it lets multiple uvicorn workers
    on the same node share SSE events, but it does not provide multi-node
    delivery. A broker (Redis/NATS) is still required for that topology.
    """

    def __init__(self, database) -> None:
        self._database = database

    async def publish(self, event: dict[str, Any]) -> int:
        return await asyncio.to_thread(self._database.publish_event, event, "default")

    async def latest_id(self, tenant: str = "default") -> int:
        return await asyncio.to_thread(self._database.latest_event_id, tenant)

    async def fetch(self, tenant: str = "default", after_id: int = 0) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._database.fetch_events, tenant, after_id, 100)


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# Login throttling constants
MAX_FAILED_LOGINS = 5
LOGIN_BACKOFF_SECONDS = 300
LOGIN_WINDOW_SECONDS = 900

# Session lifetime constants
SESSION_IDLE_SECONDS = 8 * 3600
SESSION_ABSOLUTE_SECONDS = 24 * 3600


def client_ip_func(request: Request, settings: Settings) -> str:
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            candidate = forwarded.split(",")[0].strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                pass
    return request.client.host if request.client else "unknown"


def _is_demo_target(domain: str, settings: Settings) -> bool:
    for allowed in settings.demo_target_allowlist:
        item = allowed.lower().strip()
        if not item:
            continue
        if item.startswith("."):
            if domain.endswith(item):
                return True
        elif domain == item or domain.endswith("." + item):
            return True
    return False


def _enforce_target_policy(domain: str, settings: Settings) -> None:
    if not settings.demo_mode or settings.allow_real_targets_in_demo:
        return
    if _is_demo_target(domain, settings):
        return
    allowed = ", ".join(settings.demo_target_allowlist)
    raise HTTPException(
        status_code=403,
        detail=(
            "Demo mode is restricted to reserved test domains to avoid scanning real "
            f"organisations. Allowed: {allowed}. Set ALLOW_REAL_TARGETS_IN_DEMO=true "
            "only after a lawful authorisation is in place."
        ),
    )


def _delivery_ok(result: dict[str, Any]) -> bool:
    """Treat only HTTP 2xx as a successful external action."""
    if "delivered" in result:
        return bool(result["delivered"])
    try:
        status = int(result.get("status_code", 0))
    except (TypeError, ValueError):
        return False
    return 200 <= status < 300


def _signed_webhook_headers(
    secret: str | None, payload: dict[str, Any]
) -> tuple[bytes, dict[str, str]]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers: dict[str, str] = {}
    if secret:
        timestamp = str(int(time.time()))
        nonce = secrets.token_hex(16)
        headers = {
            "X-BreachSignal-Timestamp": timestamp,
            "X-BreachSignal-Nonce": nonce,
            "X-BreachSignal-Signature": sign_payload(
                secret, body, timestamp=timestamp, nonce=nonce
            ),
        }
    return body, headers


def _lookup_txt_values(name: str, settings: Settings) -> list[str]:
    """Resolve TXT records over DNS-over-HTTPS using the SSRF-safe client."""
    url = "https://cloudflare-dns.com/dns-query?name=" + quote(name, safe="") + "&type=TXT"
    response = safe_request(
        url,
        headers={"Accept": "application/dns-json"},
        timeout=min(settings.outbound_timeout_seconds, 8.0),
        max_bytes=65_536,
    )
    if response["status"] != 200:
        raise RuntimeError(f"DNS-over-HTTPS returned HTTP {response['status']}")
    data = json.loads(response["text"])
    values: list[str] = []
    for answer in data.get("Answer", []) or []:
        if int(answer.get("type", 0)) != 16:
            continue
        value = str(answer.get("data", "")).strip()
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1].replace('\\"', '"')
        values.append(value)
    return values


def _enforce_target_authorization(domain: str, db, settings: Settings) -> None:
    """Require proof of control for outbound scans of real domains."""
    if not settings.require_target_verification or settings.allow_unverified_targets:
        return
    if _is_demo_target(domain, settings):
        return
    asset = db.get_asset(domain)
    if asset and str(asset.get("verification_status", "")).upper() == "VERIFIED":
        return
    token = (asset or {}).get("verification_token")
    raise HTTPException(
        status_code=403,
        detail={
            "message": (
                "This domain has not been verified. Add the TXT record shown by "
                "GET /api/assets/{domain}/verification (or set "
                "ALLOW_UNVERIFIED_TARGETS=true only for an authorised engagement)."
            ),
            "domain": domain,
            "verification_record": f"{settings.verification_txt_prefix}.{domain}",
            "verification_token": token,
            "verification_status": (asset or {}).get("verification_status", "UNVERIFIED"),
        },
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    configure_logging(settings.log_level)

    control_db = Database(settings.db_path, settings.audit_log_path)
    control_db.init()
    seeded = seed_demo_data(control_db, settings)
    if seeded:
        logger.info("demo_seed_loaded", extra={"assets": 3})
    if settings.generated_api_key:
        logger.warning(
            "generated_development_api_key",
            extra={
                "message": (
                    "BREACHSIGNAL_API_KEY was not set. A random development key was "
                    "generated for this process; set it in .env to keep it stable."
                )
            },
        )

    if settings.api_key:
        control_db.sync_bootstrap_key(settings.api_key)

    # Single-instance contract: all data lives in the one control database.
    # No per-tenant databases, no tenant routing, no cross-tenant surface.
    db = control_db

    app = FastAPI(
        title=settings.app_name,
        version=settings.version,
        docs_url=None if settings.is_production else "/api/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/api/openapi.json",
    )
    app.state.settings = settings
    app.state.db = control_db
    app.state.control_db = control_db
    app.state.bus = DatabaseEventBus(db)
    app.state.provider_registry = ProviderRegistry(settings, db)
    app.state.started_at = time.time()

    limiter = RateLimiter(settings.rate_limit_per_minute)

    def lookup_principal(token: str) -> Principal | None:
        row = control_db.authenticate_api_key(token)
        if not row:
            return None
        return Principal(
            key_id=str(row["id"]),
            label=str(row["label"]),
            role=str(row["role"]),
            tenant_id="default",
            auth_type="api_key",
        )

    def lookup_session(session_token: str) -> Principal | None:
        """Resolve a session token to a Principal (single admin user)."""
        import hashlib

        token_hash = hashlib.sha256(session_token.encode("utf-8")).hexdigest()
        session = control_db.get_session(token_hash)
        if not session:
            return None
        user = control_db.get_admin_user_by_id(session["user_id"])
        if not user:
            return None
        control_db.touch_session(token_hash)
        return Principal(
            key_id=str(user["id"]),
            label=str(user["username"]),
            role="admin",
            tenant_id="default",
            auth_type="session",
        )

    auth = make_auth_dependency(settings, lookup_principal, lookup_session)

    # First-run setup state (mutable container so routes can update it)
    _setup_state = {"required": not control_db.admin_user_exists()}

    def _require_setup_mode(request: Request):
        if not _setup_state["required"]:
            raise HTTPException(
                status_code=403,
                detail="Setup already completed; administrator account exists.",
            )

    async def rate_limit(request: Request) -> None:
        principal = getattr(request.state, "principal", None)
        key = (
            f"key:{principal.key_id}"
            if principal is not None
            else f"ip:{client_ip_func(request, settings)}"
        )
        if settings.rate_limit_backend == "sqlite":
            try:
                allowed, retry_after = await asyncio.to_thread(
                    control_db.consume_rate_limit,
                    key,
                    settings.rate_limit_per_minute,
                    60.0,
                )
            except Exception:
                allowed, retry_after = limiter.check(key)
        else:
            allowed, retry_after = limiter.check(key)
        if not allowed:
            metrics.record_rate_limited()
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Retry later.",
                headers={"Retry-After": str(retry_after)},
            )


    # Bounded concurrency: scans never consume the whole threadpool.
    scan_semaphore = asyncio.Semaphore(settings.max_concurrent_scans)

    async def _run_scan_limited(payload: ScanRequest, actor: str, initiated_by: str | None = None) -> dict[str, Any]:
        async with scan_semaphore:
            return await run_scan(
                db, settings, payload, actor=actor, initiated_by=initiated_by or actor
            )  # type: ignore[arg-type]

    async def _execute_scan_job(job_id: str, payload: ScanRequest, actor: str) -> None:
        """Execute a persistent scan job, writing results to SQLite."""
        job = db.get_scan_job(job_id)
        if not job:
            return
        db.update_scan_job(job_id, status="RUNNING", started_at=_now())
        try:
            result = await _run_scan_limited(payload, actor, initiated_by=actor)
            result_id = f"result-{uuid.uuid4().hex[:12]}"
            db.update_scan_job(
                job_id,
                status="COMPLETED",
                finished_at=_now(),
                result=None,
                result_id=result_id,
            )
            await app.state.bus.publish(
                {
                    "type": "scan_completed",
                    "domain": payload.domain,
                    "scan_id": job_id,
                    "aggregate_risk_score": result.get("aggregate_risk_score"),
                    "findings": result.get("findings_breakdown", {}).get("total", 0),
                    "request_id": job.get("request_id"),
                }
            )
        except Exception as exc:
            db.update_scan_job(
                job_id,
                status="FAILED",
                finished_at=_now(),
                error=str(exc),
            )
            logger.exception("async_scan_failed", extra={"job_id": job_id})



    # ------------------------------------------------------------------
    # Middleware (last added = outermost)
    # ------------------------------------------------------------------
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_body_bytes)
    app.add_middleware(SecurityHeadersMiddleware, settings=settings)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.allowed_origins),
        allow_credentials=settings.cors_allow_credentials,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "X-API-Key",
            "Authorization",
            "X-BreachSignal-Signature",
            "X-BreachSignal-Timestamp",
            "X-BreachSignal-Nonce",
            "X-CSRF-Token",
        ],
        max_age=600,
    )

    # CSRF protection for state-changing requests on session-authenticated clients.
    @app.middleware("http")
    async def csrf_middleware(request: Request, call_next):
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            principal = getattr(request.state, "principal", None)
            if principal is not None and principal.auth_type == "session":
                validate_csrf_token(request)
        response = await call_next(request)
        return response

    # ------------------------------------------------------------------
    # Exception handlers
    # ------------------------------------------------------------------
    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={
                "detail": "Invalid request",
                "errors": jsonable_encoder(exc.errors()),
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_error(request: Request, exc: Exception):
        logger.exception(
            "unhandled_exception",
            extra={
                "request_id": getattr(request.state, "request_id", None),
                "path": request.url.path,
            },
        )
        return JSONResponse(
            status_code=500,
            content={
                "detail": "Internal server error",
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    public_api = APIRouter(prefix="/api", dependencies=[Depends(rate_limit)])

    @public_api.get("/config")
    async def public_config():
        return {
            **settings.public_dict(),
            "demo_target_allowlist": list(settings.demo_target_allowlist),
            "allow_real_targets_in_demo": settings.allow_real_targets_in_demo,
        }

    @public_api.get("/health")
    async def health():
        return {"status": "ok", "service": settings.app_name, "version": settings.version}

    @public_api.get("/health/ready")
    async def readiness():
        ready = db.healthcheck()
        return JSONResponse(
            status_code=200 if ready else 503,
            content={"status": "ready" if ready else "unavailable", "database": ready},
        )

    app.include_router(public_api)

    # ------------------------------------------------------------------
    # First-run setup: single admin account
    # ------------------------------------------------------------------
    @public_api.post("/setup/admin", status_code=201)
    async def create_admin(payload: dict[str, Any], request: Request):
        _require_setup_mode(request)
        username = str(payload.get("username", "")).strip()
        password = str(payload.get("password", ""))
        if not username or len(username) < 3:
            raise HTTPException(status_code=422, detail="Username must be at least 3 characters")
        if len(password) < 8:
            raise HTTPException(status_code=422, detail="Password must be at least 8 characters")
        if control_db.get_admin_user(username):
            raise HTTPException(status_code=409, detail="Administrator already exists")
        password_hash = hash_password(password)
        control_db.create_admin_user(username, password_hash)
        _setup_state["required"] = False
        db.add_audit_log(
            event_type="ADMIN_CREATED",
            target_id=username,
            action_details="First-run administrator account created.",
            analyst_id="system",
        )
        return {"status": "CREATED", "username": username}

    @public_api.get("/setup/status")
    async def setup_status():
        return {"setup_required": _setup_state["required"]}

    # ------------------------------------------------------------------
    # Session-based login / logout / password change
    # ------------------------------------------------------------------
    @public_api.post("/auth/login")
    async def login(payload: dict[str, Any], request: Request):
        username = str(payload.get("username", "")).strip()
        password = str(payload.get("password", ""))
        client_ip = client_ip_func(request, settings)

        user = control_db.get_admin_user(username)
        if not user:
            control_db.record_login_attempt(username, client_ip, False)
            raise HTTPException(status_code=401, detail="Invalid credentials")

        if not verify_password(password, str(user["password_hash"])):
            control_db.record_login_attempt(username, client_ip, False)
            failures = control_db.failed_login_count(client_ip)
            if failures >= MAX_FAILED_LOGINS:
                raise HTTPException(
                    status_code=429,
                    detail="Too many failed login attempts. Try again later.",
                    headers={"Retry-After": str(LOGIN_BACKOFF_SECONDS)},
                )
            raise HTTPException(status_code=401, detail="Invalid credentials")

        control_db.record_login_attempt(username, client_ip, True)

        now = datetime.now(UTC)
        expires_at = (now + timedelta(seconds=SESSION_ABSOLUTE_SECONDS)).isoformat()
        session_token = secrets.token_urlsafe(32)
        actual_hash = hashlib.sha256(session_token.encode("utf-8")).hexdigest()
        control_db.create_session(
            user_id=str(user["id"]),
            token_hash=actual_hash,
            expires_at=expires_at,
        )

        response = JSONResponse(
            content={
                "status": "OK",
                "username": username,
                "expires_at": expires_at,
            }
        )
        cookie_attrs = session_cookie_settings(settings)
        response.set_cookie(
            SESSION_COOKIE,
            session_token,
            httponly=cookie_attrs["httponly"],
            samesite=cookie_attrs["samesite"],
            secure=cookie_attrs["secure"],
            path=cookie_attrs["path"],
        )
        csrf_token = generate_csrf_token()
        response.set_cookie(
            CSRF_COOKIE,
            csrf_token,
            httponly=csrf_cookie_settings(settings)["httponly"],
            samesite=csrf_cookie_settings(settings)["samesite"],
            secure=csrf_cookie_settings(settings)["secure"],
            path=csrf_cookie_settings(settings)["path"],
        )
        return response

    @public_api.post("/auth/logout")
    async def logout(request: Request):
        session_token = request.cookies.get(SESSION_COOKIE)
        if session_token:
            token_hash = hashlib.sha256(session_token.encode("utf-8")).hexdigest()
            control_db.revoke_session(token_hash)
        response = JSONResponse(content={"status": "OK"})
        response.delete_cookie(SESSION_COOKIE, path="/")
        response.delete_cookie(CSRF_COOKIE, path="/")
        return response

    @public_api.post("/auth/password/change")
    async def change_password(payload: dict[str, Any], request: Request):
        principal = getattr(request.state, "principal", None)
        if principal is None or principal.auth_type != "session":
            raise HTTPException(status_code=401, detail="Session authentication required")
        validate_csrf_token(request)
        old_password = str(payload.get("old_password", ""))
        new_password = str(payload.get("new_password", ""))
        if len(new_password) < 8:
            raise HTTPException(status_code=422, detail="Password must be at least 8 characters")
        user = control_db.get_admin_user(str(principal.label))
        if not user or not verify_password(old_password, str(user["password_hash"])):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        # Update password hash
        with control_db._write() as conn:
            conn.execute(
                "UPDATE admin_users SET password_hash = ? WHERE id = ?",
                (hash_password(new_password), str(user["id"])),
            )
        # Revoke all sessions so the user must re-login
        control_db.revoke_all_sessions(str(user["id"]))
        db.add_audit_log(
            event_type="PASSWORD_CHANGED",
            target_id=str(user["id"]),
            action_details="Administrator password changed.",
            analyst_id=audit_actor(),
        )
        response = JSONResponse(content={"status": "OK"})
        response.delete_cookie(SESSION_COOKIE, path="/")
        response.delete_cookie(CSRF_COOKIE, path="/")
        return response

    @app.get("/health", dependencies=[Depends(rate_limit)])
    async def health_alias():
        """Compatibility alias for load balancers and preview proxies."""
        return {"status": "ok", "service": settings.app_name, "version": settings.version}

    # ------------------------------------------------------------------
    # Protected API
    # ------------------------------------------------------------------
    api = APIRouter(
        prefix="/api",
        dependencies=[Depends(auth), Depends(rate_limit)],
    )

    api.include_router(build_cci_router(db))

    @api.get("/providers")
    async def provider_status():
        """Read-only provider capability/health snapshot with no secret values."""
        return app.state.provider_registry.snapshot()

    @api.post(
        "/providers/pwned-passwords/check",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def pwned_password_hash_check(payload: PwnedPasswordHashRequest):
        result = await asyncio.to_thread(
            check_pwned_password_sha1,
            payload.sha1_hash,
            settings,
        )
        db.add_audit_log(
            event_type="PWNED_PASSWORD_HASH_CHECKED",
            target_id=payload.sha1_hash[:5].upper(),
            action_details=(
                f"provider={result.provider}; status={result.status.value}; "
                f"coverage={result.coverage.value}; raw password not accepted"
            ),
            analyst_id=audit_actor(),
        )
        return result.to_dict()

    @api.post(
        "/providers/notifications/test",
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def provider_notification_test(payload: ProviderNotificationRequest):
        result = await asyncio.to_thread(
            send_provider_notification,
            db,
            settings,
            title=payload.title,
            message=payload.message,
            metadata=payload.metadata,
        )
        db.add_audit_log(
            event_type="PROVIDER_NOTIFICATION_TEST",
            target_id=settings.notification_provider,
            action_details=f"status={result.get('status')}",
            analyst_id=audit_actor(),
        )
        return result

    @api.get(
        "/providers/deliveries",
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def provider_deliveries(
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        items, total = db.list_provider_deliveries(limit=limit, offset=offset)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @api.get("/stats")
    async def stats():
        payload = db.stats()
        payload["demo_mode"] = settings.demo_mode
        payload["version"] = settings.version
        return payload

    @api.get("/me")
    async def me(principal: Principal = Depends(auth)):  # noqa: B008
        return {
            "key_id": principal.key_id,
            "label": principal.label,
            "role": principal.role,
            "tenant_id": principal.tenant_id,
            "capabilities": {
                "read": True,
                "write": principal.role in {ROLE_ADMIN, ROLE_ANALYST},
                "admin": principal.role == ROLE_ADMIN,
            },
        }

    @api.get("/threats", response_model=Paginated)
    async def list_threats(
        domain: str | None = Query(default=None, max_length=253),
        severity: str | None = Query(default=None, max_length=20),
        source: str | None = Query(default=None, max_length=80),
        origin: str | None = Query(default=None, pattern="^(LIVE|MANUAL|SIMULATED|ALL)$"),
        status: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        items, total = db.list_threats(
            domain=domain,
            severity=severity,
            source=source,
            origin=origin,
            status=status,
            limit=limit,
            offset=offset,
        )
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @api.get("/threats/{threat_id}")
    async def get_threat(threat_id: str):
        threat = db.get_threat(threat_id)
        if not threat:
            raise HTTPException(status_code=404, detail="Threat not found")
        return threat

    @api.post(
        "/threats/{threat_id}/override",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def override_threat(threat_id: str, payload: AnalystOverrideRequest, request: Request):
        threat = db.apply_analyst_override(
            threat_id=threat_id,
            new_score=payload.new_score,
            analyst_id=audit_actor(),
            reason=payload.reason,
        )
        if not threat:
            raise HTTPException(status_code=404, detail="Threat not found")
        await app.state.bus.publish(
            {
                "type": "threat_overridden",
                "threat_id": threat_id,
                "risk_score": payload.new_score,
                "request_id": getattr(request.state, "request_id", None),
            }
        )
        return threat

    @api.post(
        "/threats/{threat_id}/remediate",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def remediate_threat(threat_id: str, payload: RemediationRequest, request: Request):
        if not payload.confirm:
            raise HTTPException(status_code=400, detail="Remediation requires confirm=true")
        existing = db.get_threat(threat_id)
        if not existing:
            raise HTTPException(status_code=404, detail="Threat not found")

        if payload.action == "WEBHOOK":
            if not payload.target_url:
                raise HTTPException(
                    status_code=400,
                    detail="target_url is required when action=WEBHOOK",
                )
            webhook_payload = {
                "event": "breachsignal.remediation",
                "tenant_id": "default",
                "threat_id": threat_id,
                "target_domain": existing.get("target_domain"),
                "severity": existing.get("severity"),
                "risk_score": existing.get("risk_score"),
                "request_id": getattr(request.state, "request_id", None),
                "requested_at": _now(),
            }
            target_host = urlsplit(payload.target_url).hostname or "unknown"
            if payload.dry_run:
                return {
                    "status": "DRY_RUN",
                    "mode": "DEMO" if settings.demo_mode else "PRODUCTION",
                    "external_action_executed": False,
                    "would_deliver_to": target_host,
                    "note": (
                        "Dry run only. Set dry_run=false to deliver the remediation "
                        "event to the configured SOAR webhook."
                    ),
                    "threat": existing,
                }
            body, headers = _signed_webhook_headers(
                settings.webhook_signing_secret, webhook_payload
            )
            try:
                result = await asyncio.to_thread(
                    safe_webhook_post,
                    payload.target_url,
                    webhook_payload,
                    settings,
                    headers,
                )
            except Exception as exc:
                dlq_id = db.push_to_dlq(
                    "threat.remediate",
                    {
                        "url": payload.target_url,
                        "body": webhook_payload,
                        "headers": headers,
                        "threat_id": threat_id,
                        "target_host": target_host,
                    },
                    str(exc),
                )
                db.add_audit_log(
                    event_type="REMEDIATION_WEBHOOK_FAILED",
                    target_id=threat_id,
                    action_details=f"Delivery to {target_host} failed: {exc}",
                    analyst_id=audit_actor(),
                )
                return JSONResponse(
                    status_code=502,
                    content={
                        "status": "FAILED",
                        "external_action_executed": False,
                        "error": str(exc),
                        "dlq_id": dlq_id,
                        "threat": existing,
                    },
                )
            if not _delivery_ok(result):
                status_code = result.get("status_code")
                failure = f"SOAR webhook returned non-2xx HTTP {status_code}"
                dlq_id = db.push_to_dlq(
                    "threat.remediate",
                    {
                        "url": payload.target_url,
                        "body": webhook_payload,
                        "headers": headers,
                        "threat_id": threat_id,
                        "target_host": target_host,
                    },
                    failure,
                )
                db.add_audit_log(
                    event_type="REMEDIATION_WEBHOOK_FAILED",
                    target_id=threat_id,
                    action_details=f"{failure}; delivery was dead-lettered.",
                    analyst_id=audit_actor(),
                )
                return JSONResponse(
                    status_code=502,
                    content={
                        "status": "FAILED",
                        "external_action_executed": False,
                        "error": failure,
                        "dlq_id": dlq_id,
                        "remote": result,
                        "threat": existing,
                    },
                )
            db.remediate_threat(
                threat_id,
                action_details=(
                    f"Remediation status recorded after SOAR webhook delivery to {target_host}."
                ),
                analyst_id=audit_actor(),
            )
            threat = db.get_threat(threat_id)
            db.add_audit_log(
                event_type="REMEDIATION_WEBHOOK_DELIVERED",
                target_id=threat_id,
                action_details=(
                    f"Remediation event delivered to {target_host} with HTTP "
                    f"{result.get('status_code')}."
                ),
                analyst_id=audit_actor(),
            )
            await app.state.bus.publish(
                {
                    "type": "threat_remediated",
                    "threat_id": threat_id,
                    "external_action_executed": True,
                    "request_id": getattr(request.state, "request_id", None),
                }
            )
            return {
                "status": "EXECUTED",
                "mode": "DEMO" if settings.demo_mode else "PRODUCTION",
                "external_action_executed": True,
                "remote": result,
                "actions": [
                    {
                        "action": "Mark finding as remediated",
                        "executed": True,
                        "target": "BreachSignal datastore",
                    },
                    {
                        "action": "Deliver remediation event to SOAR webhook",
                        "executed": True,
                        "target": target_host,
                    },
                ],
                "threat": threat,
            }

        changed = db.remediate_threat(threat_id, analyst_id=audit_actor())
        if not changed:
            raise HTTPException(status_code=404, detail="Threat not found")
        threat = db.get_threat(threat_id)
        await app.state.bus.publish(
            {
                "type": "threat_remediated",
                "threat_id": threat_id,
                "request_id": getattr(request.state, "request_id", None),
            }
        )
        return {
            "status": "RECORDED",
            "mode": "DEMO" if settings.demo_mode else "PRODUCTION",
            "external_action_executed": False,
            "note": (
                "The status was recorded in the BreachSignal datastore. No EDR, IAM or "
                "SOAR system was called. Use action=WEBHOOK for an explicit, "
                "allowlisted SOAR delivery."
            ),
            "actions": [
                {
                    "action": "Mark finding as remediated",
                    "executed": True,
                    "target": "BreachSignal datastore",
                },
                {
                    "action": "Force password reset / revoke sessions",
                    "executed": False,
                    "target": "Requires a configured identity-provider integration",
                },
            ],
            "threat": threat,
        }

    @api.get("/stealers", response_model=Paginated)
    async def list_stealers(
        domain: str | None = Query(default=None, max_length=253),
        origin: str | None = Query(default=None, pattern="^(LIVE|MANUAL|SIMULATED|ALL)$"),
        active_only: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        items, total = db.list_stealers(
            domain=domain, origin=origin, active_only=active_only, limit=limit, offset=offset
        )
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @api.post(
        "/stealers/{stealer_id}/revoke",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def revoke_stealer(stealer_id: str, payload: RemediationRequest, request: Request):
        if not payload.confirm:
            raise HTTPException(status_code=400, detail="Revocation requires confirm=true")
        changed = db.revoke_stealer(stealer_id, analyst_id=audit_actor())
        if not changed:
            raise HTTPException(status_code=404, detail="Stealer record not found")
        await app.state.bus.publish(
            {
                "type": "stealer_revoked",
                "stealer_id": stealer_id,
                "request_id": getattr(request.state, "request_id", None),
            }
        )
        return {
            "status": "REVOKED_IN_DATASTORE",
            "external_action_executed": False,
            "note": "Session marked revoked in BreachSignal; configure an IdP/EDR integration to enforce it.",
        }

    @api.post(
        "/stealers/ingest",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def ingest_stealers(payload: StealerIngestRequest, request: Request):
        records, skipped = parse_stealer_text(payload.text, payload.source)
        allowed_records: list[dict[str, Any]] = []
        disallowed = 0
        for record in records:
            if (
                settings.demo_mode
                and not settings.allow_real_targets_in_demo
                and not _is_demo_target(record["target_domain"], settings)
            ):
                disallowed += 1
                continue
            allowed_records.append(record)
        db.insert_stealers(allowed_records)
        domains = {record["target_domain"] for record in allowed_records}
        for domain in domains:
            db.recompute_asset_stats(domain)

        request_id = getattr(request.state, "request_id", None) or uuid.uuid4().hex
        graph = EvidenceGraphService(db)
        normalizer = ObservationNormalizer()
        for domain in sorted(domains):
            domain_records = [
                record for record in allowed_records if record["target_domain"] == domain
            ]
            try:
                previous_run = graph.latest_run_for_target(domain)
                adaptive_run_id = stable_adaptive_id(
                    "adaptive-run", "manual-stealer", request_id, domain
                )
                bundle = normalizer.normalize_manual_stealers(
                    target=domain,
                    run_id=adaptive_run_id,
                    records=domain_records,
                    source=payload.source,
                    previous_run_id=str(previous_run["id"]) if previous_run else None,
                )
                graph.commit(bundle)
            except Exception:
                logger.exception(
                    "adaptive_manual_stealer_persist_failed",
                    extra={"domain": domain, "request_id": request_id},
                )
        db.add_audit_log(
            event_type="STEALER_INGEST",
            target_id="manual-upload",
            action_details=(
                f"Accepted {len(allowed_records)} record(s), skipped {skipped}, "
                f"DISALLOWED_BY_DEMO_POLICY {disallowed}. Passwords were discarded."
            ),
            analyst_id=audit_actor(),
        )
        await app.state.bus.publish(
            {
                "type": "stealers_ingested",
                "accepted": len(allowed_records),
                "request_id": getattr(request.state, "request_id", None),
            }
        )
        return {
            "status": "INGESTED" if allowed_records else "NO_VALID_RECORDS",
            "accepted": len(allowed_records),
            "skipped": skipped,
            "disallowed_by_demo_policy": disallowed,
            "records": allowed_records,
        }

    @api.get("/iab", response_model=Paginated)
    async def list_iab(
        domain: str | None = Query(default=None, max_length=253),
        origin: str | None = Query(default=None, pattern="^(LIVE|MANUAL|SIMULATED|ALL)$"),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        items, total = db.list_iab_listings(
            domain=domain, origin=origin, limit=limit, offset=offset
        )
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @api.post(
        "/iab/import",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def import_iab(payload: IABImportRequest, request: Request):
        listings: list[dict[str, Any]] = []
        for item in payload.items:
            try:
                domain_hint = normalize_domain(item.target_domain_hint)
            except ValueError as exc:
                raise HTTPException(
                    status_code=422,
                    detail=f"Invalid target_domain_hint '{item.target_domain_hint}': {exc}",
                ) from exc
            listings.append(
                {
                    "id": stable_id(
                        "iab",
                        payload.source,
                        item.broker_handle,
                        domain_hint,
                        item.access_type,
                    ),
                    "discovered_at": _now(),
                    "broker_handle": item.broker_handle,
                    "target_industry": item.target_industry,
                    "target_country": item.target_country,
                    "target_domain_hint": domain_hint,
                    "revenue_range": item.revenue_range,
                    "access_type": item.access_type,
                    "privilege_level": item.privilege_level,
                    "asking_price_usd": item.asking_price_usd,
                    "asking_price_crypto": item.asking_price_crypto,
                    "forum_origin": f"{payload.source}: {item.forum_origin}"[:200],
                    "escrow_verified": item.escrow_verified,
                    "mitre_kill_chain_stage": item.mitre_kill_chain_stage,
                    "recommended_mitigation": item.recommended_mitigation,
                    "data_origin": "MANUAL",
                }
            )
        db.insert_iab_listings(listings)
        db.add_audit_log(
            event_type="IAB_MANUAL_IMPORT",
            target_id="manual-import",
            action_details=(
                f"Imported {len(listings)} manually supplied IAB listing(s) from "
                f"'{payload.source}'. Records are marked MANUAL (unverified)."
            ),
            analyst_id=audit_actor(),
        )
        await app.state.bus.publish(
            {
                "type": "iab_imported",
                "accepted": len(listings),
                "request_id": getattr(request.state, "request_id", None),
            }
        )
        return {
            "status": "IMPORTED",
            "accepted": len(listings),
            "data_origin": "MANUAL",
            "note": "Manually supplied intelligence is stored as MANUAL and is not counted as live evidence.",
        }

    @api.post(
        "/iab/{listing_id}/contain",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def contain_iab(listing_id: str, payload: RemediationRequest):
        if not payload.confirm:
            raise HTTPException(status_code=400, detail="Containment review requires confirm=true")
        listings, _ = db.list_iab_listings(limit=500)
        match = next((item for item in listings if item.get("id") == listing_id), None)
        if not match:
            raise HTTPException(status_code=404, detail="IAB listing not found")
        db.add_audit_log(
            event_type="IAB_CONTAINMENT_REVIEW",
            target_id=listing_id,
            action_details=(
                "Analyst recorded a containment review for an IAB listing. "
                "No external blocking action was executed."
            ),
            analyst_id=audit_actor(),
        )
        return {
            "status": "REVIEW_RECORDED",
            "external_action_executed": False,
            "note": "تم تسجيل المراجعة فقط؛ لا يوجد اتصال بمنصة حجب أو مزود سحابي.",
        }

    @api.get("/assets")
    async def list_assets(
        limit: int = Query(default=200, ge=1, le=500), offset: int = Query(default=0, ge=0)
    ):
        return db.list_assets(limit=limit, offset=offset)

    @api.post(
        "/assets",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def create_asset(payload: AssetCreate, request: Request):
        verification_token = secrets.token_hex(24)
        asset = db.upsert_asset(
            {
                "id": str(uuid.uuid4()),
                "domain": payload.domain,
                "organization_name": payload.organization_name,
                "industry": payload.industry,
                "criticality": payload.criticality.value,
                "created_at": _now(),
                "monitored_keywords": payload.monitored_keywords,
                "data_origin": "LIVE",
                "verification_token": verification_token,
            }
        )
        token = db.ensure_verification_token(payload.domain, verification_token)
        db.add_audit_log(
            event_type="ASSET_CREATED",
            target_id=payload.domain,
            action_details=f"Asset created for {payload.organization_name}.",
            analyst_id=audit_actor(),
        )
        await app.state.bus.publish(
            {
                "type": "asset_created",
                "domain": payload.domain,
                "request_id": getattr(request.state, "request_id", None),
            }
        )
        asset["verification_token"] = token
        asset["verification_record"] = f"{settings.verification_txt_prefix}.{payload.domain}"
        return asset

    @api.get("/assets/{domain}/verification")
    async def get_asset_verification(domain: str):
        try:
            normalized = normalize_domain(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        asset = db.get_asset(normalized)
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        token = db.ensure_verification_token(normalized, secrets.token_hex(24))
        return {
            "domain": normalized,
            "status": asset.get("verification_status", "UNVERIFIED"),
            "verified_at": asset.get("verified_at"),
            "record_name": f"{settings.verification_txt_prefix}.{normalized}",
            "record_type": "TXT",
            "record_value": token,
            "instructions": (
                "Create the TXT record above at your DNS provider, wait for it to "
                "propagate, then POST /api/assets/{domain}/verify."
            ),
        }

    @api.post(
        "/assets/{domain}/verify",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def verify_asset(domain: str):
        try:
            normalized = normalize_domain(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        asset = db.get_asset(normalized)
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        token = db.ensure_verification_token(normalized, secrets.token_hex(24))
        record_name = f"{settings.verification_txt_prefix}.{normalized}"
        try:
            values = await asyncio.to_thread(_lookup_txt_values, record_name, settings)
        except Exception as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Could not resolve {record_name}: {exc}",
            ) from exc
        if not token or token not in values:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Verification TXT record {record_name} does not contain the "
                    "expected token yet."
                ),
            )
        updated = db.set_asset_verification(normalized, "VERIFIED", "dns-txt", _now())
        db.add_audit_log(
            event_type="ASSET_VERIFIED",
            target_id=normalized,
            action_details=f"Ownership verified via TXT record {record_name}.",
            analyst_id=audit_actor(),
        )
        return {"status": "VERIFIED", "asset": updated}

    @api.delete(
        "/assets/{domain}",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def delete_asset(domain: str):
        try:
            normalized = normalize_domain(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not db.delete_asset(normalized):
            raise HTTPException(status_code=404, detail="Asset not found")
        db.add_audit_log(
            event_type="ASSET_DELETED",
            target_id=normalized,
            action_details="Asset and its findings were removed from monitoring.",
            analyst_id=audit_actor(),
        )
        return {"status": "DELETED", "domain": normalized}

    def _authorize_adaptive_scan_profile(payload: ScanRequest) -> str:
        profile = str(payload.policy_profile or payload.scope_preset or "LOCAL_SAFE").upper()
        if profile == "LOCAL_SAFE":
            return profile
        principal = get_current_principal()
        if principal is None or principal.role != ROLE_ADMIN:
            raise HTTPException(
                status_code=403,
                detail="Advanced adaptive profiles require an authenticated admin.",
            )
        if not payload.execution_grant_id:
            raise HTTPException(
                status_code=403,
                detail="Advanced adaptive profiles require an execution grant.",
            )
        try:
            db.validate_adaptive_execution_grant(
                payload.execution_grant_id,
                target=payload.domain,
                policy_profile=profile,
            )
        except ValueError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return profile

    @api.post(
        "/adaptive/execution-grants",
        status_code=201,
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def create_adaptive_execution_grant(payload: AdaptiveExecutionGrantCreate):
        principal = get_current_principal()
        if principal is None or principal.role != ROLE_ADMIN:
            raise HTTPException(status_code=403, detail="Admin authorization required")
        if payload.policy_profile == "LOCAL_SAFE":
            raise HTTPException(
                status_code=422,
                detail="LOCAL_SAFE does not require an execution grant.",
            )
        grant = db.create_adaptive_execution_grant(
            target=payload.domain,
            policy_profile=payload.policy_profile,
            mutation_allowed=payload.mutation_allowed,
            created_by=audit_actor(),
            reason=payload.reason,
            ttl_minutes=payload.ttl_minutes,
        )
        db.add_audit_log(
            event_type="ADAPTIVE_EXECUTION_GRANT_CREATED",
            target_id=grant["id"],
            action_details=(
                f"target={payload.domain}; profile={payload.policy_profile}; "
                f"mutation_allowed={payload.mutation_allowed}; expires_at={grant['expires_at']}"
            ),
            analyst_id=audit_actor(),
        )
        return grant

    @api.get(
        "/adaptive/execution-grants/{grant_id}",
        dependencies=[Depends(require_role(ROLE_ADMIN))],
    )
    async def get_adaptive_execution_grant(grant_id: str):
        grant = db.get_adaptive_execution_grant(grant_id)
        if not grant:
            raise HTTPException(status_code=404, detail="Execution grant not found")
        return grant

    @api.post(
        "/scan",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def scan(payload: ScanRequest, request: Request):
        _enforce_target_policy(payload.domain, settings)
        _enforce_target_authorization(payload.domain, db, settings)
        _authorize_adaptive_scan_profile(payload)
        actor = audit_actor()
        result = await _run_scan_limited(payload, actor, initiated_by=actor)
        await app.state.bus.publish(
            {
                "type": "scan_completed",
                "domain": payload.domain,
                "scan_id": result["scan_id"],
                "aggregate_risk_score": result["aggregate_risk_score"],
                "findings": result["findings_breakdown"]["total"],
                "live_findings": result["data_quality"]["live_findings"],
                "simulated_findings": result["data_quality"]["simulated_findings"],
                "request_id": getattr(request.state, "request_id", None),
            }
        )
        metrics.record_scan("MIXED" if result["data_quality"]["simulated"] else "LIVE")
        return result

    @api.post(
        "/scans",
        status_code=202,
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def submit_scan(payload: ScanRequest, request: Request):
        """Queue a long-running scan instead of holding the HTTP worker."""
        _enforce_target_policy(payload.domain, settings)
        _enforce_target_authorization(payload.domain, db, settings)
        _authorize_adaptive_scan_profile(payload)
        # Enforce queue size using persistent jobs
        queued_count = db.list_scan_jobs(limit=1, offset=0)[1]
        if queued_count >= settings.scan_queue_size:
            # Clean up completed/failed jobs to make room
            with db._write() as conn:
                conn.execute(
                    "DELETE FROM scan_jobs WHERE status IN ('COMPLETED', 'FAILED') "
                    "AND id NOT IN ("
                    "SELECT id FROM scan_jobs WHERE status IN ('COMPLETED', 'FAILED') "
                    "ORDER BY finished_at DESC LIMIT ?"
                    ")",
                    (settings.scan_queue_size,),
                )
            queued_count = db.list_scan_jobs(limit=1, offset=0)[1]
        if queued_count >= settings.scan_queue_size:
            raise HTTPException(
                status_code=503,
                detail="Scan queue is full; retry after existing scans finish.",
                headers={"Retry-After": "30"},
            )
        job_id = f"scan-{uuid.uuid4().hex[:16]}"
        db.create_scan_job(
            job_id=job_id,
            target=payload.domain,
            request_id=getattr(request.state, "request_id", None),
            data_origin="MIXED" if payload.include_simulated else "LIVE",
        )
        asyncio.create_task(_execute_scan_job(job_id, payload, audit_actor()))
        return {"scan_id": job_id, "status": "QUEUED", "domain": payload.domain}

    @api.get("/scans/{job_id}")
    async def get_scan_job(job_id: str):
        job = db.get_scan_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Scan job not found")
        return job

    @api.get("/scans")
    async def list_scan_jobs_endpoint(
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        items, total = db.list_scan_jobs(limit=limit, offset=offset)
        return {"items": items, "total": total}

    @api.get("/adaptive/runs", response_model=AdaptivePage)
    async def list_adaptive_runs_endpoint(
        target: str | None = Query(default=None, max_length=253),
        status: str | None = Query(
            default=None,
            pattern="^(CREATED|RUNNING|COMPLETED|FAILED|SATURATED)$",
        ),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        normalized_target = None
        if target:
            try:
                normalized_target = normalize_domain(target)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        items, total = db.list_adaptive_runs(
            limit=limit,
            offset=offset,
            target=normalized_target,
            status=status,
        )
        return {
            "items": [adaptive_run_payload(item) for item in items],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @api.get("/adaptive/runs/{run_id}", response_model=AdaptiveRunDetail)
    async def get_adaptive_run_endpoint(
        run_id: str = ApiPath(
            min_length=3,
            max_length=120,
            pattern=r"^[A-Za-z0-9_.:-]+$",
        ),
    ):
        run = db.get_adaptive_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Adaptive run not found")
        readback = db.adaptive_readback(run_id)
        material_delta = EvidenceGraphService(db).material_delta_since_prior_run(
            str(run["target"]),
            run_id,
        )
        return {
            "run": adaptive_run_payload(run),
            "counts": readback["counts"],
            "schema_version": readback["schema_version"],
            "integrity_ok": not bool(readback["foreign_key_issues"]),
            "material_delta": material_delta,
        }

    @api.get(
        "/adaptive/runs/{run_id}/observations",
        response_model=AdaptivePage,
    )
    async def list_adaptive_observations_endpoint(
        run_id: str = ApiPath(
            min_length=3,
            max_length=120,
            pattern=r"^[A-Za-z0-9_.:-]+$",
        ),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        if not db.get_adaptive_run(run_id):
            raise HTTPException(status_code=404, detail="Adaptive run not found")
        items, total = db.adaptive_observations_page(
            run_id,
            limit=limit,
            offset=offset,
        )
        return {
            "items": [adaptive_observation_payload(item) for item in items],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @api.get(
        "/adaptive/runs/{run_id}/hypotheses",
        response_model=AdaptivePage,
    )
    async def list_adaptive_hypotheses_endpoint(
        run_id: str = ApiPath(
            min_length=3,
            max_length=120,
            pattern=r"^[A-Za-z0-9_.:-]+$",
        ),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        if not db.get_adaptive_run(run_id):
            raise HTTPException(status_code=404, detail="Adaptive run not found")
        items, total = db.adaptive_hypotheses_page(
            run_id,
            limit=limit,
            offset=offset,
        )
        return {
            "items": [adaptive_hypothesis_payload(item) for item in items],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @api.get(
        "/adaptive/runs/{run_id}/decisions",
        response_model=AdaptivePage,
    )
    async def list_adaptive_decisions_endpoint(
        run_id: str = ApiPath(
            min_length=3,
            max_length=120,
            pattern=r"^[A-Za-z0-9_.:-]+$",
        ),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        if not db.get_adaptive_run(run_id):
            raise HTTPException(status_code=404, detail="Adaptive run not found")
        items, total = db.adaptive_decisions_page(
            run_id,
            limit=limit,
            offset=offset,
        )
        return {
            "items": [adaptive_decision_payload(item) for item in items],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @api.get(
        "/adaptive/entities/{entity_id}",
        response_model=AdaptiveEntityDetail,
    )
    async def get_adaptive_entity_endpoint(
        entity_id: str = ApiPath(
            min_length=3,
            max_length=120,
            pattern=r"^[A-Za-z0-9_.:-]+$",
        ),
    ):
        entity = db.get_adaptive_entity(entity_id)
        if not entity:
            raise HTTPException(status_code=404, detail="Adaptive entity not found")
        relationships = db.adaptive_relationships_for_entity(entity_id)
        return {
            "entity": adaptive_entity_payload(entity),
            "relationships": [
                adaptive_relationship_payload(item) for item in relationships
            ],
            "relationships_total": len(relationships),
        }

    @api.get(
        "/dlq",
        response_model=Paginated,
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def list_dlq(
        limit: int = Query(default=100, ge=1, le=200), offset: int = Query(default=0, ge=0)
    ):
        items, total = db.list_dlq(limit=limit, offset=offset, redact=True)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @api.post(
        "/dlq/{task_id}/retry",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def retry_dlq(task_id: str):
        task = db.get_dlq(task_id, redact=False)
        if not task:
            raise HTTPException(status_code=404, detail="DLQ task not found")
        stored = task.get("payload") or {}
        url = stored.get("url")
        if not url:
            raise HTTPException(status_code=400, detail="DLQ task has no retryable URL")
        body = stored.get("body")
        if not isinstance(body, dict):
            body = {
                "event": "dlq.retry",
                "task_id": task_id,
                "payload": stored,
            }
        headers = stored.get("headers")
        if not isinstance(headers, dict):
            headers = {}
        try:
            result = await asyncio.to_thread(
                safe_webhook_post,
                url,
                body,
                settings,
                headers,
            )
        except Exception as exc:
            db.update_dlq(task_id, "FAILED", str(exc))
            db.add_audit_log(
                event_type="DLQ_RETRY_FAILED",
                target_id=task_id,
                action_details=f"Retry failed: {exc}",
                analyst_id=audit_actor(),
            )
            return JSONResponse(
                status_code=502,
                content={"status": "FAILED", "error": str(exc)},
            )
        if not _delivery_ok(result):
            failure = f"Remote endpoint returned HTTP {result.get('status_code')}"
            db.update_dlq(task_id, "FAILED", failure)
            db.add_audit_log(
                event_type="DLQ_RETRY_FAILED",
                target_id=task_id,
                action_details=failure,
                analyst_id=audit_actor(),
            )
            return JSONResponse(
                status_code=502,
                content={"status": "FAILED", "error": failure, "remote": result},
            )
        db.update_dlq(task_id, "RETRIED")
        db.add_audit_log(
            event_type="DLQ_RETRY_DELIVERED",
            target_id=task_id,
            action_details=f"Retry delivered with HTTP {result.get('status_code')}.",
            analyst_id=audit_actor(),
        )
        return {"status": "RETRIED", **result}

    @api.get(
        "/audit",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def list_audit(
        limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0)
    ):
        items, total = db.list_audit(limit=limit, offset=offset)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @api.get(
        "/audit/verify",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def verify_audit():
        return db.verify_audit_chain()

    @api.get("/export/stix/{domain}")
    async def export_stix(domain: str):
        try:
            normalized = normalize_domain(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        threats, _ = db.list_threats(domain=normalized, limit=200)
        if not threats:
            raise HTTPException(status_code=404, detail="No findings for this domain")
        bundle = STIX21BundleGenerator.generate_bundle(threats, normalized)
        error = validate_bundle(bundle)
        if error:
            raise HTTPException(status_code=500, detail=f"STIX validation failed: {error}")
        return JSONResponse(
            content=bundle,
            headers={
                "Content-Disposition": f'attachment; filename="{normalized}-stix21.json"',
                "Cache-Control": "no-store",
            },
        )

    @api.get("/stream/alerts")
    async def stream_alerts(request: Request):
        last_event_id = await app.state.bus.latest_id("default")

        async def event_stream() -> AsyncIterator[str]:
            nonlocal last_event_id
            yield "event: connected\ndata: {}\n\n"
            idle_ticks = 0
            while True:
                if await request.is_disconnected():
                    break
                events = await app.state.bus.fetch("default", last_event_id)
                if events:
                    idle_ticks = 0
                    for event in events:
                        last_event_id = max(
                            last_event_id, int(event.pop("_event_id", last_event_id))
                        )
                        yield (
                            "event: alert\ndata: " + json.dumps(event, ensure_ascii=False) + "\n\n"
                        )
                    continue
                idle_ticks += 1
                if idle_ticks >= 15:
                    idle_ticks = 0
                    yield ": keepalive\n\n"
                await asyncio.sleep(1.0)

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @api.post(
        "/webhook/test",
        dependencies=[Depends(require_role(ROLE_ADMIN, ROLE_ANALYST))],
    )
    async def test_webhook(payload: WebhookTestRequest):
        body = {
            "event": "breachsignal.test",
            "integration": payload.integration_type,
            "sent_at": _now(),
            "message": "BreachSignal webhook delivery test",
        }
        _, headers = _signed_webhook_headers(settings.webhook_signing_secret, body)
        try:
            result = await asyncio.to_thread(
                safe_webhook_post, payload.url, body, settings, headers
            )
        except Exception as exc:
            dlq_id = db.push_to_dlq(
                "webhook.test",
                {
                    "url": payload.url,
                    "body": body,
                    "headers": headers,
                    "integration": payload.integration_type,
                },
                str(exc),
            )
            db.add_audit_log(
                event_type="WEBHOOK_TEST_FAILED",
                target_id=payload.integration_type,
                action_details=f"Delivery failed: {exc}",
                analyst_id=audit_actor(),
            )
            return {
                "status": "FAILED",
                "delivered": False,
                "error": str(exc),
                "dlq_id": dlq_id,
            }
        if not _delivery_ok(result):
            failure = f"Remote endpoint returned HTTP {result.get('status_code')}"
            dlq_id = db.push_to_dlq(
                "webhook.test",
                {
                    "url": payload.url,
                    "body": body,
                    "headers": headers,
                    "integration": payload.integration_type,
                },
                failure,
            )
            db.add_audit_log(
                event_type="WEBHOOK_TEST_FAILED",
                target_id=payload.integration_type,
                action_details=failure,
                analyst_id=audit_actor(),
            )
            return {
                "status": "FAILED",
                "delivered": False,
                "error": failure,
                "dlq_id": dlq_id,
                "remote": result,
            }
        db.add_audit_log(
            event_type="WEBHOOK_TEST_DELIVERED",
            target_id=payload.integration_type,
            action_details=f"Webhook delivered with HTTP {result['status_code']}.",
            analyst_id=audit_actor(),
        )
        return {
            "status": "DELIVERED",
            "delivered": True,
            **result,
        }

    app.include_router(api)

    # ------------------------------------------------------------------
    # Administration: API keys and tenant inventory
    # ------------------------------------------------------------------
    admin_api = APIRouter(
        prefix="/api/admin",
        dependencies=[
            Depends(auth),
            Depends(rate_limit),
            Depends(require_role(ROLE_ADMIN)),
        ],
    )

    @admin_api.get("/keys")
    async def list_api_keys():
        return {"items": control_db.list_api_keys()}

    @admin_api.post("/keys", status_code=201)
    async def create_api_key(payload: ApiKeyCreate):
        # Single-instance: no tenant selection; all keys belong to the default tenant.
        token = generate_api_key(payload.role)
        ttl_days = payload.expires_in_days or settings.api_key_default_ttl_days
        expires_at = (
            (datetime.now(UTC) + timedelta(days=ttl_days)).isoformat() if ttl_days else None
        )
        record = control_db.create_api_key(
            token, payload.label, payload.role, "default", expires_at=expires_at
        )
        control_db.add_audit_log(
            event_type="API_KEY_CREATED",
            target_id=record["id"],
            action_details=(
                f"Created {payload.role} key '{payload.label}' for the local instance "
                f"with expires_at={expires_at or 'never'}."
            ),
            analyst_id=audit_actor(),
        )
        return {
            **record,
            "api_key": token,
            "note": "Store this key now; it is not shown again.",
        }

    @admin_api.post("/keys/{key_id}/rotate", status_code=201)
    async def rotate_api_key(key_id: str):
        existing = control_db.get_api_key(key_id)
        if not existing or not existing.get("active"):
            raise HTTPException(status_code=404, detail="Active API key not found")
        token = generate_api_key(existing["role"])
        replacement = control_db.create_api_key(
            token,
            existing["label"],
            existing["role"],
            "default",
            expires_at=existing.get("expires_at"),
            rotated_from=key_id,
        )
        control_db.revoke_api_key(key_id)
        control_db.add_audit_log(
            event_type="API_KEY_ROTATED",
            target_id=replacement["id"],
            action_details=f"Rotated key {key_id}; the old key is revoked.",
            analyst_id=audit_actor(),
        )
        return {
            **replacement,
            "api_key": token,
            "rotated_from": key_id,
            "note": "Store this key now; the previous key is revoked.",
        }

    @admin_api.delete("/keys/{key_id}")
    async def revoke_api_key(key_id: str):
        if not control_db.revoke_api_key(key_id):
            raise HTTPException(status_code=404, detail="API key not found")
        control_db.add_audit_log(
            event_type="API_KEY_REVOKED",
            target_id=key_id,
            action_details="API key revoked by an administrator.",
            analyst_id=audit_actor(),
        )
        return {"status": "REVOKED", "id": key_id}

    @admin_api.get("/audit/anchors")
    async def list_audit_anchors(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        items, total = db.list_audit_anchors(limit=limit, offset=offset)
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @admin_api.post("/audit/anchor")
    async def anchor_audit_chain():
        """Anchor the current audit-chain head using the configured provider."""
        try:
            result = await asyncio.to_thread(
                anchor_audit_provider,
                db,
                settings,
                audit_actor(),
            )
        except (ValueError, RuntimeError) as exc:
            head = db.audit_chain_head()
            dlq_id = db.push_to_dlq(
                "audit.anchor",
                {
                    "provider": settings.audit_anchor_provider,
                    "audit_head": head["head"],
                },
                str(exc),
            )
            db.add_audit_log(
                event_type="AUDIT_ANCHOR_FAILED",
                target_id=head["head"],
                action_details=(
                    f"provider={settings.audit_anchor_provider}; "
                    f"error={type(exc).__name__}"
                ),
                analyst_id=audit_actor(),
            )
            return JSONResponse(
                status_code=502,
                content={
                    "status": "ANCHOR_FAILED",
                    "provider": settings.audit_anchor_provider,
                    "error": str(exc),
                    "dlq_id": dlq_id,
                    "audit_head": head["head"],
                },
            )
        return result

    app.include_router(admin_api)

    # ------------------------------------------------------------------
    # Webhook receiver: HMAC signature or API key
    # ------------------------------------------------------------------
    @app.post("/api/webhook/receiver", dependencies=[Depends(rate_limit)])
    async def webhook_receiver(request: Request):
        body = await request.body()
        if settings.webhook_signing_secret:
            signature = request.headers.get("x-breachsignal-signature")
            timestamp = request.headers.get("x-breachsignal-timestamp")
            nonce = request.headers.get("x-breachsignal-nonce")
            if not timestamp or not nonce:
                raise HTTPException(
                    status_code=401,
                    detail=(
                        "Signed webhooks require X-BreachSignal-Timestamp and "
                        "X-BreachSignal-Nonce headers."
                    ),
                )
            try:
                sent_at = int(timestamp)
            except ValueError as exc:
                raise HTTPException(status_code=401, detail="Invalid webhook timestamp") from exc
            if abs(int(time.time()) - sent_at) > settings.webhook_replay_window_seconds:
                raise HTTPException(
                    status_code=401,
                    detail="Webhook timestamp is outside the accepted replay window",
                )
            if not verify_signature(
                settings.webhook_signing_secret,
                body,
                signature,
                timestamp=timestamp,
                nonce=nonce,
            ):
                raise HTTPException(status_code=401, detail="Invalid webhook signature")
            if not db.register_webhook_nonce(nonce, _now(), settings.webhook_replay_window_seconds):
                raise HTTPException(status_code=401, detail="Webhook replay detected")
            set_current_principal(Principal("webhook", "webhook", ROLE_ANALYST, DEFAULT_TENANT))
        elif settings.auth_enabled:
            token = request.headers.get("x-api-key")
            if not token:
                authorization = request.headers.get("authorization", "")
                if authorization.lower().startswith("bearer "):
                    token = authorization[7:].strip()
            principal = lookup_principal(token) if token else None
            if not principal:
                raise HTTPException(
                    status_code=401,
                    detail="Provide a valid API key or configure WEBHOOK_SIGNING_SECRET.",
                )
            set_current_principal(principal)
        else:
            raise HTTPException(
                status_code=401,
                detail="Authentication required",
            )
        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="Body must be valid JSON") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Body must be a JSON object")
        db.add_audit_log(
            event_type="WEBHOOK_RECEIVED",
            target_id=str(payload.get("event", "unknown"))[:120],
            action_details=f"Received {len(body)} bytes from an authenticated sender.",
            analyst_id=audit_actor(),
        )
        return {"status": "ACCEPTED", "received_bytes": len(body)}

    # ------------------------------------------------------------------
    # TAXII 2.1 (read-only, standards-shaped)
    # ------------------------------------------------------------------
    TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
    TAXII_COLLECTION = "breachsignal-threats"

    taxii = APIRouter(
        prefix="/taxii2",
        dependencies=[Depends(auth), Depends(rate_limit)],
    )

    def _taxii_json(payload: dict[str, Any], status_code: int = 200) -> JSONResponse:
        return JSONResponse(
            content=payload,
            status_code=status_code,
            media_type=TAXII_MEDIA_TYPE,
        )

    def _taxii_error(status_code: int, title: str, description: str) -> JSONResponse:
        return _taxii_json(
            {
                "title": title,
                "description": description,
                "http_status": str(status_code),
            },
            status_code,
        )

    def _taxii_collection_or_error(collection_id: str) -> JSONResponse | None:
        if collection_id != TAXII_COLLECTION:
            return _taxii_error(
                404, "Collection not found", f"Unknown collection '{collection_id}'."
            )
        return None

    def _taxii_objects(threats: list[dict[str, Any]]) -> list[dict[str, Any]]:
        bundle = STIX21BundleGenerator.generate_bundle(threats, "BreachSignal")
        return [
            obj
            for obj in bundle["objects"]
            if obj.get("type") not in {"identity", "marking-definition"}
        ]

    def _taxii_page(objects: list[dict[str, Any]], request: Request) -> dict[str, Any]:
        try:
            limit = int(request.query_params.get("limit", "100"))
        except ValueError:
            limit = 100
        limit = max(1, min(limit, 1000))
        try:
            offset = int(request.query_params.get("next", "0") or "0")
        except ValueError:
            offset = 0
        offset = max(0, offset)
        page = objects[offset : offset + limit]
        more = offset + limit < len(objects)
        return {
            "objects": page,
            "more": more,
            "next": str(offset + limit) if more else None,
            "total": len(objects),
            "truncated": False,
        }

    def _taxii_filter(objects: list[dict[str, Any]], request: Request) -> list[dict[str, Any]]:
        match_id = request.query_params.get("match[id]")
        match_type = request.query_params.get("match[type]")
        match_version = request.query_params.get("match[version]")
        added_after = request.query_params.get("added_after")
        filtered = objects
        if match_id:
            filtered = [obj for obj in filtered if obj.get("id") == match_id]
        if match_type:
            filtered = [obj for obj in filtered if obj.get("type") == match_type]
        if match_version:
            filtered = [
                obj
                for obj in filtered
                if obj.get("modified") == match_version or obj.get("created") == match_version
            ]
        if added_after:
            filtered = [obj for obj in filtered if str(obj.get("created", "")) >= added_after]
        return filtered

    @taxii.get("/")
    async def taxii_discovery():
        return _taxii_json(
            {
                "title": "BreachSignal TAXII 2.1 Server",
                "description": "Read-only STIX 2.1 threat intelligence collections.",
                "contact": "security@example.invalid",
                "default": "/taxii2/api1/",
                "api_roots": ["/taxii2/api1/"],
            }
        )

    @taxii.get("/api1/")
    async def taxii_api_root():
        return _taxii_json(
            {
                "title": "BreachSignal Threat Findings API Root",
                "description": "Read-only TAXII 2.1 API root.",
                "versions": [TAXII_MEDIA_TYPE],
                "max_content_length": settings.max_body_bytes,
            }
        )

    @taxii.get("/api1/collections/")
    @taxii.get("/collections/")
    async def taxii_collections():
        return _taxii_json(
            {
                "collections": [
                    {
                        "id": TAXII_COLLECTION,
                        "title": "BreachSignal Threat Findings",
                        "description": (
                            "Findings persisted by the scan pipeline. Demo rows are "
                            "labelled SIMULATED."
                        ),
                        "can_read": True,
                        "can_write": False,
                        "media_types": [TAXII_MEDIA_TYPE],
                    }
                ]
            }
        )

    @taxii.get("/api1/collections/{collection_id}/")
    @taxii.get("/collections/{collection_id}/")
    async def taxii_collection(collection_id: str):
        error = _taxii_collection_or_error(collection_id)
        if error:
            return error
        return _taxii_json(
            {
                "id": TAXII_COLLECTION,
                "title": "BreachSignal Threat Findings",
                "description": (
                    "Findings persisted by the scan pipeline. Demo rows are labelled SIMULATED."
                ),
                "can_read": True,
                "can_write": False,
                "media_types": [TAXII_MEDIA_TYPE],
            }
        )

    @taxii.get("/api1/collections/{collection_id}/objects/")
    @taxii.get("/collections/{collection_id}/objects/")
    async def taxii_objects(
        collection_id: str,
        request: Request,
        domain: str | None = Query(default=None, max_length=253),
    ):
        error = _taxii_collection_or_error(collection_id)
        if error:
            return error
        threats, total = db.list_threats(domain=domain, limit=5000)
        objects = _taxii_filter(_taxii_objects(threats), request)
        page = _taxii_page(objects, request)
        page["truncated"] = total > len(threats)
        page["universe_total"] = total
        if page["truncated"]:
            page["truncation_notice"] = (
                "The collection exceeds the maximum single-request window; "
                "use domain filters or a dedicated export for a complete set."
            )
        return _taxii_json(page)

    @taxii.get("/api1/collections/{collection_id}/objects/{object_id}/")
    @taxii.get("/collections/{collection_id}/objects/{object_id}/")
    async def taxii_object(collection_id: str, object_id: str):
        error = _taxii_collection_or_error(collection_id)
        if error:
            return error
        threats, _ = db.list_threats(limit=5000)
        match = next(
            (obj for obj in _taxii_objects(threats) if obj.get("id") == object_id),
            None,
        )
        if not match:
            return _taxii_error(404, "Object not found", f"Unknown object '{object_id}'.")
        return _taxii_json(match)

    @taxii.get("/api1/collections/{collection_id}/objects/{object_id}/versions/")
    @taxii.get("/collections/{collection_id}/objects/{object_id}/versions/")
    async def taxii_versions(collection_id: str, object_id: str):
        error = _taxii_collection_or_error(collection_id)
        if error:
            return error
        threats, _ = db.list_threats(limit=5000)
        versions = sorted(
            {
                str(obj.get("modified") or obj.get("created"))
                for obj in _taxii_objects(threats)
                if obj.get("id") == object_id
            }
        )
        if not versions:
            return _taxii_error(404, "Object not found", f"Unknown object '{object_id}'.")
        return _taxii_json({"versions": versions})

    @taxii.get("/api1/collections/{collection_id}/manifest/")
    @taxii.get("/collections/{collection_id}/manifest/")
    async def taxii_manifest(collection_id: str, request: Request):
        error = _taxii_collection_or_error(collection_id)
        if error:
            return error
        threats, total = db.list_threats(limit=5000)
        objects = _taxii_filter(_taxii_objects(threats), request)
        manifest = [
            {
                "id": obj["id"],
                "date_added": obj.get("created"),
                "version": obj.get("modified") or obj.get("created"),
                "media_type": TAXII_MEDIA_TYPE,
            }
            for obj in objects
        ]
        page = _taxii_page(manifest, request)
        page["truncated"] = total > len(threats)
        page["universe_total"] = total
        return _taxii_json(page)

    app.include_router(taxii)

    # ------------------------------------------------------------------
    # Backup / Restore (admin only)
    # ------------------------------------------------------------------
    @api.post("/backup", dependencies=[Depends(require_role(ROLE_ADMIN))])
    async def backup_db(
        request: Request,
        backup_dir: str | None = None,
        evidence_dir: str | None = None,
        reports_dir: str | None = None,
    ):
        """Create a consistent backup of the database and local files."""

        bd = backup_dir or str(settings.db_path.parent / "backups")
        result = control_db.backup(
            backup_dir=bd,
            evidence_dir=Path(evidence_dir) if evidence_dir else None,
            reports_dir=Path(reports_dir) if reports_dir else None,
            config_path=settings.db_path.parent / ".env",
        )
        db.add_audit_log(
            event_type="BACKUP_CREATED",
            target_id=result["backup_id"],
            action_details=f"Backup created at {result['backup_dir']}.",
            analyst_id=audit_actor(),
        )
        return result

    @api.post("/backup/verify", dependencies=[Depends(require_role(ROLE_ADMIN))])
    async def verify_backup_endpoint(backup_dir: str):
        """Verify a backup directory's integrity."""
        return control_db.verify_backup(backup_dir)

    @api.post("/backup/restore", dependencies=[Depends(require_role(ROLE_ADMIN))])
    async def restore_backup_endpoint(
        backup_dir: str, target_db: str | None = None
    ):
        """Restore from a verified backup."""
        result = control_db.restore(backup_dir, target_db)
        if result.get("restored"):
            db.add_audit_log(
                event_type="BACKUP_RESTORED",
                target_id=result.get("backup_id", "unknown"),
                action_details=f"Restored from backup to {result.get('target_db')}.",
                analyst_id=audit_actor(),
            )
        return result

    # ------------------------------------------------------------------
    # Metrics
    # ------------------------------------------------------------------
    async def metrics_endpoint():
        stats_payload = db.stats()
        db_metrics = {
            "threats_total": stats_payload["platform_summary"]["total_threats"],
            "assets_total": stats_payload["platform_summary"]["active_assets_count"],
            "stealers_total": stats_payload["platform_summary"]["total_stealer_identities"],
            "iab_total": stats_payload["platform_summary"]["active_iab_corporate_bids"],
            "live_findings": stats_payload["data_quality"]["live_findings"],
            "manual_findings": stats_payload["data_quality"].get("manual_findings", 0),
            "simulated_findings": stats_payload["data_quality"]["simulated_findings"],
            "audit_entries": stats_payload["shock_metrics"]["audit_entries"],
        }
        return PlainTextResponse(metrics.render_prometheus(db_metrics))

    metrics_deps = (
        [Depends(rate_limit)] if settings.metrics_public else [Depends(auth), Depends(rate_limit)]
    )
    app.add_api_route("/metrics", metrics_endpoint, methods=["GET"], dependencies=metrics_deps)

    # ------------------------------------------------------------------
    # Static UI
    # ------------------------------------------------------------------
    frontend_dir = Path(settings.frontend_dir)
    if not frontend_dir.exists():
        raise ConfigError(f"Frontend directory not found: {frontend_dir}")
    app.mount("/static", StaticFiles(directory=frontend_dir), name="static")

    @app.get("/")
    async def index():
        return FileResponse(frontend_dir / "index.html")

    @app.get("/favicon.ico")
    async def favicon():
        return Response(status_code=204)

    return app
