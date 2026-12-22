"""First-run setup, session login/logout and password change."""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from backend.auth import (
    CSRF_COOKIE,
    LOGIN_WINDOW_SECONDS,
    MAX_FAILED_LOGINS,
    ROLE_ADMIN,
    SESSION_ABSOLUTE_SECONDS,
    SESSION_COOKIE,
    Principal,
    audit_actor,
    csrf_cookie_settings,
    generate_csrf_token,
    hash_password,
    session_cookie_settings,
    validate_csrf_token,
    verify_password,
)
from backend.config import Settings
from backend.database import Database
from backend.security import client_ip

MIN_PASSWORD_LENGTH = 8

# Verified for unknown usernames so that response time does not reveal them.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _clear_session_cookies() -> JSONResponse:
    response = JSONResponse(content={"status": "OK"})
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    return response


def build_session_router(
    db: Database,
    settings: Settings,
    *,
    auth: Callable[..., Any],
    rate_limit: Callable[..., Any],
    lookup_key: Callable[[str], Principal | None],
) -> APIRouter:
    router = APIRouter(prefix="/api", dependencies=[Depends(rate_limit)])

    @router.post("/setup/admin", status_code=201)
    async def create_admin(payload: dict[str, Any], request: Request):
        if db.admin_user_exists():
            raise HTTPException(
                status_code=403,
                detail="Setup already completed; administrator account exists.",
            )
        # A production instance may be reachable before its owner finishes
        # setup, so "first caller wins" is not acceptable there.
        if settings.is_production and settings.auth_enabled:
            principal = lookup_key(request.headers.get("x-api-key", ""))
            if principal is None or principal.role != ROLE_ADMIN:
                raise HTTPException(
                    status_code=401,
                    detail="Production setup requires the admin X-API-Key header.",
                )
        username = str(payload.get("username", "")).strip()
        password = str(payload.get("password", ""))
        if len(username) < 3:
            raise HTTPException(status_code=422, detail="Username must be at least 3 characters")
        if len(password) < MIN_PASSWORD_LENGTH:
            raise HTTPException(status_code=422, detail="Password must be at least 8 characters")
        if db.create_admin_user(username, hash_password(password)) is None:
            raise HTTPException(status_code=409, detail="Administrator already exists")
        db.add_audit_log(
            event_type="ADMIN_CREATED",
            target_id=username,
            action_details="First-run administrator account created.",
            analyst_id="system",
        )
        return {"status": "CREATED", "username": username}

    @router.get("/setup/status")
    async def setup_status():
        return {"setup_required": not db.admin_user_exists()}

    @router.post("/auth/login")
    async def login(payload: dict[str, Any], request: Request):
        username = str(payload.get("username", "")).strip()
        password = str(payload.get("password", ""))
        ip = client_ip(request, settings)

        # Checked before the password: a locked-out source learns nothing,
        # not even whether its latest guess was correct.
        if db.failed_login_count(ip, LOGIN_WINDOW_SECONDS) >= MAX_FAILED_LOGINS:
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts. Try again later.",
                headers={"Retry-After": str(LOGIN_WINDOW_SECONDS)},
            )

        user = db.get_admin_user(username)
        stored_hash = str(user["password_hash"]) if user else _DUMMY_HASH
        if not verify_password(password, stored_hash) or not user:
            db.record_login_attempt(username, ip, False)
            raise HTTPException(status_code=401, detail="Invalid credentials")

        db.record_login_attempt(username, ip, True)
        expires_at = (
            datetime.now(UTC) + timedelta(seconds=SESSION_ABSOLUTE_SECONDS)
        ).isoformat()
        session_token = secrets.token_urlsafe(32)
        db.create_session(
            user_id=str(user["id"]),
            token_hash=_token_hash(session_token),
            expires_at=expires_at,
        )
        response = JSONResponse(
            content={"status": "OK", "username": username, "expires_at": expires_at}
        )
        response.set_cookie(SESSION_COOKIE, session_token, **session_cookie_settings(settings))
        response.set_cookie(CSRF_COOKIE, generate_csrf_token(), **csrf_cookie_settings(settings))
        return response

    @router.post("/auth/logout")
    async def logout(request: Request):
        session_token = request.cookies.get(SESSION_COOKIE)
        if session_token and db.get_session(_token_hash(session_token)):
            validate_csrf_token(request)
            db.revoke_session(_token_hash(session_token))
        return _clear_session_cookies()

    @router.post("/auth/password/change", dependencies=[Depends(auth)])
    async def change_password(payload: dict[str, Any], request: Request):
        principal: Principal = request.state.principal
        if principal.auth_type != "session":
            raise HTTPException(status_code=401, detail="Session authentication required")
        old_password = str(payload.get("old_password", ""))
        new_password = str(payload.get("new_password", ""))
        if len(new_password) < MIN_PASSWORD_LENGTH:
            raise HTTPException(status_code=422, detail="Password must be at least 8 characters")
        user = db.get_admin_user(principal.label)
        if not user or not verify_password(old_password, str(user["password_hash"])):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        db.set_admin_password(str(user["id"]), hash_password(new_password))
        db.revoke_all_sessions(str(user["id"]))
        db.add_audit_log(
            event_type="PASSWORD_CHANGED",
            target_id=str(user["id"]),
            action_details="Administrator password changed.",
            analyst_id=audit_actor(),
        )
        return _clear_session_cookies()

    return router
