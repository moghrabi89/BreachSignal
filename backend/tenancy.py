"""
Database-per-tenant isolation for SQLite deployments.

The control database keeps API keys and shared rate-limit/event tables. Tenant
data (assets, threats, stealers, IAB, audit, DLQ) lives in a separate SQLite
file per tenant, which gives strong isolation without cross-tenant WHERE
clauses. This is single-node isolation, not a substitute for PostgreSQL HA.
"""
from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Dict

from backend.auth import DEFAULT_TENANT, current_tenant
from backend.database import Database

_TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")


class TenantRegistry:
    def __init__(self, default_db: Database, data_root: Path):
        self.default_db = default_db
        self.data_root = Path(data_root)
        self._lock = threading.Lock()
        self._databases: Dict[str, Database] = {DEFAULT_TENANT: default_db}

    def get(self, tenant_id: str) -> Database:
        tenant = (tenant_id or DEFAULT_TENANT).strip().lower()
        if not _TENANT_RE.fullmatch(tenant):
            raise ValueError("Invalid tenant identifier")
        if tenant == DEFAULT_TENANT:
            return self.default_db
        with self._lock:
            existing = self._databases.get(tenant)
            if existing is not None:
                return existing
            tenant_dir = self.data_root / "tenants" / tenant
            tenant_dir.mkdir(parents=True, exist_ok=True)
            database = Database(
                tenant_dir / "breachsignal.db",
                tenant_dir / "audit.jsonl",
            )
            database.init()
            self._databases[tenant] = database
            return database

    def known_tenants(self) -> list[str]:
        with self._lock:
            return sorted(self._databases)


class TenantProxy:
    """Routes keep using ``db``; this proxy resolves the current tenant."""

    def __init__(self, registry: TenantRegistry):
        self._registry = registry

    def _database(self) -> Database:
        return self._registry.get(current_tenant())

    def __getattr__(self, name: str):
        return getattr(self._database(), name)
