# Architecture — BreachSignal 0.0.1

## Design goals

1. **Honest evidence.** Every row states whether it is `LIVE` or `SIMULATED`.
2. **Auditable scoring.** No hard-coded score in the API layer; the risk engine
   computes from source, severity, asset criticality, privilege, session state,
   and evidence age.
3. **Small trusted surface.** One node, SQLite databases, standard-library
   outbound HTTP, no hidden crawler infrastructure.
4. **Safe by default.** Hashed API keys with roles, tenant isolation, demo
   target allowlist, SSRF guard, strict CSP, body limits, and explicit CORS.
5. **Runnable without a data platform.** No Redis, Celery, Elasticsearch, Tor,
   `httpx`, or `pytest` required.

## Runtime topology

```text
Browser (Arabic UI)
   |  sessionStorage API key
   |  fetch + SSE
   v
FastAPI / Starlette  (one node, optionally several worker processes)
   |-- middleware: CORS, TrustedHost, security headers, body limit, request ID
   |-- public routes: /api/health, /api/config
   |-- protected routes: /api/*, /taxii2/*, /metrics (default)
   |-- admin routes: /api/admin/* (admin role)
   |-- auth: X-API-Key/Bearer -> principal (role, tenant)
   |-- SSE: polls the tenant event table
   |-- static frontend
   |
   +--> Control database (SQLite/WAL)
   |      +--> hashed API keys
   |      +--> shared rate-limit counters
   |
   +--> Tenant database per tenant (SQLite/WAL)
   |      +--> assets, threats, stealers, IAB, DLQ
   |      +--> audit hash chain + external anchor receipts
   |      +--> SSE event log
   |
   +--> Scan service
   |      +--> collector registry (parallel, per-collector timeout)
   |      +--> risk scorer + NLP extractor
   |
   +--> outbound HTTP/TLS (stdlib, SSRF-guarded, pinned IP)
```

There is no separate worker tier. A scan runs inside the request and is bounded
by `SCAN_TIMEOUT_SECONDS`; collectors that exceed the timeout are marked failed
or skipped. This is a deliberate trade-off for a single-node deployment. If
scan volume grows, move collection to a queue and keep the API read path
unchanged.

The SQLite rate-limit and event tables are shared by worker processes on the
same node. They are **not** a distributed limiter or broker. Horizontal scaling
requires PostgreSQL plus Redis/NATS/Kafka or an API gateway; see
[SCALE_AND_TRUST.md](SCALE_AND_TRUST.md).

## Request lifecycle

1. `RequestContextMiddleware` assigns a request ID and records timing.
2. `BodySizeLimitMiddleware` rejects oversized bodies with `413`; it drains a
   bounded amount first so normal clients receive the response instead of a TCP
   reset.
3. `SecurityHeadersMiddleware` adds CSP, anti-framing, and related headers.
4. `TrustedHostMiddleware` rejects unknown `Host` values in production.
5. `CORSMiddleware` allows only configured origins.
6. Rate limiting runs per route dependency using the client IP and a shared
   SQLite counter.
7. API-key authentication resolves the principal from a hashed key, then sets
   the request tenant.
8. `require_role` checks `admin`/`analyst`/`viewer` permissions for write and
   admin routes.
9. Pydantic validates and normalises the payload.
10. The route calls the current tenant's database through `TenantProxy`.
11. The response is serialised; unhandled errors return a generic message plus
    request ID, with the exception logged server-side.

## Backend modules

| Module | Responsibility |
|---|---|
| `backend/config.py` | Environment/.env loading, validation, production guards, demo allowlist, anchor settings |
| `backend/logging_config.py` | JSON structured logging |
| `backend/auth.py` | Principal, roles, tenant validation, key generation, `require_role` |
| `backend/tenancy.py` | Tenant registry, per-tenant database creation, request-scoped proxy |
| `backend/security.py` | SSRF guard, pinned HTTP/TLS, webhook HMAC, body limit, headers, request context, rate-limit fallback |
| `backend/models.py` | Pydantic models, domain validation, enums, pagination, remediation action |
| `backend/database.py` | SQLite schema v6, WAL, retries, migrations, audit chain, API keys, events, rate limits, anchors, DLQ, stats |
| `backend/metrics.py` | Bounded-label Prometheus counters |
| `backend/collectors/base.py` | `CollectorOutcome`, stable IDs, finding builder |
| `backend/collectors/registry.py` | Parallel layer orchestration, timeouts, skip manifest, demo gating |
| `backend/collectors/surface_osint.py` | Live DNS/TLS/HTTP surface probe |
| `backend/collectors/dns_hygiene.py` | Live DNS-over-HTTPS MX/SPF/DMARC/CAA hygiene |
| `backend/collectors/cert_transparency.py` | Live crt.sh query |
| `backend/collectors/github_live.py` | Optional GitHub code search |
| `backend/collectors/urlscan.py` | Optional live urlscan.io passive scan |
| `backend/collectors/demo.py` | Deterministic simulated code/paste, stealer, TELEINT, Tor, IAB |
| `backend/collectors/stealer_ingest.py` | Manual log parser with password masking |
| `backend/engine/risk_scorer.py` | Bounded explainable score and aggregation |
| `backend/engine/nlp_extractor.py` | Bounded entity extraction |
| `backend/engine/stix_generator.py` | Deterministic STIX 2.1 bundle and validation |
| `backend/services/scan_service.py` | End-to-end scan pipeline |
| `backend/main.py` | App factory, routes, RBAC/admin APIs, SSE, TAXII, audit anchor, metrics |
| `backend/asgi.py` | Module-level app for uvicorn/Docker |
| `backend/seed.py` | Fictional `.example` / `.test` demo seed |

## Data model

SQLite tables (schema version 6):

- `assets` — monitored domains, organisation metadata, criticality, keywords.
- `threats` — findings with source, severity, confidence, risk score,
  `original_risk_score`, `analyst_override`, `data_origin`, evidence snippet,
  and MITRE technique.
- `stealers` — masked credential records; plaintext passwords are never stored.
- `iab_listings` — initial-access-broker demo records.
- `dlq_tasks` — failed webhook and anchor deliveries for retry.
- `audit_logs` — append-only logical records with `prev_hash` and `entry_hash`.
- `audit_anchors` — external anchor receipts for the audit-chain head.
- `api_keys` — SHA-256 key hashes, label, role, tenant, active flag, last use.
- `rate_limit_hits` — shared per-client counters for same-node workers.
- `events` — tenant-scoped SSE event log with bounded retention.

The control database holds `api_keys` and `rate_limit_hits`. Tenant databases
hold the data tables, audit chain, anchors, DLQ and events. The default tenant
uses the configured control database path; other tenants live under
`<db parent>/tenants/<tenant>/`.

Operational settings:

- `PRAGMA journal_mode=WAL`
- `PRAGMA foreign_keys=ON`
- `PRAGMA busy_timeout`
- `BEGIN IMMEDIATE` for write transactions
- bounded retry on `database is locked`
- additive migrations driven by `PRAGMA user_version`

## Scan pipeline

```text
ScanRequest
  -> validate FQDN
  -> enforce demo target policy (HTTP 403 before network)
  -> run collectors in parallel (bounded timeout)
       layer 1 Surface OSINT            LIVE
       layer 1 DNS hygiene (MX/SPF/DMARC/CAA) LIVE
       layer 2 Certificate Transparency LIVE
       layer 3 GitHub code search       LIVE only with token
       layer 3 urlscan.io               LIVE only with URLSCAN_API_KEY
       layer 3 Code & Paste             SIMULATED
       layer 4 Stealer Log              SIMULATED
       layer 5 TELEINT                  SIMULATED
       layer 6 Darknet                  SIMULATED
       layer 7 IAB                      SIMULATED
  -> normalise findings
  -> score every finding
  -> enrich with NLP entities
  -> persist asset, threats, stealers, IAB
  -> recompute asset stats
  -> audit scan event
  -> return data-quality summary + layers + findings
```

`include_simulated=false` removes all simulated layers and yields zero findings
unless a live collector produced evidence. Live collectors can be disabled
individually with `deep_scan_*` flags.

## Risk scoring

The score is bounded to `[5, 100]` and is a function of:

- severity base (`LOW`..`CRITICAL`);
- source reliability weight (stealer/IAB higher than surface OSINT);
- confidence;
- asset criticality;
- privilege level;
- active session presence;
- evidence age decay.

`ThreatRiskScorer.explain()` returns the components and formula version. An
analyst override stores both the new score and the original score; the UI and
API expose both. The scan pipeline never accepts a pre-computed score from a
collector.

## STIX 2.1 and TAXII

- IDs are UUIDv5 over stable evidence fields, so repeated exports are
  idempotent.
- Bundles include an identity, TLP marking, indicators, attack patterns, and
  relationships.
- `validate_bundle()` checks the STIX version and required object fields.
- TAXII endpoints are read-only and 2.1-shaped: discovery, API root,
  collections, collection metadata, objects, single object, versions, manifest,
  pagination and match filters. Legacy `/taxii2/collections/...` aliases remain.
  This is a practical subset, not a claim of full TAXII conformance or write
  support.

## Audit chain

Each audit record contains a hash over its canonical JSON payload plus the
previous record's hash. Verification walks the table in order and reports the
first broken entry. The chain detects edits made through SQLite.

`POST /api/admin/audit/anchor` can send the current tenant chain head to an
external endpoint with an HMAC-SHA256 signature. Successful receipts are stored
in `audit_anchors`; failures go to the DLQ. This is external notarisation, not a
WORM store. For strong non-repudiation, send anchors to an immutable store such
as S3 Object Lock, an append-only SIEM, or a trusted timestamping authority.

## Demo and live separation

`data_origin` is set at collection time:

- `LIVE` — evidence obtained from a real outbound request.
- `SIMULATED` — deterministic demo generation, never a real observation.

The API returns `data_quality` with live/simulated counts. The UI shows a demo
banner and labels simulated rows. In production, demo mode is rejected at
startup, and simulated layers are disabled.

## Failure handling

- Collector failure: recorded in the layer result; the scan continues.
- Collector timeout: `asyncio.wait_for` marks the layer timed out.
- Webhook/remediation failure: stored in `dlq_tasks`, retryable via API.
- Audit-anchor failure: stored in `dlq_tasks` and reported with `502`.
- Database lock: retried with backoff; if exhausted, the request fails cleanly.
- Invalid input: `422` with field errors and request ID.
- Unhandled error: generic `500`, request ID, server-side traceback.

## Deliberate non-goals

- Real Tor/Telegram/stealer-market/IAB crawling.
- Vendor-specific EDR/IAM enforcement; only a generic signed SOAR webhook is
  provided.
- OIDC/SAML/MFA inside the application; API-key RBAC is the built-in model.
- Horizontal scaling or automatic failover of SQLite.
- WORM audit storage; the anchor endpoint is external notarisation only.
- Full TAXII conformance or TAXII write/status.
- Replacing a commercial CTI feed.

These are documented rather than simulated as if they existed. See
[SCALE_AND_TRUST.md](SCALE_AND_TRUST.md) for the external decisions.
