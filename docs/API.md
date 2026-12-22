# API Reference — BreachSignal 1.12.0

Base URL in local development: `http://127.0.0.1:8000`

Interactive OpenAPI UI is available **only outside production** at
`/api/docs`; the raw schema is at `/api/openapi.json`. In production both are
disabled.

## Authentication

Every data-bearing or state-changing route requires one of:

```http
X-API-Key: <your-key>
```

or

```http
Authorization: Bearer <your-key>
```

The key is **never** accepted in a query string. Missing or invalid credentials
return `401`. Demo target policy violations return `403`.

The bundled web UI authenticates with an API key. The administrator session
endpoints are available to API clients; the UI has no login screen yet.

Session requests that change state (`POST`, `PUT`, `PATCH`, `DELETE`) must send
the value of the `breachsignal_csrf` cookie in the `X-CSRF-Token` header, or
they are rejected with `403`. This includes logout. Sessions expire after 24
hours, or after 8 hours without use. Five failed logins from one address within
the window return `429` for every further attempt, correct password included.

### Local administrator and scoped API keys

The deployment has one local administrator account. There is no public
registration and no multi-tenant organization switcher. Additional API keys may
use these roles:

| Role | Read | Write/scan/remediate | Manage keys and audit anchors |
|---|---:|---:|---:|
| `viewer` | Yes | No | No |
| `analyst` | Yes | Yes | No |
| `admin` | Yes | Yes | Yes |

API-key creation does **not** accept caller-selected `tenant_id`. Internal
legacy metadata remains fixed to `default` for schema compatibility. The
plaintext key is returned once and only its hash is stored.

First-run/session endpoints include `GET /api/setup/status`,
`POST /api/setup/admin`, `POST /api/auth/login`, `POST /api/auth/logout`,
and `POST /api/auth/password/change`. In production, `POST /api/setup/admin`
also requires the admin `X-API-Key` header.

### `GET /api/me`

Returns the caller identity and capabilities:

```json
{
  "key_id": "key-...",
  "label": "soc-analyst",
  "role": "analyst",
  "tenant_id": "default",
  "capabilities": {"read": true, "write": true, "admin": false}
}
```

## Common response headers

| Header | Meaning |
|---|---|
| `X-Request-ID` | Correlation ID; also returned in error bodies |
| `Content-Security-Policy` | Strict CSP |
| `X-Frame-Options: DENY` | Anti-framing |
| `X-Content-Type-Options: nosniff` | MIME sniffing protection |
| `Referrer-Policy` | Referrer minimisation |
| `Permissions-Policy` | Disables camera, microphone, geolocation, payment |
| `Strict-Transport-Security` | Production only |

## Errors

```json
{
  "detail": "Invalid request",
  "errors": [{"loc": ["body", "domain"], "msg": "..."}],
  "request_id": "..."
}
```

| Status | Meaning |
|---|---|
| `400` | Malformed operation (for example missing `confirm=true`) |
| `401` | Missing/invalid API key or webhook signature |
| `403` | Demo target policy, insufficient role, or forbidden origin |
| `404` | Object not found |
| `413` | Request body exceeds `MAX_BODY_BYTES` |
| `422` | Validation error |
| `429` | Rate limit exceeded; inspect `Retry-After` |
| `500` | Unhandled server error; use the request ID in logs |
| `502` | Configured outbound delivery or audit anchor failed; inspect `dlq_id` |

## Public routes

### `GET /api/health`

```json
{"status": "ok", "service": "BreachSignal CTI Platform", "version": "1.12.0"}
```

`GET /health` is an equivalent public alias for load balancers and preview
proxies.

### `GET /api/health/ready`

Returns `200` with `{"status":"ready","database":true}` when SQLite is usable,
otherwise `503`.

### `GET /api/config`

Non-sensitive runtime configuration, including `demo_mode`, `auth_required`,
`max_body_bytes`, the demo target allowlist, and
`allow_real_targets_in_demo`. It never returns the API key or signing secret.

## Statistics and findings

### `GET /api/stats`

Returns platform summary, data-quality counts, shock metrics, and real
datastore-derived totals. Requires a key.

### `GET /api/threats`

Query parameters:

| Name | Type | Notes |
|---|---|---|
| `domain` | string | Optional domain filter |
| `severity` | string | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `source` | string | Source label |
| `origin` | `LIVE` / `SIMULATED` / `ALL` | Data provenance |
| `status` | string | Finding status |
| `limit` | int | 1..200, default 50 |
| `offset` | int | >= 0 |

Response:

```json
{
  "items": [
    {
      "id": "threat-...",
      "target_domain": "example.com",
      "severity": "HIGH",
      "risk_score": 72.4,
      "original_risk_score": 72.4,
      "analyst_override": null,
      "data_origin": "SIMULATED",
      "title": "[DEMO] ..."
    }
  ],
  "total": 15,
  "limit": 50,
  "offset": 0
}
```

### `GET /api/threats/{threat_id}`

Returns one finding or `404`.

### `POST /api/threats/{threat_id}/override`

```json
{
  "new_score": 42.5,
  "analyst_id": "SOC_LEAD_ANALYST",
  "reason": "Validated during triage against asset owner confirmation"
}
```

- `new_score`: 1..100
- `reason`: 5..500 characters
- `analyst_id`: 3..64 characters, letters/digits/`_.@-`

The response preserves `original_risk_score`, sets `analyst_override`, and writes
an audit entry.

### `POST /api/threats/{threat_id}/remediate`

Record-only default:

```json
{"confirm": true}
```

This marks the finding remediated in the datastore and returns
`external_action_executed: false`. It does **not** call an EDR, IAM or SOAR
system.

Optional generic SOAR webhook:

```json
{
  "confirm": true,
  "action": "WEBHOOK",
  "target_url": "https://soar.example.test/hooks/breachsignal",
  "dry_run": true
}
```

- `action`: `RECORD_ONLY` (default) or `WEBHOOK`.
- `target_url`: required for `WEBHOOK`; must pass HTTPS, SSRF and
  `WEBHOOK_ALLOWED_HOSTS` checks. If the allowlist is non-empty, the SOAR host
  must be listed.
- `dry_run`: defaults to `true`; when true no network request is made and the
  response is `DRY_RUN`.
- `confirm`: must be `true`.

With `dry_run=false` the event is signed with
`X-BreachSignal-Signature` when `WEBHOOK_SIGNING_SECRET` is set, delivered
without redirects, and the finding is marked remediated only after a successful
delivery. A failed delivery returns `502` with a `dlq_id` and does not change the
finding status.

The payload contains `event`, `tenant_id`, `threat_id`, `target_domain`,
`severity`, `risk_score`, `request_id` and `requested_at`. There is no built-in
EDR isolate-host or IAM password-reset action; implement those in the receiving
SOAR/IdP playbook.

## Scan

### `POST /api/scan`

```json
{
  "domain": "example.com",
  "organization_name": "Example Org",
  "criticality": "HIGH",
  "deep_scan_surface": false,
  "deep_scan_code": true,
  "deep_scan_paste": true,
  "deep_scan_stealers": true,
  "deep_scan_teleint": true,
  "deep_scan_darknet": true,
  "deep_scan_iab": true,
  "hibp_enabled": true,
  "include_simulated": true
}
```

- `domain` must be a public FQDN; IPs and `.local`/`.onion` are rejected.
- In demo mode, only `example.com`, `example.net`, `example.org`, `.example`,
  `.test`, and `.invalid` are accepted unless an operator explicitly enables
  real targets.
- `deep_scan_surface=false` disables live DNS/TLS/HTTP and DNS hygiene.
- `hibp_enabled=true` enables live Have I Been Pwned API v3 domain search (defaults to `true`).
  If `HIBP_API_KEY` is not set, status is reported as `skipped` without failing the overall scan.
  Evidence integrity is strictly enforced: `QUERY_FAILED != NO_BREACHES`, `403 != CLEAN`, `429 != CLEAN`, and `5xx != CLEAN`.
  Only authoritative HTTP 200 (with breach list) or HTTP 404 (`NO_RESULTS`) constitute authoritative evidence.
  MITRE ATT&CK mapping strictly distinguishes email-only exposures (`T1589.002`) from credential exposures (`T1589.001` only when password/hash data classes exist).
- `include_simulated=false` disables every demo layer.
- DNS hygiene (MX/SPF/DMARC/CAA) runs live at layer 1 whenever
  `deep_scan_surface=true`; no API key is required.
- urlscan.io runs live at layer 3 whenever `deep_scan_code` or
  `deep_scan_paste` is true and `URLSCAN_API_KEY` is configured; otherwise it
  is reported as `skipped`.

Response shape (abridged):

```json
{
  "scan_id": "scan-...",
  "target_domain": "example.com",
  "aggregate_risk_score": 86.1,
  "findings_breakdown": {"total": 16, "critical": 2, "high": 5},
  "data_quality": {
    "simulated": true,
    "live_findings": 0,
    "simulated_findings": 16,
    "note": "SIMULATED rows are generated demo data..."
  },
  "layers": [
    {"layer": 1, "name": "Live Surface OSINT", "status": "skipped", "data_origin": "NONE"},
    {"layer": 3, "name": "Code & Paste Recon (simulated)", "status": "simulated", "data_origin": "SIMULATED"}
  ],
  "adaptive_hypotheses": [
    {
      "state": "SUPPORTED",
      "type": "NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW",
      "target": "example.com",
      "entity": "api.example.com",
      "confidence": 0.62,
      "supporting_evidence_count": 1,
      "contradicting_evidence_count": 0,
      "last_update": "..."
    }
  ],
  "planner_decisions": [
    {
      "decision": "SELECTED",
      "action": "DNS_RECHECK",
      "priority": 63.5,
      "rule_id": "CT_NEW_SUBDOMAIN",
      "trigger": "new CT subdomain api.example.com",
      "policy_result": "PASS",
      "status": "SELECTED"
    }
  ],
  "threats": [],
  "stealers": [],
  "iab_listings": []
}
```

`adaptive_hypotheses`, `planner_decisions`, and `adaptive_run` are
additive summaries of the persisted adaptive cycle. Planner selection remains
distinct from collector execution; the `adaptive_run.selected_actions` records
the bounded Phase 5 executions that actually occurred.

## CCI Phase 1 — Reference and Source Registry

Phase 1 adds an authenticated metadata registry. Registration **does not fetch, verify, benchmark, or trust a source**; health and freshness remain `UNKNOWN` unless separately evidenced.

| Route | Role | Purpose |
|---|---|---|
| `GET /api/cci/summary` | authenticated | Source counts by access/health/freshness/policy plus schema version |
| `GET /api/cci/sources` | authenticated | Paginated source registry with bounded enum filters |
| `POST /api/cci/sources` | admin only | Register source metadata and immutable revision 1 |
| `GET /api/cci/sources/{source_id}` | authenticated | Read one persisted source |

`POST /api/cci/sources` uses strict Pydantic contracts (`extra=forbid`), emits `CCI_SOURCE_REGISTERED` to the audit chain, rejects duplicate canonical references with `409`, and blocks `RESTRICTED_PROHIBITED` sources. Canonical references accept HTTPS or a bounded `urn:breachsignal:` form for authorized/user-supplied material; embedded credentials, credential-like query parameters, localhost, non-global IP literals, and URL fragments are rejected.

Source records preserve access class, source type, license/rights identifier, provenance, policy decision, health state, freshness state, last-successful-read metadata, actor, and timestamps.
Creation input does not accept caller-asserted health/freshness or observation timestamps. The server initializes every newly registered source as `UNKNOWN/UNKNOWN` with no observation timestamps; later phases may change those states only from evidence-backed observation. The Phase 1 registry has no delete endpoint; source identity/revision history is retained until a later governed retention policy explicitly supersedes it.

## CCI Phase 2 — Capability Ontology

Phase 2 activates an additive capability taxonomy over the already-closed OVP 17/17 classes. The 17 OVP classes are seeded as immutable roots and cannot be renamed, reopened, deleted, or semantically diluted by CCI.

| Route | Role | Purpose |
|---|---|---|
| `GET /api/cci/capabilities` | authenticated | Paginated taxonomy; optional OVP/parent/root filters |
| `GET /api/cci/capabilities/resolve?label=...` | authenticated | Deterministic canonical/alias resolution |
| `GET /api/cci/capabilities/{capability_id}` | authenticated | Capability detail with aliases |
| `POST /api/cci/capabilities` | admin only | Add a child capability under an existing taxonomy node |
| `POST /api/cci/capabilities/{capability_id}/aliases` | admin only | Add a naming alias without changing behavior semantics |

Every non-root capability records a canonical name, version, behavior scope, parent, and exactly one inherited OVP class. Creation is blocked when the requested OVP class differs from the parent OVP class. Normalized canonical names and aliases are collision-checked globally so similar naming cannot silently merge distinct behaviors.

Alias normalization is lexical only (Unicode normalization, case/punctuation/whitespace folding). It is not semantic inference. A normalized alias may never collide with another capability's canonical identity or alias.

## CCI Phase 3 — Evidence Extraction and Confidence Model

Phase 3 adds structured, bounded evidence intake. The API accepts **data**, never instructions: it performs no autonomous source fetch, browser execution, command execution, or external submission.

| Route | Role | Purpose |
|---|---|---|
| `GET /api/cci/evidence` | authenticated | Safe paginated evidence read model with source/capability/classification/freshness filters |
| `POST /api/cci/evidence` | admin only | Import bounded TEXT/JSON evidence and create/reuse an immutable classified claim |
| `GET /api/cci/evidence/graph` | authenticated | Source → evidence → claim → capability graph plus contradiction/supersession edges |
| `GET /api/cci/evidence/{evidence_id}` | authenticated | Safe evidence detail; raw imported content is never returned |
| `GET /api/cci/claims/{claim_id}` | authenticated | Claim state, confidence/freshness, evidence count and open contradiction count |
| `POST /api/cci/contradictions/{id}/resolve` | admin only | Resolve an open contradiction using CURRENT HIGH/VERY_HIGH evidence on the same capability |

Evidence requests cannot provide confidence or freshness. The server derives them from claim classification, registered source authority, extraction method, and TTL/effective date. `MARKETING_CLAIM` and `DOCUMENTATION_CLAIM` remain below executable-proof strength; `REPRODUCED_BEHAVIOR` requires `AUTHORIZED_OBSERVED_ENV` plus an authorized observation/reproduced fixture method.

Raw content is bounded to 32 KiB, JSON is parsed before persistence, private-key material is rejected, credential-like values are redacted, and only a safe excerpt plus `content_sha256`/provenance hash are persisted. A duplicate content/source/claim identity fails closed. Open contradictions are preserved and cap affected claim confidence; they are never normalized into a clean/parity state.

## Adaptive Intelligence read API

Phase 6 exposes authenticated, read-only views over committed SQLite state:

| Route | Purpose |
|---|---|
| `GET /api/adaptive/runs` | Paginated adaptive runs; optional `target` and `status` filters |
| `GET /api/adaptive/runs/{run_id}` | Run metadata, persisted counts, schema version, FK-integrity status and material delta versus the prior run |
| `GET /api/adaptive/runs/{run_id}/observations` | Paginated normalized observations |
| `GET /api/adaptive/runs/{run_id}/hypotheses` | Paginated persisted hypotheses and evidence counts |
| `GET /api/adaptive/runs/{run_id}/decisions` | Paginated planner decisions, policy result and safe execution state |
| `GET /api/adaptive/entities/{entity_id}` | Canonical entity and evidence-derived relationships |

All routes inherit the existing API-key/session authentication and rate limits.
Adaptive run/entity identifiers are normalized to bounded metric path labels so
Prometheus request metrics do not grow one label value per run or entity.
Viewer keys may read them; no new write/start endpoint is introduced. The
existing protected `POST /api/scan` remains the canonical way to start work,
so target authorization and scan bounds cannot be bypassed through a second
adaptive execution surface.

List endpoints use `limit` (1..200) and `offset` (>=0). Run filtering accepts
the canonical statuses `CREATED`, `RUNNING`, `COMPLETED`, `FAILED`, and
`SATURATED`.

The API intentionally does not expose raw collector blobs. `COLLECTOR_RAW`
observation values are replaced with a redaction marker, and sensitive keys
such as passwords, credentials, API keys, authorization values, cookies,
tokens, secrets, and raw payload snippets are recursively redacted from other
adaptive read models.

## Stealer logs

### `GET /api/stealers`

Query: `domain`, `origin`, `active_only`, `limit` (1..200), `offset`.
Passwords are always masked as `********`; plaintext is never stored or
returned.

### `POST /api/stealers/ingest`

```json
{
  "text": "URL: https://example.com/login\nUSER: alice@example.com\nPASS: example-password\n",
  "source": "Manual SOC upload"
}
```

The parser accepts `URL`/`USER`/`PASS` blocks and `email:password` lines. It
deduplicates, masks passwords, skips invalid records, and applies the demo
target policy. Response:

```json
{
  "status": "INGESTED",
  "accepted": 1,
  "skipped": 0,
  "disallowed_by_demo_policy": 0,
  "records": [{"target_domain": "example.com", "password_masked": "********"}]
}
```

### `POST /api/stealers/{stealer_id}/revoke`

```json
{"confirm": true}
```

Marks the session revoked in the datastore. No identity provider is called.

## Initial access brokers

### `GET /api/iab`

Query: `domain`, `origin`, `limit`, `offset`.

### `POST /api/iab/{listing_id}/contain`

```json
{"confirm": true}
```

Records an analyst containment review and an audit entry. It does not block any
external infrastructure.

## Assets

### `GET /api/assets`

Query: `limit` (1..500), `offset`. Returns an array of assets.

### `POST /api/assets`

```json
{
  "domain": "example.com",
  "organization_name": "Example Org",
  "industry": "Technology",
  "criticality": "HIGH",
  "monitored_keywords": ["example"]
}
```

Domain normalisation strips scheme, path, query, fragment, and a trailing dot.
Duplicate domains update the existing asset while preserving analyst overrides.

### `DELETE /api/assets/{domain}`

Deletes the asset and its monitoring relationship; returns `404` if absent.

## STIX / TAXII

### `GET /api/export/stix/{domain}`

Returns a STIX 2.1 bundle with `Content-Disposition: attachment`. The bundle
contains deterministic UUIDv5 identifiers, a TLP marking, indicators, attack
patterns, and provenance. `404` if no findings exist for the domain.

### TAXII 2.1 (read-only)

| Route | Purpose |
|---|---|
| `GET /taxii2/` | Discovery; advertises `/taxii2/api1/` |
| `GET /taxii2/api1/` | API root and supported media type |
| `GET /taxii2/api1/collections/` | Collection list |
| `GET /taxii2/api1/collections/breachsignal-threats/` | Collection metadata |
| `GET /taxii2/api1/collections/breachsignal-threats/objects/` | STIX objects |
| `GET /taxii2/api1/collections/breachsignal-threats/objects/{id}/` | One object |
| `GET /taxii2/api1/collections/breachsignal-threats/objects/{id}/versions/` | Object versions |
| `GET /taxii2/api1/collections/breachsignal-threats/manifest/` | Object manifest |

Legacy aliases under `/taxii2/collections/...` remain available.

Supported query parameters on object/manifest routes:

- `domain` — filter by target domain;
- `match[id]`, `match[type]`, `match[version]` — STIX match filters;
- `added_after` — timestamp filter;
- `limit` (1..1000) and `next` — pagination; the response includes `more` and
  `next`.

All TAXII routes require the API key. This is a read-only TAXII 2.1-shaped
implementation, not a claim of full conformance or write support.

## Administration

All routes below require the `admin` role.

### `GET /api/admin/keys`

Lists key metadata. Hashes and plaintext keys are never returned.

### `POST /api/admin/keys`

```json
{
  "label": "soc-analyst",
  "role": "analyst",
  "expires_in_days": 90
}
```

Creates a key for the local instance, returns plaintext `api_key` exactly once,
stores only its hash, and writes an audit entry. Caller-selected `tenant_id`
is rejected.

### `DELETE /api/admin/keys/{key_id}`

Revokes the key immediately and writes an audit entry.

### `GET /api/admin/audit/anchors`

Returns stored external anchor receipts with pagination.

### `POST /api/admin/audit/anchor`

Sends the local instance's audit-chain head to `AUDIT_ANCHOR_URL`, signed with
`AUDIT_ANCHOR_SECRET` as `X-BreachSignal-Signature`. The anchor host must also be
present in `WEBHOOK_ALLOWED_HOSTS` when that allowlist is non-empty. A successful
receipt is stored in `audit_anchors`; missing configuration returns `400`, and a
delivery failure returns `502` with a `dlq_id`.

This is **external notarisation**, not WORM storage. The remote service must
provide immutability and retention guarantees.

## Audit and operations

### `GET /api/audit`

Query: `limit` (1..500), `offset`.

### `GET /api/audit/verify`

```json
{"valid": true, "entries": 42, "broken_at": null}
```

If a row is edited or removed, `valid` is `false` and `broken_at` identifies the
first broken record.

### `GET /api/dlq`

Query: `limit`, `offset`. Lists failed webhook, remediation and audit-anchor
deliveries.

### `POST /api/dlq/{task_id}/retry`

Retries a stored webhook delivery through the same SSRF/HMAC controls. Returns
`RETRIED`, `FAILED`, or `404`.

### `GET /metrics`

Prometheus text format. Protected by default; set `METRICS_PUBLIC=true` only if
the endpoint is isolated behind network controls. Metrics include:

- `breachsignal_requests_total`
- `breachsignal_request_duration_seconds_sum`
- `breachsignal_request_duration_seconds_count`
- `breachsignal_rate_limited_total`
- `breachsignal_scans_total`
- datastore gauges such as `breachsignal_threats_total`

## Server-Sent Events

### `GET /api/stream/alerts`

`text/event-stream` with:

- `event: connected` immediately;
- `event: alert` for scan/override/remediation/ingest/asset events;
- `: keepalive` every 15 seconds.

The browser uses a fetch-based stream so it can send the API key header. Events
are persisted in the local SQLite database, so multiple processes on the same
node share them across restarts. This is not a multi-node broker; use
Redis/NATS/Kafka for that topology.

## Webhooks

### `POST /api/webhook/test`

```json
{"url": "https://siem.example.com/hooks/breachsignal", "integration_type": "SIEM"}
```

Delivery is SSRF-guarded, HTTPS-required by default, optionally host-allowlisted,
and no-redirect. Failure returns `delivered: false` and a `dlq_id`.

### `POST /api/webhook/receiver`

Accepts JSON from an authenticated sender. If `WEBHOOK_SIGNING_SECRET` is set,
the request must carry:

```http
X-BreachSignal-Signature: sha256=<hex hmac of raw body>
```

Otherwise a valid API key is required. The receiver writes an audit entry and
returns `{"status":"ACCEPTED","received_bytes":N}`.

## Demo target policy

When `DEMO_MODE=true` and `ALLOW_REAL_TARGETS_IN_DEMO=false`, the following are
allowed:

- exact `example.com`, `example.net`, `example.org`;
- any name under `.example`, `.test`, `.invalid`.

Anything else is rejected with `403` **before** any outbound request. This is a
safety control, not a legal authorisation. Real engagements require written
authorisation and an explicit configuration change.

## Rate limits and body limits

- Default `60` requests/minute per client IP.
- The counter is shared through SQLite across processes on one node, with a
  per-process fallback if SQLite is temporarily unavailable.
- `429` includes `Retry-After`.
- Default maximum JSON body: `1,048,576` bytes; larger bodies return `413`.
- If `TRUST_PROXY_HEADERS=true`, the client IP is read from the first
  `X-Forwarded-For` value. Enable only behind a proxy that sanitises the header.


## Provider APIs — v1.10.0

All provider routes below require normal BreachSignal authentication.

### `GET /api/providers`

Returns provider architecture, selected defaults, per-provider status/origin/capabilities, and aggregate READY/UNAVAILABLE/DISABLED counts. Provider secrets are never returned.

### `POST /api/providers/pwned-passwords/check`

Admin/Analyst. Body:

```json
{"sha1_hash":"40-hex-character-SHA1"}
```

Only a precomputed SHA-1 hash is accepted. The server sends only the first five hexadecimal characters to the Pwned Passwords range endpoint and returns the observed count. Raw passwords are not accepted.

### `POST /api/providers/notifications/test`

Admin only. Sends a bounded test through the configured notification provider. SQLite-backed idempotency prevents duplicate delivery of the same provider/title/message/metadata tuple.

### `GET /api/providers/deliveries`

Admin only. Readback of notification delivery state; no provider tokens or raw secrets are stored.

### `POST /api/admin/audit/anchor`

Uses `AUDIT_ANCHOR_PROVIDER`. The default `local_hashchain` response is explicitly labelled `ANCHORED_LOCAL` and its receipt states `independent_notary=false`. External immudb/Rekor/webhook providers fail closed and are dead-lettered on delivery failure.


## CCI Phase 4 — Capability Mapping and Gap Analysis

Routes: `GET /api/cci/mappings/summary`, `GET /api/cci/mappings`, `POST /api/cci/mappings` (Admin), and `GET /api/cci/mappings/{mapping_id}`.

The request does not accept a verdict, confidence, freshness, benchmark result, or executable action. The server derives verdicts from persisted evidence and dimension states. PARITY requires all material active dimensions EQUIVALENT, CURRENT, >=0.75 and no contradiction. GAP requires verified absence/insufficiency; UNKNOWN/STALE never becomes GAP. SUPERIOR is emitted only when Phase 5 reproduced benchmark evidence satisfies the exact capability-pair/dimension gate plus current strong evidence and no material contradiction; it remains fixture-scoped. Enrichment plans are `ANALYSIS_ONLY` with `execution_authorized=false`.

## CCI Phase 5 — Benchmark Registry and Reproducible Fixtures

Routes: `GET /api/cci/benchmarks/summary`, `GET /api/cci/benchmarks`, `POST /api/cci/benchmarks` (Admin), `GET /api/cci/benchmarks/{benchmark_id}`, `GET /api/cci/benchmarks/runs`, `GET /api/cci/benchmarks/runs/{run_id}`, and `POST /api/cci/benchmarks/{benchmark_id}/runs` (Admin).

Definitions bind immutable fixture ID/version/hash, a capability pair, one comparison dimension, direction, tolerance, expected outcome, and fixture scope. The runner executes only persisted bounded numeric fixtures using arithmetic mean; it never invokes a shell, network target, third-party product, or provider.

Run requests use idempotency keys. Reusing a key returns the same run and does not create reproducibility. A distinct second run with the same semantic result SHA-256 is marked `reproducible=true`. Expectation mismatches persist as `EXPECTATION_MISMATCH`.

`CapabilityMappingCreate.benchmark_run_ids` may unlock `SUPERIOR` only when each material superior dimension has a reproduced `COMPLETED`, expectation-matching `BREACHSIGNAL_SUPERIOR` run for the same capability pair/dimension, while evidence is CURRENT, contradiction-free and confidence >=0.85. The verdict is fixture-scoped, not universal superiority.

## CCI Phase 6 — Comparative Scoring

Routes:

- `GET /api/cci/scores/summary`
- `GET /api/cci/scores?score_state=...`
- `POST /api/cci/scores` — Admin only; accepts only `mapping_id`
- `GET /api/cci/scores/{score_id}`

Callers cannot provide weights, dimension scores, confidence, freshness, blockers, aggregate values, or regression states. `CCI_SCORE_V1` is server-owned and derives each dimension from the persisted mapping plus qualifying Phase 5 benchmark evidence.

Dimension states are fail-honest: UNKNOWN, stale/non-current evidence, open material contradiction, insufficient confidence, or an unqualified `BREACHSIGNAL_SUPERIOR` state produce an unverified dimension with `score=null`. Critical unverified dimensions withhold the aggregate entirely. Non-critical unverified dimensions remain visible through `PARTIAL` and `coverage_ratio`.

Every persisted score has one immutable `cci_snapshots` record. Later scores for a superseding mapping of the same capability pair increment `sequence_no` and compare dimension scores, critical blockers, and coverage to classify `BASELINE/UNCHANGED/IMPROVED/REGRESSED/MIXED/INCOMPARABLE`. These are Phase 6 comparison semantics only; no Phase 7 material-delta scheduling occurs.

## CCI Phase 7 — Freshness and Material Delta

Routes:

- `GET /api/cci/deltas/summary` — authenticated delta/revalidation/saturation counts.
- `GET /api/cci/deltas?material_only=...` — authenticated bounded delta timeline.
- `POST /api/cci/freshness/sources/{source_id}/observe` — Admin only; records a server-timestamped source health/read observation.
- `POST /api/cci/freshness/sweep` — Admin only; local TTL/confidence/delta recalculation. No external source retrieval occurs.

The source observation request accepts only `health_state` plus `successful_read`. Callers cannot submit timestamps, TTL, freshness, confidence, absence, verdicts, materiality or revalidation authorization. `HEALTHY` requires a successful read and `UNAVAILABLE` cannot be a successful read.

The freshness sweep applies the frozen TTL policy, downgrades stale/unavailable evidence conservatively, recomputes affected claim state, compares immutable mappings/snapshots, suppresses duplicate/timestamp-only churn, and records analysis-only revalidation rule IDs. `UNAVAILABLE` is access-failure evidence and never becomes capability absence or a synthetic GAP.



## CCI Phase 8 — Roadmap Candidates

Routes:

- `GET /api/cci/roadmap-candidates/summary` — authenticated counts including the invariant `implementation_authorized_count`.
- `GET /api/cci/roadmap-candidates` — authenticated bounded queue with status/policy filters.
- `GET /api/cci/roadmap-candidates/{candidate_id}` — persisted candidate plus immutable decision history.
- `POST /api/cci/roadmap-candidates/generate` — Admin only; deterministic analysis-only generation from current persisted CCI state.
- `POST /api/cci/roadmap-candidates/{candidate_id}/decision` — Admin only; `APPROVE_ROADMAP|REJECT|DEFER|CLOSE_STALE`.

Callers cannot submit impact, confidence, reproducibility, cost, risk, priority, policy state, evidence IDs, materiality, planner score, or implementation authority. `APPROVE_ROADMAP` records human planning acceptance only; every response keeps `implementation_authorized=false`.
