# Operations Guide — BreachSignal 0.0.1

## 1. Prerequisites

- Python 3.11+ (3.12 recommended)
- SQLite is embedded; no database server is required
- Outbound HTTPS access only if you use the live Surface OSINT, Certificate
  Transparency, GitHub, or webhook integrations
- No Redis, Celery, Elasticsearch, Tor, or Telegram credentials are required

## 2. Installation

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env             # Windows: Copy-Item .env.example .env
```

Generate a key:

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Put it in `.env` as `BREACHSIGNAL_API_KEY=...`. Do not commit `.env`.

## 3. Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `ENVIRONMENT` | `development` | `development`, `staging`, or `production` |
| `DEMO_MODE` | `true` outside production | Enables simulated layers and the demo target policy |
| `SEED_DEMO_DATA` | same as demo mode | Loads three fictional `.example` / `.test` assets |
| `ALLOW_REAL_TARGETS_IN_DEMO` | `false` | **Do not enable without written authorisation** |
| `DEMO_TARGET_ALLOWLIST` | `example.com,example.net,example.org,.example,.test,.invalid` | Reserved target suffixes |
| `BREACHSIGNAL_API_KEY` | generated in development | Bootstrap `admin` key; required in production, minimum 24 chars |
| `REQUIRE_API_KEY` | `true` | Disable only for an isolated local experiment |
| `ALLOWED_ORIGINS` | localhost:8000 | CORS allowlist; no `*` with auth |
| `ALLOWED_HOSTS` | `*` in development | Must be explicit in production |
| `RATE_LIMIT_PER_MINUTE` | `60` | Per-client-IP limit, shared through SQLite on one node |
| `MAX_BODY_BYTES` | `1048576` | JSON body cap |
| `TRUST_PROXY_HEADERS` | `false` | Use `X-Forwarded-For` only behind a sanitising proxy |
| `METRICS_PUBLIC` | `false` | Keep `/metrics` authenticated |
| `BREACHSIGNAL_DB_PATH` | `./breachsignal.db` | SQLite file |
| `AUDIT_LOG_PATH` | `./audit.jsonl` | JSONL hash-chained audit log |
| `SCAN_TIMEOUT_SECONDS` | `20` | Per-collector timeout |
| `OUTBOUND_TIMEOUT_SECONDS` | `6` | Outbound request timeout |
| `WEBHOOK_ALLOWED_HOSTS` | empty | Comma-separated allowlist; set in production |
| `ALLOW_INSECURE_WEBHOOKS` | `false` | Keep false; HTTPS is required |
| `WEBHOOK_SIGNING_SECRET` | empty | Enables HMAC verification on the receiver and signs remediation deliveries |
| `AUDIT_ANCHOR_URL` | empty | External endpoint that receives the audit-chain head; add its host to `WEBHOOK_ALLOWED_HOSTS` if that list is set |
| `AUDIT_ANCHOR_SECRET` | empty | HMAC key for audit-anchor requests; required with the URL |
| `AUDIT_ANCHOR_TIMEOUT_SECONDS` | `10` | Timeout for anchor delivery |
| `GITHUB_TOKEN` | empty | Enables live GitHub code search; otherwise skipped |

`DEMO_TARGET_ALLOWLIST` entries starting with `.` match suffixes; other entries
match the exact domain or a subdomain.

## 4. Running

### Bare metal

```bash
python run_server.py --host 127.0.0.1 --port 8000
```

If no key is configured, the launcher prints a generated development key once.
Set `BREACHSIGNAL_API_KEY` in `.env` to keep it stable.

The bootstrap key is an `admin` key for tenant `default`. Create scoped keys:

```bash
curl -X POST http://127.0.0.1:8000/api/admin/keys \
  -H "X-API-Key: $BREACHSIGNAL_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"label":"soc-analyst","role":"analyst","tenant_id":"default"}'
```

Store the returned plaintext key immediately; it is not shown again. Use
`GET /api/me` to confirm role and tenant, and `DELETE /api/admin/keys/{id}` to
revoke a key.

### Docker Compose

```bash
docker compose build
docker compose up -d
docker compose logs -f api
```

The compose file binds the API to `127.0.0.1:8000` only, runs as UID/GID
`10001`, uses a read-only root filesystem, drops all capabilities, and stores
the database in the `breachsignal-data` volume.

### Reverse proxy

Terminate TLS at a trusted proxy and forward to `127.0.0.1:8000`. Set:

```env
ENVIRONMENT=production
ALLOWED_HOSTS=cti.example.com
ALLOWED_ORIGINS=https://cti.example.com
TRUST_PROXY_HEADERS=true
```

Only set `TRUST_PROXY_HEADERS=true` if the proxy removes client-supplied
`X-Forwarded-For` values. Otherwise clients can spoof their rate-limit identity.

## 5. Health and monitoring

| Endpoint | Use |
|---|---|
| `GET /api/health` (alias `/health`) | Liveness; no key |
| `GET /api/health/ready` | SQLite readiness; no key |
| `GET /metrics` | Prometheus; key required by default |
| `GET /api/audit/verify` | Audit-chain integrity |

Suggested alerts:

- readiness non-200 for more than 2 minutes;
- `breachsignal_rate_limited_total` rising sharply;
- audit verification `valid=false`;
- DLQ count increasing;
- audit-anchor failures or missing recent anchor receipts;
- database file growth or disk usage above 80%;
- webhook and remediation retry failure rate.

## 6. Backups

The application uses SQLite WAL mode, so copying only a `.db` file while the
server is running can miss WAL contents.

There are two database sets:

- the control database (`breachsignal.db` by default): API keys, shared rate
  limits and the default tenant's data;
- tenant databases under `tenants/<tenant>/breachsignal.db`, each with its own
  `audit.jsonl`.

Back up every database and audit log together. Use Python's standard-library
backup API for each database:

```bash
python -c "import sqlite3; s=sqlite3.connect('breachsignal.db'); d=sqlite3.connect('backups/breachsignal.db'); s.backup(d); d.close(); s.close()"
```

Repeat for each `tenants/<tenant>/breachsignal.db`, writing to a matching path
under `backups/`. The `sqlite3` CLI is not required.

### Docker

```bash
docker compose exec api python -c "import sqlite3; s=sqlite3.connect('/data/breachsignal.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d); d.close(); s.close()"
docker compose cp api:/data/backup.db ./backups/breachsignal.db
```

Create `backups/` first and keep it outside the container's read-only root
filesystem. Repeat for each tenant directory.

Also copy every `audit.jsonl`. Store backups encrypted and access-controlled.

### Restore

1. Stop the service.
2. Preserve the current control database, tenant databases and audit logs.
3. Restore each database and its audit log together; they are a pair.
4. Start the service and call `/api/audit/verify` for each tenant key.
5. Run a demo scan against `example.com` with `deep_scan_surface=false`.

### Legacy archive

`legacy/` contains the old prototype database and plain-text log. It is ignored
by Git and Docker, and is not read by the application. Delete it after exporting
anything you need:

```powershell
Remove-Item -Recurse -Force legacy
```

## 7. Schema migrations

Migrations are additive and automatic at startup, driven by
`PRAGMA user_version` (current schema version: 5). Before upgrading:

1. back up the database and audit log;
2. stop the service;
3. deploy the new code;
4. start the service and verify `/api/health/ready`;
5. run `/api/audit/verify` and a demo scan.

There is no downgrade path. Restore the backup to roll back.

## 8. Key rotation

For scoped keys:

1. create a replacement key with the same role and tenant;
2. distribute it to the client and verify `GET /api/me`;
3. revoke the old key with `DELETE /api/admin/keys/{id}`;
4. confirm the old key fails with `401`.

For the bootstrap `BREACHSIGNAL_API_KEY`:

1. generate a new random key and update the secret store and `.env`;
2. restart all workers;
3. verify the new bootstrap key works and the old one fails;
4. revoke any API-created keys that are no longer needed.

The bootstrap key is synced as an `admin` key for tenant `default`; do not
distribute it to analysts. Scoped keys can be rotated without restarting the
service.

## 9. Data retention

- Delete assets you no longer monitor via `DELETE /api/assets/{domain}`.
- Stealer records are masked; do not upload real credentials unless your legal
  and privacy review permits it.
- Back up audit logs according to your retention policy.
- Remove `legacy/` after migration.
- For strict deletion requirements, delete rows and compact the SQLite file
  during a maintenance window; the audit chain will still show that a deletion
  event occurred.

## 10. Incident response

If you suspect compromise:

1. Revoke/rotate the API key and `WEBHOOK_SIGNING_SECRET`.
2. Remove the service from the network or restrict it at the proxy.
3. Preserve the database, WAL/SHM files, `audit.jsonl`, container logs, and
   proxy logs.
4. Run `/api/audit/verify` and record the result.
5. Check for unexpected assets, scans, webhook destinations, or DLQ entries.
6. Rebuild the container from a trusted image and restore from a known-good
   backup.
7. If secrets were exposed, rotate every dependent credential.

Do not "clean" the audit log before preserving evidence.

## 11. Scaling and high availability

The current design is single-node:

- SQLite databases with WAL; one writer at a time per database;
- rate limiting and SSE events are shared through SQLite between processes on
  the same node;
- scan work runs inside the request;
- tenant isolation is a separate SQLite database per tenant.

For higher volume, the recommended path is:

1. move persistence to PostgreSQL with a managed HA configuration;
2. move collection to a queue/worker tier;
3. move rate limiting and SSE fan-out to Redis/NATS/Kafka or a gateway;
4. put the API behind a load balancer with shared auth;
5. keep the audit chain, but anchor it in WORM storage.

None of these are included in 0.0.1. See
[SCALE_AND_TRUST.md](SCALE_AND_TRUST.md) for the full gap matrix.

## 12. Adoption from demo to production

Use [REMEDIATION_MAP.md](REMEDIATION_MAP.md) as the gate checklist. At minimum:

- [ ] all 51 tests pass;
- [ ] the Playwright browser smoke test passes;
- [ ] demo mode is off;
- [ ] only authorised domains are configured;
- [ ] a real secret manager holds the bootstrap admin key;
- [ ] scoped analyst/viewer keys exist and the admin key is not shared;
- [ ] TLS, host allowlist, and origin allowlist are correct;
- [ ] webhooks have a host allowlist and HMAC secret;
- [ ] audit anchoring and its immutable remote store are configured if required;
- [ ] backups of the control and tenant databases and audit logs are working;
- [ ] an owner is assigned for alerts and incident response;
- [ ] legal/privacy review is complete;
- [ ] the team understands which layers are simulated.

## 13. Troubleshooting

| Symptom | Check |
|---|---|
| `401` | Header name/value; query-string keys are intentionally ignored |
| `403` on scan | Demo target policy; use a reserved domain or authorised config |
| `429` | `RATE_LIMIT_PER_MINUTE`; `Retry-After` |
| `413` | `MAX_BODY_BYTES`; reduce payload |
| `database is locked` persists | Disk health, long transactions, WAL files, one writer |
| Live scan returns 0 live findings | Outbound network, DNS, `deep_scan_surface`, `SCAN_TIMEOUT_SECONDS` |
| GitHub layer skipped | `GITHUB_TOKEN` not set |
| Webhook failed | HTTPS requirement, `WEBHOOK_ALLOWED_HOSTS`, destination TLS, DLQ |
| Audit invalid | Database/audit log edited or mismatched; restore a consistent pair |
| UI shows no data | Enter the API key; check `/api/health` and browser console |
