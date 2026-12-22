# Operations Guide — BreachSignal 1.12.0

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

| Variable                       | Default                                                       | Purpose                                                                                                           |
| ------------------------------ | ------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `ENVIRONMENT`                  | `development`                                                 | `development`, `staging`, or `production`                                                                         |
| `DEMO_MODE`                    | `false`                                                       | Enables simulated layers and the demo target policy                                                               |
| `SEED_DEMO_DATA`               | `false`                                                       | Loads three fictional `.example` / `.test` assets                                                                 |
| `ALLOW_REAL_TARGETS_IN_DEMO`   | `false`                                                       | **Do not enable without written authorisation**                                                                   |
| `DEMO_TARGET_ALLOWLIST`        | `example.com,example.net,example.org,.example,.test,.invalid` | Reserved target suffixes                                                                                          |
| `BREACHSIGNAL_API_KEY`         | generated in development                                      | Bootstrap `admin` key; required in production, minimum 24 chars                                                   |
| `REQUIRE_API_KEY`              | `true`                                                        | Disable only for an isolated local experiment                                                                     |
| `ALLOWED_ORIGINS`              | localhost:8000                                                | CORS allowlist; no `*` with auth                                                                                  |
| `ALLOWED_HOSTS`                | `*` in development                                            | Must be explicit in production                                                                                    |
| `RATE_LIMIT_PER_MINUTE`        | `60`                                                          | Per-client-IP limit, shared through SQLite on one node                                                            |
| `MAX_BODY_BYTES`               | `1048576`                                                     | JSON body cap                                                                                                     |
| `TRUST_PROXY_HEADERS`          | `false`                                                       | Use `X-Forwarded-For` only behind a sanitising proxy                                                              |
| `METRICS_PUBLIC`               | `false`                                                       | Keep `/metrics` authenticated                                                                                     |
| `BREACHSIGNAL_DB_PATH`         | `./breachsignal.db`                                           | SQLite file                                                                                                       |
| `AUDIT_LOG_PATH`               | `./audit.jsonl`                                               | JSONL hash-chained audit log                                                                                      |
| `SCAN_TIMEOUT_SECONDS`         | `20`                                                          | Per-collector timeout                                                                                             |
| `OUTBOUND_TIMEOUT_SECONDS`     | `6`                                                           | Outbound request timeout                                                                                          |
| `WEBHOOK_ALLOWED_HOSTS`        | empty                                                         | Comma-separated allowlist; set in production                                                                      |
| `ALLOW_INSECURE_WEBHOOKS`      | `false`                                                       | Keep false; HTTPS is required                                                                                     |
| `WEBHOOK_SIGNING_SECRET`       | empty                                                         | Enables HMAC verification on the receiver and signs remediation deliveries                                        |
| `AUDIT_ANCHOR_URL`             | empty                                                         | External endpoint that receives the audit-chain head; add its host to `WEBHOOK_ALLOWED_HOSTS` if that list is set |
| `AUDIT_ANCHOR_SECRET`          | empty                                                         | HMAC key for audit-anchor requests; required with the URL                                                         |
| `AUDIT_ANCHOR_TIMEOUT_SECONDS` | `10`                                                          | Timeout for anchor delivery                                                                                       |
| `GITHUB_TOKEN`                 | empty                                                         | Enables live GitHub code search; otherwise skipped                                                                |
| `HIBP_API_KEY`                 | empty                                                         | Enables live Have I Been Pwned API v3 domain search; otherwise skipped                                            |

`DEMO_TARGET_ALLOWLIST` entries starting with `.` match suffixes; other entries
match the exact domain or a subdomain.

## 4. Running

### Bare metal

```bash
python run_server.py --host 127.0.0.1 --port 8000
```

If no key is configured, the launcher prints a generated development key once.
Set `BREACHSIGNAL_API_KEY` in `.env` to keep it stable.

In production, first-run administrator setup (`POST /api/setup/admin`) requires
the admin `X-API-Key` header. Backup, verify and restore paths are limited to the
directory that holds the database.

After first-run local admin setup, create scoped programmatic keys when needed:

```bash
curl -X POST http://127.0.0.1:8000/api/admin/keys \
  -H "X-API-Key: $BREACHSIGNAL_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"label":"soc-analyst","role":"analyst"}'
```

Store the returned plaintext key immediately; it is not shown again. Use `GET /api/me` to confirm role and identity, and `DELETE /api/admin/keys/{id}` to revoke a key.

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

| Endpoint                            | Use                                 |
| ----------------------------------- | ----------------------------------- |
| `GET /api/health` (alias `/health`) | Liveness; no key                    |
| `GET /api/health/ready`             | SQLite readiness; no key            |
| `GET /metrics`                      | Prometheus; key required by default |
| `GET /api/audit/verify`             | Audit-chain integrity               |

Suggested alerts:

- readiness non-200 for more than 2 minutes;
- `breachsignal_rate_limited_total` rising sharply;
- audit verification `valid=false`;
- DLQ count increasing;
- audit-anchor failures or missing recent anchor receipts;
- database file growth or disk usage above 80%;
- webhook and remediation retry failure rate.

## 6. Backups

BreachSignal 1.0.1 provides application-level backup, verification and restore
using SQLite's online backup API plus a SHA-256 manifest.

- `POST /api/backup` creates a consistent local snapshot.
- `POST /api/backup/verify` verifies hashes and SQLite integrity.
- `POST /api/backup/restore` restores only a verified backup.

Keep backups outside the container's read-only root filesystem and protect them
with host/volume encryption. Periodically perform a real restore test.

### Legacy archive

`legacy/` contains the old prototype database and plain-text log. It is ignored
by Git and Docker, and is not read by the application. Delete it after exporting
anything you need:

```powershell
Remove-Item -Recurse -Force legacy
```

## 7. Schema migrations

Migrations are additive and automatic at startup, driven by
`PRAGMA user_version` (current schema version: 18). Before upgrading:

1. back up the database and audit log;
2. stop the service;
3. deploy the new code;
4. start the service and verify `/api/health/ready`;
5. run `/api/audit/verify` and a demo scan.

There is no downgrade path. Restore the backup to roll back.

### CCI Phase 1 migration

Schema v11 adds `cci_sources` and `cci_source_revisions` only. The v10 -> v11 CCI DDL runs inside an explicit `BEGIN IMMEDIATE` transaction and advances `PRAGMA user_version` only after both tables and indexes are created. Rollback is transaction rollback before commit; operational rollback after a successful migration remains restore-from-verified-backup.

The registry is append-only in Phase 1: there is no delete endpoint and revision 1 is retained for source-identity readback.


### CCI Phase 2 ontology migration

Schema v12 adds `cci_capabilities` and `cci_capability_aliases`. The v11 -> v12 migration is additive and transaction-bound: DDL, deterministic seeding of the 17 immutable OVP roots, root-identity verification, and `PRAGMA user_version=12` all commit together or roll back together.

Operational rollback after a successful v12 migration remains restore-from-verified-backup. Phase 2 adds no ontology delete/update endpoint; custom child capabilities and aliases are append-only for this phase.

### CCI Phase 3 evidence migration

Schema v13 adds `cci_claims`, `cci_evidence`, and `cci_contradictions` only. The v12 → v13 migration runs in an explicit transaction and advances `PRAGMA user_version` only after all three tables and indexes exist.

Evidence import is append-preserving: claim history, support edges, contradictions, hashes and supersession pointers are retained. There is no Phase 3 evidence/claim delete endpoint. Operational rollback after a successful v13 migration remains restore-from-verified-backup.

The current project database may contain experimental/test content; that does not relax migration, provenance, redaction, backup, or readback invariants.

### CCI Phase 4 mapping migration

Schema v14 adds `cci_mappings` only. The v13 → v14 migration is additive and transaction-bound. Mappings are append-preserving; changes use `supersedes_mapping_id`, and a unique successor constraint prevents history forks. Rollback remains restore-from-verified-backup. Experimental database rows do not relax evidence, migration, backup, or readback controls.

## 8. Key rotation

For scoped keys:

1. create a replacement key with the same role;
2. distribute it to the client and verify `GET /api/me`;
3. revoke the old key with `DELETE /api/admin/keys/{id}`;
4. confirm the old key fails with `401`.

For the bootstrap `BREACHSIGNAL_API_KEY`:

1. generate a new random key and update the secret store and `.env`;
2. restart all workers;
3. verify the new bootstrap key works and the old one fails;
4. revoke any API-created keys that are no longer needed.

The bootstrap key is local-instance administrative access; do not distribute it to analysts. Scoped keys can be rotated without restarting the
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

- one SQLite database with WAL; one writer at a time;
- rate limiting and SSE events are shared through SQLite between processes on
  the same node;
- scan jobs are persisted in SQLite and execute inside the local application;
- each company runs a separate BreachSignal instance.

For higher volume, the recommended path is:

1. move persistence to PostgreSQL with a managed HA configuration;
2. move collection to a queue/worker tier;
3. move rate limiting and SSE fan-out to Redis/NATS/Kafka or a gateway;
4. put the API behind a load balancer with shared auth;
5. keep the audit chain, but anchor it in WORM storage.

None of these are included in 1.0.1. See
[SCALE_AND_TRUST.md](SCALE_AND_TRUST.md) for the full gap matrix.

## 12. Adoption from demo to production

Use [REMEDIATION_MAP.md](REMEDIATION_MAP.md) as the gate checklist. At minimum:

- [ ] all 115 tests pass with coverage >= 80%;
- [ ] the Playwright browser smoke test passes;
- [ ] demo mode is off;
- [ ] only authorised domains are configured;
- [ ] a real secret manager holds the bootstrap admin key;
- [ ] scoped analyst/viewer keys exist and the admin key is not shared;
- [ ] TLS, host allowlist, and origin allowlist are correct;
- [ ] webhooks have a host allowlist and HMAC secret;
- [ ] audit anchoring and its immutable remote store are configured if required;
- [ ] backup/verify/restore of the local database and audit data is working;
- [ ] an owner is assigned for alerts and incident response;
- [ ] legal/privacy review is complete;
- [ ] the team understands which layers are simulated.

## 13. Troubleshooting

| Symptom                           | Check                                                              |
| --------------------------------- | ------------------------------------------------------------------ |
| `401`                             | Header name/value; query-string keys are intentionally ignored     |
| `403` on scan                     | Demo target policy; use a reserved domain or authorised config     |
| `429`                             | `RATE_LIMIT_PER_MINUTE`; `Retry-After`                             |
| `413`                             | `MAX_BODY_BYTES`; reduce payload                                   |
| `database is locked` persists     | Disk health, long transactions, WAL files, one writer              |
| Live scan returns 0 live findings | Outbound network, DNS, `deep_scan_surface`, `SCAN_TIMEOUT_SECONDS` |
| GitHub layer skipped              | `GITHUB_TOKEN` not set                                             |
| Webhook failed                    | HTTPS requirement, `WEBHOOK_ALLOWED_HOSTS`, destination TLS, DLQ   |
| Audit invalid                     | Database/audit log edited or mismatched; restore a consistent pair |
| UI shows no data                  | Enter the API key; check `/api/health` and browser console         |

## Adaptive Intelligence v1 — Phase 5 runtime bounds

Adaptive execution is enabled by default for real `Settings` instances and is
restricted to existing `LOCAL_SAFE` collectors.

| Variable                             | Default | Purpose                                |
| ------------------------------------ | ------: | -------------------------------------- |
| `ADAPTIVE_EXECUTION_ENABLED`         |  `true` | Enable the Phase 5 execution loop      |
| `ADAPTIVE_MAX_PLANNER_ITERATIONS`    |     `3` | Bound planner/recalculation cycles     |
| `ADAPTIVE_MAX_COLLECTOR_EXECUTIONS`  |     `4` | Bound collector calls per adaptive run |
| `ADAPTIVE_MAX_RETRIES_PER_COLLECTOR` |     `1` | Bound explicit retry actions           |
| `ADAPTIVE_RUN_TIMEOUT_SECONDS`       |    `45` | Total adaptive-loop deadline           |
| `ADAPTIVE_ACTION_TIMEOUT_SECONDS`    |    `10` | Per selected-action deadline           |

These are safety bounds rather than throughput tuning. Increasing them should
be treated as an operational policy change. urlscan resubmission remains
blocked by the Phase 4 `LOCAL_SAFE` policy and is not in the adaptive
execution allowlist.

## Adaptive Intelligence v1 — Phase 6 API and audit controls

Adaptive read endpoints use the existing protected `/api` router. They inherit
authentication, rate limiting, request IDs, security headers, and the existing
single-instance authorization model. No dedicated adaptive-start endpoint is
present: `POST /api/scan` remains the bounded, target-authorized execution
entry point.

Operational read bounds:

- list endpoints cap `limit` at 200 and require non-negative offsets;
- run IDs and entity IDs are path-validated;
- target filters are normalized with the same domain validator used by scans;
- unknown runs/entities return `404`;
- raw collector payloads are not returned by adaptive observation APIs;
- sensitive structured fields are redacted before response-model validation.

Adaptive lifecycle actions append to the existing tamper-evident audit chain.
Canonical event types are:

- `ADAPTIVE_RUN_STARTED`
- `PLANNER_DECISION`
- `POLICY_BLOCK`
- `HYPOTHESIS_STATE_CHANGED`
- `ADAPTIVE_RUN_SATURATED`
- `ADAPTIVE_RUN_COMPLETED`
- `ADAPTIVE_RUN_FAILED`

The audit event records IDs, bounded state/action metadata, policy result, and
the authenticated actor propagated by the scan service. It does not copy raw
collector payloads, credentials, API keys, tokens, or other secrets into the
audit chain.

For incident/restart verification, instantiate the database from the same
SQLite file and use the adaptive read APIs or database readback. Adaptive state
is reconstructed from committed rows; no in-memory planner object is required.

## Adaptive Intelligence v1 — Frontend and release verification

The `Adaptive Intelligence` workspace is a read-only operational view over
committed SQLite state. It never starts a collector. Operators can select a
stored run and inspect material changes, normalized evidence, hypotheses,
planner decisions, policy blocks and the persisted stop/saturation reason.

Release verification for Adaptive Intelligence v1 includes:

- SQLite `integrity_check` and `foreign_key_check`;
- v7 → v8 migration and idempotent migration coverage;
- restart reconstruction of hypotheses, decisions and read APIs;
- bounded loop, cancellation, duplicate suppression and saturation scenarios;
- atomic rollback when an adaptive graph write violates referential integrity;
- backup → verify → restore with adaptive runs, hypotheses and planner traces;
- planner-trace checks that untrusted evidence text/secrets are not copied into
  trace/rationale persistence;
- bounded Prometheus labels for adaptive run/entity routes;
- Chromium desktop/mobile, loading/error/empty, policy-block, saturation, XSS,
  existing-tab regression and zero-console-warning/error gates;
- blocking Ruff, MyPy, coverage, pip-audit, Bandit, secret scan, SBOM and
  hardened container build in repository CI.

The repository has no PWA manifest or service worker, so PWA validation is
not applicable to this release.


## Local/OSS provider operations — v1.10.1

Provider defaults:

| Variable | Default | Meaning |
|---|---|---|
| `BREACH_PROVIDER` | `auto` | local evidence + configured MISP/OpenCTI + optional HIBP |
| `WEB_INTEL_PROVIDER` | `auto` | enabled local tools + explicitly requested urlscan enrichment |
| `REPOSITORY_PROVIDER` | `auto` | owned local repositories + optional GitHub enrichment |
| `AUDIT_ANCHOR_PROVIDER` | `local_hashchain` | honest local tamper-evident snapshot |
| `NOTIFICATION_PROVIDER` | `none` | no outbound notification unless explicitly configured |

Self-hosted MISP/OpenCTI/ntfy/Gotify hosts must be listed in `PROVIDER_ALLOWED_HOSTS`. Plain HTTP is rejected unless `PROVIDER_ALLOW_INSECURE_HTTP=true`, intended only for a controlled private Docker/network environment.

Local command providers are capability-discovered at runtime. Missing binaries return `UNAVAILABLE`; install only the tools you intend to use. Nuclei, ZAP and gowitness are disabled by default. Nuclei is constrained to technology/exposure/misconfiguration templates with intrusive/fuzz/DoS/bruteforce tags excluded. The ZAP adapter invokes baseline/passive scanning only.

Compose profiles:

```bash
# Minimal: API only
docker compose up -d

# Add local notification server
docker compose --profile local-intelligence up -d

# Add ntfy + immudb service
docker compose --profile full-oss up -d
```

For the Compose ntfy service, set `NTFY_URL=http://ntfy`, `NTFY_TOPIC=breachsignal`, add `ntfy` to `PROVIDER_ALLOWED_HOSTS`, and explicitly enable insecure provider HTTP because traffic stays on the controlled Compose network.

The BreachSignal image includes a pinned `immuclient`. For the `full-oss` profile, set `AUDIT_ANCHOR_PROVIDER=immudb` and a non-default `IMMUCLIENT_PASSWORD` in production. The adapter passes the password through the child environment, writes with `safeset`, and requires a matching `safeget` readback before persisting a successful receipt. Rekor anchoring requires `rekor-cli`, a signature file, and public key; BreachSignal does not fabricate signatures.

### CCI Phase 5 benchmark migration and operations

Schema v15 adds the three benchmark tables transactionally over v14. Rollback remains restore-from-verified-backup; benchmark history is append-preserving and no delete endpoint is exposed.

Fixtures are immutable by `fixture_id + fixture_version`; changed content requires a new version. The runner is synchronous, local, numeric, deterministic and bounded to 64 paired samples. It uses no shell, subprocess, network, external target, provider, randomness, or system-clock input in semantic result calculation. Reproducibility requires a distinct persisted run with the same semantic result SHA-256. `EXPECTATION_MISMATCH` is retained and cannot promote a mapping. Experimental database rows do not relax migration, integrity, audit, backup or fail-honest verdict controls.

### CCI Phase 6 scoring migration and operations

Schema v16 transactionally adds `cci_scores` and `cci_snapshots` over v15. Rollback remains restore-from-verified-backup. Scores and snapshots are immutable; the API exposes no update/delete path.

Operational invariants:

- score creation references an existing immutable mapping;
- the scoring profile is fixed in the server as `CCI_SCORE_V1`;
- the same mapping/profile is idempotent and returns the same score/snapshot;
- UNKNOWN/non-current/contradicted/under-confidence dimensions retain `score=null`;
- any unverified critical dimension withholds the aggregate rather than converting uncertainty to zero;
- non-critical uncertainty lowers explicit coverage and produces `PARTIAL`;
- snapshot comparison is same-subject only and preserves sequence/history;
- Phase 7 material-delta tables, scheduling, TTL revalidation and candidate generation remain unavailable;
- experimental database content does not weaken evidence, migration, backup, audit, or fail-honest score controls.

### CCI Phase 7 freshness and delta operations

Schema v17 transactionally adds only `cci_material_deltas` over v16. Rollback remains restore-from-verified-backup; the delta ledger has no update/delete API.

Operational rules:

- source TTL values remain those frozen in the Phase 0 source policy;
- source health observations are metadata-only and append an immutable source revision;
- successful-read timestamp refresh with unchanged semantic state does not create a material delta;
- `UNAVAILABLE` / stale state downgrades evidence confidence and schedules analysis-only revalidation; it never proves absence;
- freshness sweep performs no network I/O and cannot execute a revalidation worker;
- mapping/snapshot deltas are deduplicated by deterministic semantic identity;
- saturation requires three independent no-yield pivots and zero current stale/unavailable revalidation debt;
- `cci_roadmap_candidates` and `cci_candidate_decisions` remain absent until Phase 8;
- current database content remains experimental/test data; no production provenance is inferred from existing rows.



### CCI Phase 8 roadmap candidate migration and operations

Schema v18 transactionally adds `cci_roadmap_candidates` and `cci_candidate_decisions` over v17. Rollback remains restore-from-verified-backup. Candidate decisions are append-only history; no delete endpoint exists.

Operational rules:

- generation consumes persisted mappings/scores/evidence/benchmarks/material deltas only;
- candidate identity is deterministic and duplicate semantic replay is idempotent;
- only active GAP/PARTIAL mappings with material gap dimensions are candidates;
- stale/non-current evidence, open contradiction, low confidence, unverified critical score dimensions or unreproduced state block approval rather than being normalized away;
- human decisions are audited and persist across restart;
- `APPROVED_FOR_ROADMAP` is planning status only;
- SQLite constraints require `implementation_authorized = 0`;
- Phase 8 performs no engineering implementation, external retrieval, target execution or autonomous worker dispatch;
- current database content remains experimental/test data and is not promoted to production provenance by candidate generation.


### CCI Phase 9 Intelligence UX operations

Phase 9 is a frontend/operator hardening phase over SQLite Schema v18. There is no Phase 9 database migration and no new backend truth field.

Operational rules:

- the Overview is derived from the same authenticated persisted read APIs as the detailed CCI panels;
- browser summaries, attention signals and timing telemetry are operator aids only and cannot create evidence, confidence, verdict, materiality, policy or implementation authority;
- full workspace refresh isolates read failures per endpoint: successful facts remain visible while unavailable paths are explicitly marked partial;
- total CCI read failure is shown as an error and must not be interpreted as empty/clean/absent state;
- older refresh generations cannot overwrite a newer completed readback;
- ontology and mapping filters use focused reads to reduce unnecessary request fan-out;
- `STALE`, `PARTIAL`, `UNVERIFIED`, `CONTRADICTED`, `UNAVAILABLE` and policy-blocked states remain visually explicit;
- raw evidence payloads and secrets remain excluded from the DOM; safe excerpt/hash/provenance read models remain authoritative;
- keyboard navigation and mobile/tablet/desktop containment are canonical browser acceptance requirements;
- roadmap decisions retain the Phase 8 invariant `implementation_authorized = 0`;
- current database content remains experimental/test data and UI aggregation never upgrades it to production provenance.


### CCI Phase 10 release and canonical closure

Phase 10 leaves SQLite at Schema v18. The release candidate is accepted only after the complete non-regression matrix and release-provenance readback succeed.

Release sequence:

```text
main release commit
→ exact-head CI
→ Python 3.11/3.12/3.13 + Security + SBOM + Chromium + Container + Provider profile
→ release-provenance workflow
→ v1.11.0 tag targets exact CI-tested SHA
→ GHCR image digest + CycloneDX SBOM
→ release-provenance.json
→ release-assets.sha256
→ GitHub Release target readback
→ release asset download + checksum verification
→ canonical Drive synchronization + readback
```

Operational invariants:

- release identity is read from `pyproject.toml`; the release workflow does not accept a caller-supplied tag;
- provenance records version, tag, exact source SHA, exact CI run ID/URL, Schema v18, SBOM SHA-256 and immutable container digest;
- the remote tag commit and GitHub Release target must both equal the exact CI-tested source SHA;
- all release assets are re-downloaded and checked against `release-assets.sha256`;
- a failed post-creation release verification cleans up the just-created release/tag so the same version can be retried after correction;
- the v10→v18 migration fixture plus verified backup/restore must preserve the v10 marker, all CCI tables, 17 immutable OVP roots, foreign-key integrity and SQLite integrity;
- current database content remains experimental/test data; release closure does not convert it into production provenance;
- `APPROVED_FOR_ROADMAP` remains planning-only and `implementation_authorized = 0`.
