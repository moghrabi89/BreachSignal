# Scale, Trust and External Integrations — BreachSignal 0.0.1

This document separates what the repository implements from infrastructure that
must be supplied by the operator. It exists to prevent an honest prototype from
being mistaken for a horizontally scalable, WORM-backed, darknet-crawling
platform.

## 1. Status matrix

| Gap | Implemented in this repository | Still external / not implemented | Recommended production decision |
|---|---|---|---|
| Identity and roles | API keys stored as SHA-256 hashes; `admin`, `analyst`, `viewer`; database-per-tenant isolation | OIDC/SAML SSO, MFA, directory groups | Put an IdP or authenticating reverse proxy in front, or add an OIDC adapter |
| Rate limiting | SQLite-backed shared counter for processes on one node; per-process fallback | Multi-node limiter | Redis, NATS or an API gateway |
| SSE events | SQLite-backed event log shared by processes on one node | Multi-node fan-out, durable broker semantics | Redis Streams, NATS JetStream or Kafka |
| Audit integrity | SHA-256 hash chain, verification endpoint, external HMAC-signed anchor receipts | WORM storage, trusted timestamping, independent retention | S3 Object Lock, immutable SIEM, RFC 3161 TSA or equivalent |
| High availability | WAL, `BEGIN IMMEDIATE`, retries, readiness probe, online backup procedure | SQLite replication / automatic failover | PostgreSQL with managed backups and a load balancer |
| Real intelligence feeds | Surface OSINT, Certificate Transparency, optional GitHub code search, manual stealer ingestion | Tor, Telegram, stealer markets, IAB market crawling | Licensed feed, authorised bot/channel ingestion, or manual intake with legal review |
| Remediation | Generic outbound SOAR webhook with `confirm`, `dry_run`, allowlist, HMAC and DLQ; record-only default | Vendor-specific EDR/IAM/SOAR connectors | Implement the action in the SOAR/IdP, not in this app |
| TAXII | Read-only TAXII 2.1-shaped discovery, API root, collections, objects, manifest, versions, pagination and filters | TAXII write/status, full conformance suite | Validate against a TAXII 2.1 test suite before claiming conformance |
| Browser testing | Playwright/Chromium smoke test in `e2e/` and CI | Cross-browser and visual regression suites | Add Firefox/WebKit and a visual baseline when the UI stabilises |
| Container validation | Hardened `Dockerfile` and Compose file | A locally verified image in this environment (Docker is not installed here) | Build in CI and run a smoke test against the container |

## 2. High availability

The current persistence model is one SQLite database for the control plane and
one SQLite database per tenant. WAL, `BEGIN IMMEDIATE`, a busy timeout and
bounded retries make concurrent access safe **on one node**. They do not provide
replication, failover or a distributed lock.

The supported migration path is:

1. move tenant and control data to PostgreSQL;
2. use transactions and row-level tenant keys (or separate schemas/databases);
3. replace the SQLite rate-limit table with a shared limiter;
4. replace the SQLite event table with a broker or transactional outbox;
5. run stateless API replicas behind a load balancer;
6. keep the audit hash chain and anchor its head in immutable storage;
7. test backup/restore and failover before production.

Until those steps are complete, deploy one API node per database set and treat
vertical scaling plus a maintenance window as the capacity plan.

## 3. Audit trust and WORM

The local chain detects edits made through SQLite. It cannot stop an attacker
with full filesystem control from rewriting the database and the chain together.

`POST /api/admin/audit/anchor` sends the current tenant's chain head to a
configured external endpoint with an HMAC-SHA256 signature. A successful receipt
is stored in `audit_anchors`; a failed delivery is placed in the DLQ. This is
external notarisation, **not** a WORM store.

For strong non-repudiation:

- send anchors to S3 Object Lock, an immutable SIEM, or a trusted timestamping
  authority;
- keep the signing key outside the BreachSignal host;
- define retention and legal-hold rules;
- periodically verify old anchors independently of the application host.

## 4. Real intelligence sources

The platform does not crawl Tor, Telegram, stealer markets or initial-access
broker forums. That is a deliberate legal, ethical and operational boundary, not
a missing button.

Acceptable ways to add real coverage:

- a licensed commercial CTI feed with a contractual right to ingest;
- an authorised Telegram/Discord bot that reads channels the organisation owns
  or is explicitly permitted to monitor;
- manual analyst intake from a source the organisation is allowed to use;
- a STIX/TAXII client or a small adapter that maps a licensed feed into the
  existing finding schema.

Any new collector must preserve `data_origin=LIVE`, include provenance, respect
the demo target policy, and never store plaintext credentials.

## 5. Remediation boundary

The only outbound remediation action is `action=WEBHOOK`. It requires
`confirm=true`, a target URL that passes the SSRF/allowlist controls, and an
optional HMAC signature. `dry_run=true` is the default and sends nothing.

There is no EDR isolate-host call, no IAM password reset and no SOAR playbook
execution inside BreachSignal. Those actions belong in systems with their own
credentials, change management, approval workflow and audit trail. A SOAR
playbook can receive the signed webhook and perform them.

## 6. Container verification

The repository includes a non-root, read-only container definition. It has not
been built or run in this development environment because Docker is unavailable.
CI builds the image to catch syntax and dependency errors; operators must still
run the image, mount a persistent volume, and test health, backup and restore in
their own environment.
