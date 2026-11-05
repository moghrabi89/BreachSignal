# Architecture — BreachSignal 1.0.1

## Deployment contract

BreachSignal is a **local-first, single-instance, single-company** CTI platform.
Each company deploys its own instance with one SQLite database. It is not a
multi-tenant SaaS service.

```text
Company network
    |
    v
BreachSignal instance
    |-- FastAPI + local web UI
    |-- one local administrator account
    |-- optional scoped API keys
    |-- SQLite SSOT
    |-- persistent scan jobs
    |-- evidence + audit chain
    `-- backup / verify / restore
```

Historical `tenant_id` columns remain fixed to `default` only for schema
compatibility. Clients cannot select or create tenants.

## Trust boundaries

1. First-run setup creates one Argon2id-protected local administrator.
2. Browser access uses bounded HttpOnly/SameSite sessions plus CSRF protection.
3. Programmatic access may use hashed, revocable API keys with
   `admin`, `analyst`, or `viewer` roles.
4. Unauthenticated requests never receive administrator privileges.
5. The service binds to localhost by default; LAN use should terminate TLS at a
   trusted reverse proxy.
6. Outbound HTTP/TLS is protected against SSRF and redirect rebinding.
7. urlscan.io is an explicit external active submission, never passive local OSINT.

## Runtime flow

```text
Request
  -> middleware / request ID / body limits / CORS / headers
  -> session or API-key authentication
  -> role + payload validation
  -> SQLite transaction / durable scan job
  -> collector registry
  -> risk + NLP + STIX
  -> atomic persistence + audit
  -> response / SSE
```

## Persistence

SQLite schema version **8** is the source of truth. Important tables include
`assets`, `threats`, `stealers`, `iab_listings`, `scan_jobs`,
`admin_users`, `sessions`, `login_attempts`, `api_keys`,
`rate_limit_hits`, `events`, `audit_logs`, `audit_anchors`, `dlq_tasks`, and
`webhook_replay`. Schema v8 also adds the dormant Adaptive Intelligence
foundation: `adaptive_runs`, `entities`, `relationships`, `observations`,
`evidence_links`, `hypotheses`, `hypothesis_evidence`, `execution_policies`,
`planner_candidates`, `planner_decisions`, and `planner_traces`.

The adaptive tables are additive only: Phase 1 does not schedule collectors,
run a planner, or expose a new public API. Stable deterministic IDs and foreign
keys make later evidence/hypothesis state auditable without changing v1.0.x
collector behavior.

SQLite uses WAL, foreign keys, busy timeout and `BEGIN IMMEDIATE`. Lock
acquisition is retried before entering the transaction body; the write context
yields exactly once. Startup recovery marks stale RUNNING jobs FAILED.

## Backup and evidence integrity

Backups use SQLite's online backup API. WAL checkpointing occurs outside an
explicit write transaction. The manifest records version/schema metadata and
SHA-256 hashes; restore refuses an invalid backup.

Collectors distinguish a confirmed negative result from query/access failure.
DNS hygiene exposes explicit states such as `PRESENT`, `ABSENT_CONFIRMED`,
`NXDOMAIN`, `NOANSWER`, `TIMEOUT`, and `QUERY_FAILED`.

## Verification gates

The `main` workflow validates Python 3.11/3.12/3.13, compile, Ruff lint,
MyPy, the unit/behavioral suite with an 80% coverage gate, blocking
`pip-audit`, Bandit SAST, committed-secret checks, CycloneDX SBOM,
Playwright/Chromium E2E, and the hardened container build.

## Scaling boundary

The supported model is one local node per company. Multi-node HA requires an
explicit redesign (for example PostgreSQL plus a durable worker/broker layer);
it is not part of 1.0.1.


## Adaptive evidence foundation

Phase 2 adds deterministic normalization above the existing collectors:

```text
CollectorOutcome
  -> ObservationNormalizer
  -> run-scoped Evidence Graph
  -> SQLite v8 adaptive tables
  -> EvidenceGraphService readback / material delta
```

The raw collector result is preserved, while specialized observations normalize
only values actually returned by Surface OSINT, DNS Hygiene, Certificate
Transparency, GitHub live findings, urlscan, and sanitized manual stealer
ingest. Failures remain failures and simulated evidence remains explicitly
`SIMULATED`.

See [ADAPTIVE_INTELLIGENCE.md](ADAPTIVE_INTELLIGENCE.md) for identity,
relationship, provenance, and material-delta rules. No public planner API or
graph UI is active in Phase 2.


## Canonical hypothesis state machine

Phase 3 adds a deterministic hypothesis lifecycle above the evidence graph.
Hypotheses are database-backed and can be reconstructed after restart from the
`hypotheses`, `hypothesis_evidence`, `evidence_links`, and
`observations` tables.

```text
OPEN
  -> SUPPORTED
  -> WEAKENED
  -> CONTRADICTED
  -> CONFIRMED
  -> REJECTED
  -> SATURATED

SUPPORTED <-> WEAKENED <-> CONTRADICTED
CONFIRMED -> WEAKENED | CONTRADICTED | REJECTED | SATURATED
REJECTED  -> closed
SATURATED -> closed
closed + explicit new material evidence -> OPEN -> validated transition
```

Every support, weakening, contradiction, confirmation, rejection, or saturation
event references an explicit evidence link. Duplicate evidence is idempotent.
Contradicting evidence is retained in `hypothesis_evidence` even if later
evidence changes the current state.

Confidence is deterministic and explainable from the complete relation set:
base `0.50`, support `+0.12`, weakening `-0.08`, contradiction `-0.20`,
confirmation `+0.25`, and rejection `-0.30`, multiplied by evidence weight
and clamped to `0.01..0.99`. Saturation changes state but does not inflate
confidence.

Automatic rules may create and support a hypothesis, but they never confirm
one. Confirmation requires prior support plus distinct `LIVE` or `MANUAL`
evidence; `SIMULATED` and `NONE` evidence cannot confirm a hypothesis. No
LLM participates in Phase 3.


## Deterministic adaptive planner

Phase 4 adds a non-executing deterministic planner above the evidence graph and
hypothesis engine:

```text
Evidence + Hypotheses + Material Delta
  -> RuleRegistry
  -> PlannerScoring
  -> PolicyGate (LOCAL_SAFE)
  -> Candidate
  -> Decision
  -> PlannerTrace
  -> SQLite readback
```

The planner does not call collectors in Phase 4. `SELECTED` means only that an
action is justified for the future adaptive run loop. `DEFERRED`, `SKIPPED`,
and `BLOCKED` are first-class persisted decisions.

Priority is bounded to `0..100` and is reconstructed from:

```text
evidence_strength
+ novelty
+ target_criticality
+ expected_information_gain
- execution_cost
- repetition_penalty
- policy_risk
```

Every decision persists its rule trigger, score components, policy input,
policy result, reason, and `collector_executed=false` trace. The default
policy is `LOCAL_SAFE`, permits only the existing safe local/read collectors,
and blocks external urlscan submission. No LLM participates in planning.
