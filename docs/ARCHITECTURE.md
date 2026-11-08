# Architecture — BreachSignal 1.11.0

## Deployment contract

BreachSignal is a **local-first, single-company, single-instance, single-admin** CTI platform.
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

SQLite schema version **18** is the source of truth. Important tables include
`assets`, `threats`, `stealers`, `iab_listings`, `scan_jobs`,
`admin_users`, `sessions`, `login_attempts`, `api_keys`,
`rate_limit_hits`, `events`, `audit_logs`, `audit_anchors`, `dlq_tasks`, and
`webhook_replay`, `provider_deliveries`, `cci_sources`, `cci_source_revisions`, `cci_capabilities`, `cci_capability_aliases`, `cci_claims`, `cci_evidence`, `cci_contradictions`, `cci_mappings`, `cci_benchmark_definitions`, `cci_benchmark_runs`, `cci_benchmark_results`, `cci_scores`, `cci_snapshots`, `cci_material_deltas`, `cci_roadmap_candidates`, and `cci_candidate_decisions`. Schema v11 preserves the active Adaptive Intelligence
v1 state: `adaptive_runs`, `entities`, `relationships`, `observations`,
`evidence_links`, `hypotheses`, `hypothesis_evidence`, `execution_policies`,
`planner_candidates`, `planner_decisions`, and `planner_traces`. Provider delivery idempotency/readback is durable in the same SQLite SSOT.

These additive tables back deterministic normalization, evidence graphs,
hypotheses, planning, bounded execution, authenticated read models, restart
reconstruction, and the explainable Adaptive Intelligence workspace. They do not
replace the existing collector/risk tables or change the single-instance SQLite
deployment contract.

## CCI Phase 1 — Reference and Source Registry

CCI Phase 1 adds only the persistence required for source identity:

```text
Admin registration
  -> strict ReferenceSourceCreate contract
  -> source-policy normalization
  -> deterministic canonical-reference identity
  -> cci_sources
  -> immutable cci_source_revisions revision 1
  -> authenticated API readback
  -> Source Registry browser view
```

The registry is metadata-only: registration is not source verification, network retrieval, evidence extraction, or capability mapping. New sources default to `UNKNOWN` health/freshness unless the caller has evidence for another state. `RESTRICTED_PROHIBITED` is policy-blocked. HTTPS references are normalized and cannot contain credentials, credential-like query parameters, fragments, localhost, or non-global IP literals.

Schema v11 is an additive transaction from v10. Existing tables and OVP 17/17 semantics are preserved. There is no CCI delete endpoint in Phase 1; source identity and revision history are retained. Evidence, ontology, benchmark, score, delta, and roadmap tables remain deferred to their own phases.


SQLite uses WAL, foreign keys, busy timeout and `BEGIN IMMEDIATE`. Lock
acquisition is retried before entering the transaction body; the write context
yields exactly once. Startup recovery marks stale RUNNING jobs FAILED.

## CCI Phase 2 — Capability Ontology

Schema v12 adds `cci_capabilities` and `cci_capability_aliases` only. Startup seeds exactly 17 immutable OVP roots from the frozen CCI ontology and verifies their IDs, canonical names, normalized names, parent-null state, and immutable-root flag before committing the migration.

```text
OVP-01..OVP-17 immutable roots
        ↓
versioned child capability
        ↓
behavior scope + parent
        ↓
inherited OVP class
        ↓
lexical aliases
        ↓
deterministic API resolution
        ↓
taxonomy browser readback
```

The runtime rejects cross-OVP parent drift and canonical/alias collisions. There is no update/delete endpoint in Phase 2, so closed OVP roots cannot be mutated through the CCI API. Evidence claims, comparison verdicts, and gap decisions remain outside this phase.

## CCI Phase 3 — Evidence Extraction and Confidence Model

Schema v13 adds only `cci_claims`, `cci_evidence`, and `cci_contradictions`.

```text
registered source + persisted capability
        ↓
bounded untrusted evidence import
        ↓
content canonicalization + secret redaction
        ↓
SHA-256 content/provenance identity
        ↓
immutable classified claim
        ↓
server-derived confidence + freshness
        ↓
support / contradiction / supersession edges
        ↓
safe API read model + Evidence Inspector
```

Raw evidence content is deliberately not stored. The database keeps a bounded redacted excerpt, content hash, provenance hash, source/access/license snapshot, extraction method, freshness and confidence metadata. JSON parser failure, private-key material, restricted sensitivity, invalid source/capability identity, and prohibited classification/method combinations fail before the write transaction.

Claim identity includes capability, normalized statement, classification, and explicit supersession. Therefore documentation, marketing, inference, observation and reproduced behavior cannot collapse into one truth state. Independent evidence may support the same claim, but confidence aggregation uses the maximum evidence confidence rather than additive source counts, preventing source-echo inflation. Open contradictions remain durable graph edges and cap the affected claim at MODERATE confidence until evidence-backed resolution.

## Backup and evidence integrity

Backups use SQLite's online backup API. WAL checkpointing occurs outside an
explicit write transaction. The manifest records version/schema metadata and
SHA-256 hashes; restore refuses an invalid backup.

Collectors distinguish a confirmed negative result from query/access failure.
DNS hygiene exposes explicit states such as `PRESENT`, `ABSENT_CONFIRMED`,
`NXDOMAIN`, `NOANSWER`, `TIMEOUT`, and `QUERY_FAILED`.
Similarly, the Have I Been Pwned (HIBP) collector enforces evidence integrity:
`QUERY_FAILED != NO_BREACHES`, `403 != CLEAN`, `429 != CLEAN`, and `5xx != CLEAN`.
It preserves fine-grained status metadata (`SUCCESS`, `NO_RESULTS`, `UNVERIFIED`, `FORBIDDEN`,
`RATE_LIMITED`, `QUERY_FAILED`, `SERVICE_UNAVAILABLE`) and records authoritativeness flags
to ensure unverified or failed queries are never conflated with confirmed clean domain state.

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
  -> SQLite adaptive tables (introduced in v8; current schema v10)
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
policy is `LOCAL_SAFE`, permits the existing safe local/read collectors (including
the governed HIBP collector), and blocks external urlscan submission.
The planner uses novelty gating and repetition penalties to avoid redundant HIBP
or surface executions when no new material delta is observed. No LLM participates in planning.


## Adaptive Intelligence v1 runtime

The historical phase sections above describe how the capability was introduced.
The current integrated runtime is:

```text
existing collectors
  -> ObservationNormalizer
  -> EvidenceGraphService / material delta
  -> HypothesisEngine
  -> DeterministicPlanner
  -> LOCAL_SAFE PolicyGate
  -> AdaptiveRunService (bounded existing-collector execution)
  -> saturation / close
  -> SQLite commit + FK readback
  -> authenticated read-only /api/adaptive views
  -> explainable browser workspace
```

The adaptive loop is bounded by planner iterations, collector executions,
per-collector retry count, total run timeout, per-action timeout, cancellation,
scope checks and duplicate-action suppression. External urlscan resubmission is
blocked under the default `LOCAL_SAFE` policy.

Planner traces contain bounded rule/action/state metadata and do not copy raw
collector payloads or untrusted evidence text. Request metrics normalize
adaptive run/entity identifiers to bounded path labels. Online backup/verify/
restore includes all adaptive tables because they are part of the same SQLite
SSOT; release tests verify restored adaptive readback and FK integrity.

There is no LLM in Adaptive Intelligence v1 and no new offensive scanner,
broker, Postgres/Neon dependency, multi-tenant control plane, or PWA shell.

## Authorized Validation Workers v1 (v1.2.0)

BreachSignal v1.2.0 introduces the Authorized Validation Workers layer, transitioning from passive observation to active, bounded application understanding:

```text
Discovery / Initial Observation
  -> ApplicationMapper (Passive crawler & HTML/JS parser)
  -> Evidence Graph Integration (APPLICATION, PAGE, ENDPOINT, FORM, SCRIPT, AUTH_SURFACE, OPENAPI_DOCUMENT)
  -> HypothesisEngine (APPLICATION_SURFACE_UNKNOWN, API_CONTRACT_UNVERIFIED)
  -> DeterministicPlanner (Priority scoring & material delta gating)
  -> LOCAL_SAFE PolicyGate (Authorization & boundary enforcement)
  -> Authorized Workers:
     * SecurityPostureValidator (Non-destructive HTTP/TLS posture checks)
     * ApiContractValidator (OpenAPI 3.x / Swagger 2.0 contract verification)
  -> Normalized Evidence (POSTURE_FINDING, API_CONTRACT_FINDING, UNDOCUMENTED_API_ENDPOINT)
  -> Saturation / Idempotent Caching (Zero redundant executions)
  -> Frontend Application Intelligence UX (Pure DOM, zero unsafe innerHTML)
```

### 1. Application Mapping Subsystem (`ApplicationMapper`)
- Operates strictly within caller-specified boundaries (`allowed_host`, private/loopback IP rejection).
- Passive crawl limits: `max_pages=20`, `max_depth=2`, `timeout=15s`, `concurrency=4`.
- Extracts structured topology: pages, endpoints, forms, scripts, OpenAPI specifications, and auth surfaces.

### 2. Authorized Safe Validation Workers
- **`SecurityPostureValidator`**:
  - Context-aware HTTP/TLS checks using read-only requests (`GET`/`HEAD`).
  - Covers HSTS, CSP, Cookies (Secure/HttpOnly/SameSite), CORS wildcard credentials, debug methods (`TRACE`/`TRACK`), and internal status leakage.
- **`ApiContractValidator`**:
  - OpenAPI 3.x and Swagger 2.0 schema parsing (JSON and YAML).
  - External `$ref` blocking (`SCHEMA_EXTERNAL_REF_BLOCKED`) to prevent SSRF.
  - Path-template correlation (`/users/{id}` vs observed `/users/42`).
  - Identifies shadow/undocumented API routes (`UNDOCUMENTED_API_ENDPOINT`) as hypotheses with INFO severity.
  - Detects deprecated exposed routes and missing security declarations.
  - Strictly read-only (`GET`/`HEAD`/`OPTIONS`); mutation methods (`POST`, `PUT`, `PATCH`, `DELETE`) are strictly rejected.

### 3. Governance and Safety Invariants
- `LOCAL_SAFE` policy profile permits safe internal analysis while blocking external and mutation requests.
- Idempotent cross-run optimization: identical state yields zero redundant worker executions and saturates immediately.
- Material delta reactivation: changes in topology or new routes reactivate targeted validation workers.
- The UI adheres strictly to non-misleading semantics: never renders "SAFE", "SECURE", or "NO VULNERABILITIES".

---

## API & Authorization Validation v1 (v1.3.0)

BreachSignal v1.3.0 introduces authenticated context execution, authorization matrix reasoning, and bounded behavioral validation without turning the platform into a blind scanner or destructive fuzzer.

```text
Mapped Application / API Surface
        ↓
Authenticated Execution Context (Persona Contexts: Admin, User A, User B, Anonymous)
        ↓
Authorization Matrix & Object Identity (Trivalent Expectation: ALLOW / DENY / CONDITIONAL)
        ↓
Evidence Graph (AUTH_CONTEXT, OBJECT_IDENTITY, AUTH_MATRIX_ENTRY)
        ↓
Authorization Hypotheses (BOLA, BFLA, TOKEN_HYGIENE, GRAPHQL_INTROSPECTION)
        ↓
Deterministic Planner (Novelty scoring, repetition penalties, material delta reactivation)
        ↓
Policy Gate (AUTHORIZED_VALIDATION profile: strict mutation guard, rate limits, timeout controls)
        ↓
Bounded Authorization Workers:
  * BolaValidator (Cross-tenant/cross-user object ID substitution, stop-on-first-proof)
  * BflaValidator (Privileged function execution across non-admin personas, read-only default)
  * TokenObserver (JWT expiration/claims hygiene, cookie flags, introspection exposure)
        ↓
Normalized Evidence (BOLA_CONFIRMED/REJECTED, BFLA_VIOLATION, TOKEN_HYGIENE_FINDING)
        ↓
Hypothesis Confirm / Reject / Defer
        ↓
Material Delta & Multi-Iteration Retest Semantics (Run A -> Run B -> Run C saturation)
        ↓
Frontend Authorization Intelligence UX (Dedicated UI view, matrix inspector, pure DOM)
```

### 1. Authenticated Execution Contexts (`backend/adaptive/auth_context.py`)
- Represents distinct caller personas (`ADMIN`, `OPERATOR`, `ANALYST`, `AUDITOR`, `STANDARD_USER`, `RESTRICTED_USER`, `SERVICE_ACCOUNT`, `ANONYMOUS`, `CUSTOM`).
- Supports Bearer tokens, API keys, session cookies, and basic credentials.
- Invariable Secret Redaction: raw credentials are never persisted in the Evidence Graph or logged in cleartext. Hashed references (`AuthCredentialReference`) and SHA-256 fingerprints are used throughout.
- Domain scope isolation prevents credential leakage across host boundaries.

### 2. Authorization Matrix & Object Identity (`backend/adaptive/auth_matrix.py`)
- Tracks access expectations per `(role, resource_type, action)` using trivalent semantics: `ALLOW`, `DENY`, or `CONDITIONAL`.
- Normalized `ObjectIdentity` pairs resource IDs with target domain and owning context.
- Native SQLite Schema v8 storage: stored inside `observations.value_json` and `entities.attributes_json` without requiring schema migrations.

### 3. Bounded Authorization Validators
- **`BolaValidator` (`backend/adaptive/workers/bola_validator.py`)**:
  - Tests Broken Object Level Authorization (IDOR) by substituting known object identifiers across persona contexts.
  - Strict bounded execution: maximum 5 probes per endpoint, bounded timeouts, stop-on-first-proof.
- **`BflaValidator` (`backend/adaptive/workers/bfla_validator.py`)**:
  - Tests Broken Function Level Authorization by invoking privileged administrative endpoints using unprivileged contexts.
  - Safe default: strictly read-only execution (`GET`/`HEAD`/`OPTIONS`). Mutation methods (`POST`/`PUT`/`DELETE`) require explicit mutation opt-in and are blocked otherwise.
- **`TokenObserver` (`backend/adaptive/workers/token_observer.py`)**:
  - Inspects token lifecycle, expiration timestamps, weak signing algorithms (`none`, symmetric HMAC keys on asymmetric claims), cookie flags (`HttpOnly`, `Secure`, `SameSite`), and exposes conditional GraphQL introspection risks (`__schema` / `__type`).

### 4. Adaptive Planner & Policy Governance
- Added `AUTHORIZED_VALIDATION` policy profile in `PolicyGate`.
- Mutation safety guard: prevents destructive payloads or unauthorized state changes.
- Multi-iteration loop convergence: full convergence across iterations (Run A discovering topology -> Run B validating authorization -> Run C verifying saturation).
- Target retest semantics: retesting only triggered when material deltas (new routes, refreshed credentials) appear.

---

## Authenticated Application Understanding & Workflow Validation v1 (v1.4.0)

BreachSignal v1.4.0 introduces session-aware state exploration, workflow modeling, and bounded role-aware validation without uncontrolled fuzzing or state mutation.

```text
Mapped Application / API Surface
        ↓
Authenticated Navigation Context (Same-origin boundary, secret redaction, safe redirection)
        ↓
Authenticated Application Mapper (Bounded crawling, HTML parsing, form mutation guard)
        ↓
Workflow State & Transition Graph (ApplicationState, WorkflowTransition, TransitionExpectation)
        ↓
Evidence Graph & Hypotheses (Role visibility, session boundary, CSRF tier, state transitions)
        ↓
Deterministic Planner (Adaptive candidate scoring, novelty, repetition penalties)
        ↓
Policy Gate (AUTHENTICATED_APP_VALIDATION profile, Mutation Guard)
        ↓
Bounded Validators:
  * AuthenticatedDifferentialValidator (Role comparative probing, stop-on-first-proof)
  * BoundaryValidator (Post-logout session invalidation, CSRF defenses, workflow transitions)
        ↓
Normalized Evidence (AUTHENTICATED_ROUTE, MUTATION_ACTION, ROLE_ELEMENT, WORKFLOW_TRANSITION)
        ↓
Material Delta & Targeted Retest (Run A -> Run B saturation -> Run C targeted retest)
        ↓
Authenticated Application Intelligence UX (Pure DOM, zero secrets, interactive panel)
```

### 1. Authenticated Navigation & Session Contracts (`backend/adaptive/auth_nav.py`)
- `AuthenticatedNavigationContext` wraps `AuthContext` with strict origin boundaries, header injection controls, and credential redaction.
- `RequestClass` categorizes actions: `READ_ONLY`, `SAFE_NAVIGATION`, `STATE_OBSERVATION`, `MUTATION_CAPABLE`, `DESTRUCTIVE`, `UNKNOWN`.
- `SessionState` tracks lifecycle: `ACTIVE`, `EXPIRED`, `REVOKED`, `INVALID`, `UNAUTHENTICATED`.

### 2. Authenticated Application Mapper (`backend/adaptive/workers/auth_app_mapper.py`)
- Explores authenticated routes, pages, forms, and role-visible elements.
- Strict Mutation Guard: forms classified as `MUTATION_CAPABLE` are inventoried but never auto-submitted.

### 3. Workflow & Transition Engine (`backend/adaptive/workflow.py`)
- Models multi-step business logic flows as states and transitions.
- Evaluates transition expectations (`ALLOW` vs `DENY`) against observed responses.

### 4. Role-Aware Differential & Boundary Validators
- **`AuthenticatedDifferentialValidator` (`backend/adaptive/workers/auth_diff_validator.py`)**: Comparative probing between authorized personas across privileged/standard routes.
- **`BoundaryValidator` (`backend/adaptive/workers/boundary_validator.py`)**: Post-logout token invalidation checks, SameSite cookie classification, and CSRF defense assessment.

### 5. Multi-Run Convergence & UX
- Validated via multi-run lifecycle test `tests/test_auth_app_loop_integration.py` across Run A (discovery), Run B (saturation with zero redundant executions), and Run C (targeted retest).
- Pure DOM frontend inspection in `frontend/adaptive.js` (`#adaptive-auth-app-intelligence-section`) with full Chromium acceptance tests.


## Provider architecture — v1.10.1

The provider boundary separates capability intent from vendor/runtime implementation:

```text
ScanRequest
  -> run_collectors
  -> Provider Router
       -> breach providers
       -> web-intelligence providers
       -> repository providers
  -> CollectorOutcome with provider_results + coverage_state
  -> ObservationNormalizer
       -> COLLECTOR_RAW
       -> PROVIDER_COVERAGE
       -> provider-specific FINDING observations
  -> EvidenceGraphService
  -> SQLite Schema v10
```

The router does not equate source absence with target safety. Only an authoritative provider can emit `NO_RESULTS`; unavailable or non-authoritative negative sources aggregate to `PARTIAL_COVERAGE` or `UNVERIFIED`.

Self-hosted HTTP providers use a separate transport boundary and are callable only when their hostname is explicitly present in `PROVIDER_ALLOWED_HOSTS`. Local command providers never invoke a shell and enforce timeout/output bounds.

The legacy HIBP, urlscan and GitHub collectors remain available as optional provider enrichers and adaptive collector compatibility points; they are no longer required for the default local-first architecture.



## CCI Phase 4 — Capability Mapping and Gap Analysis

Schema v14 adds only `cci_mappings`. The mapper validates capability/evidence identity, derives confidence/freshness/verdicts conservatively, preserves contradictions, and stores immutable mapping snapshots with explicit supersession. CCI analysis rule IDs are registered in the existing adaptive RuleRegistry; Phase 4 emits analysis-only recommendations and creates no parallel execution path. SUPERIOR remains blocked until Phase 5.

## CCI Phase 5 — Benchmark Registry and Reproducible Fixtures

Schema v15 adds only `cci_benchmark_definitions`, `cci_benchmark_runs`, and `cci_benchmark_results`; Phase 6+ tables remain deferred.

```text
Immutable numeric fixture
→ fixture/config SHA-256
→ deterministic arithmetic-mean runner
→ direction + tolerance
→ expected-outcome check
→ semantic result SHA-256
→ distinct rerun
→ reproducibility link
→ SQLite/API/UI readback
```

No command runner, network request, provider call, external product execution, or target mutation exists in Phase 5. Reproduced results may support `SUPERIOR` only for the exact capability pair, dimension, fixture/version/config and current evidence state.

## CCI Phase 6 — Comparative Scoring and Snapshots

Schema v16 adds exactly `cci_scores` and `cci_snapshots`. Phase 7 `cci_material_deltas` and Phase 8 roadmap-candidate tables remain deferred.

```text
persisted mapping
→ server-owned CCI_SCORE_V1 profile
→ per-dimension verification gate
→ confidence/freshness/contradiction preservation
→ qualifying benchmark binding for SUPERIOR
→ critical-dimension blocker check
→ aggregate or WITHHELD
→ immutable score
→ immutable sequence snapshot
→ regression comparison
→ API/UI evidence drill-down
```

The scoring profile is not client-configurable. Its dimension weights sum to 100, but the aggregate is secondary to the dimension evidence. `EVIDENCE_OUTPUT`, `SAFETY_GOVERNANCE`, `STOP_CONDITION`, and `RETEST_BEHAVIOR` are critical: any unverified critical dimension forces `BLOCKED_UNVERIFIED` and `aggregate_score = null`. An unverified non-critical dimension yields explicit partial coverage rather than being normalized to zero or silently dropped.

Snapshots compare immutable scores for the same reference/BreachSignal capability pair. Phase 6 records regression state only; it does not schedule revalidation, emit material-delta events, or generate roadmap candidates.

## CCI Phase 7 — Market Delta and Freshness Tracking

Schema v17 adds exactly `cci_material_deltas`; Phase 8 roadmap candidate tables remain deferred.

```text
registered source health observation
→ frozen TTL policy
→ source freshness state
→ evidence freshness + confidence recalculation
→ claim readback
→ mapping / score snapshot comparison
→ material-delta dedupe
→ analysis-only revalidation scheduling
→ three independent no-yield pivots
→ saturation marker
→ API / Delta Timeline readback
```

Source-health observation is metadata-only and server-timestamped. A successful read may refresh `last_successful_read_at` / `fresh_until`; `UNAVAILABLE` records access failure and forces conservative stale handling, never `ABSENT_VERIFIED` or `GAP`. Timestamp-only refreshes do not create material-delta churn.

Evidence TTL/confidence is recomputed using the frozen Phase 0 policy and the existing evidence confidence ceilings. Revalidation rules are bound to the existing adaptive `RuleRegistry` but remain analysis-only; Phase 7 does not automatically fetch sources or execute third-party work.

Saturation requires zero newly material changes across source freshness, evidence confidence and comparative snapshot pivots plus no current stale/unavailable revalidation debt. The saturation marker is non-material and deduplicated by a stable state fingerprint.



## CCI Phase 8 — Roadmap Candidate Generation

Schema v18 adds exactly `cci_roadmap_candidates` and `cci_candidate_decisions` over the Phase 7 state.

```text
active GAP/PARTIAL mapping
→ evidence + freshness + contradiction readback
→ Phase 6 score blockers
→ benchmark reproducibility
→ Phase 7 material-delta identity
→ deterministic impact/cost/risk
→ existing PlannerScoring
→ existing PolicyGate (ANALYSIS_ONLY)
→ deterministic candidate identity
→ human roadmap decision
→ immutable decision + audit
→ API / Roadmap Queue readback
```

Candidate and decision tables constrain `implementation_authorized = 0`. A roadmap approval is therefore not an execution grant. Policy-blocked candidates cannot be approved, and approval fails closed when a newer material state makes the candidate stale.


## CCI Phase 9 — Intelligence UX

Phase 9 adds no persistence or API truth boundary. SQLite remains Schema v18 and the existing Phase 1–8 services remain authoritative.

```text
authenticated CCI read APIs
        ↓
per-path fail-honest read isolation
        ↓
persisted Source / Evidence / Mapping / Benchmark / Score / Delta / Candidate state
        ↓
integrated Overview + Operator Attention
        ↓
semantic state presentation
(STALE / PARTIAL / UNVERIFIED / CONTRADICTED / UNAVAILABLE / POLICY_BLOCKED)
        ↓
detailed Phase 1–8 operator panels
        ↓
human governed actions
        ↓
reload / persisted readback
```

The browser does not derive canonical confidence, mapping verdict, score, material delta, policy decision or implementation authorization. Overview counts and attention signals are presentation projections over server-owned state. Partial readback preserves successfully retrieved facts and marks missing paths explicitly instead of normalizing them to empty/absent.

Performance hardening is deliberately bounded: independent reads run concurrently, a load generation prevents stale refresh overwrite, and ontology/mapping filters use focused read paths. Keyboard-native internal navigation and responsive containment are frontend concerns only and do not alter CCI semantics.


## CCI v1 canonical release boundary — v1.11.0

The Phase 10 release keeps SQLite at Schema v18 and introduces no new CCI runtime truth. The complete CCI persistence chain is additive from the v1.10.1 / Schema v10 baseline through v18.

```text
v1.10.1 / Schema v10 baseline
→ v11 sources/revisions
→ v12 ontology
→ v13 claims/evidence/contradictions
→ v14 mappings
→ v15 benchmarks
→ v16 scores/snapshots
→ v17 material deltas
→ v18 roadmap candidates/decisions
→ backup / verify / restore exact readback
→ CI-tested source SHA
→ v1.11.0 tag + GitHub Release
→ SBOM + container digest + provenance manifest
→ downloaded release-asset checksum readback
→ Google Drive canonical readback
```

Phase 10 does not broaden worker authorization, mutate OVP 17/17 semantics, or turn roadmap acceptance into execution authority. The release workflow binds the immutable tag and GitHub Release target to the exact CI-tested source SHA and re-downloads all provenance assets before declaring release success.
