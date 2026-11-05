# BreachSignal Adaptive Intelligence v1 — Execution Plan

**Project:** BreachSignal  
**Target branch:** `feature/breachsignal-adaptive-intelligence-v1`  
**Base branch:** `main`  
**Execution model:** Local-first / Single-company / Single-instance / Single-admin / SQLite / FastAPI / Docker  
**Plan status:** Canonical execution plan  
**Primary goal:** Add a deterministic, inspectable adaptive-intelligence layer on top of the existing BreachSignal collectors without turning the project into a SaaS platform or a full offensive-security platform.

---

## 1. Mission

Transform BreachSignal from a fixed collector pipeline:

```text
Request
→ Collectors
→ Findings
→ Risk
→ Store
```

into a state-aware adaptive pipeline:

```text
Adaptive Run
→ Observations
→ Normalization
→ Evidence Graph
→ Hypotheses
→ Candidate Actions
→ Policy Gate
→ Planner Decision
→ Existing Collector
→ New Evidence
→ Recalculation
→ Saturation / Next Action
→ Commit / Readback
```

The existing collectors remain the execution engines for this version.  
This plan builds the decision, evidence, hypothesis, and planning layers around them.

---

# 2. Non-Negotiable Architecture Boundaries

The following architecture is frozen for this program:

```text
Local-first
Single-company
Single-instance
Single-admin
SQLite
FastAPI
Docker
Existing frontend stack
```

Do **not** introduce during this plan:

- Neon / PostgreSQL.
- Temporal / Redis / Kafka / NATS.
- Kubernetes.
- Multi-tenant SaaS.
- Organization switching.
- Public registration.
- Complex IAM / enterprise RBAC.
- Nuclei / ZAP integration.
- BOLA / BFLA offensive validation.
- JWT attack modules.
- Business-logic exploitation.
- Multi-persona credential execution.
- L3 exploit validation.
- A new cloud deployment architecture.
- A new frontend framework unless required by an existing compatible build.

These items belong to later programs after the Adaptive Core is proven.

---

# 3. Repository and Branch Policy

## 3.1 Branch creation

Start from the latest green `main`.

Create:

```text
feature/breachsignal-adaptive-intelligence-v1
```

Do not develop directly on `main`.

## 3.2 First commit — mandatory

The **first commit on the feature branch** must contain only the execution-governance files:

```text
/BREACHSIGNAL_ADAPTIVE_INTELLIGENCE_V1_EXECUTION_PLAN.md
/BREACHSIGNAL_ADAPTIVE_INTELLIGENCE_V1_CHECKLIST.md
```

Recommended commit:

```text
docs: add adaptive intelligence v1 execution plan
```

Do not begin implementation before these files exist on the feature branch.

## 3.3 Commit economy

Use the minimum number of commits that still preserves meaningful rollback boundaries.

Default policy:

- one commit per normal-size phase;
- split only a genuinely large phase into 2–3 coherent commits;
- no commit for tiny intermediate fixes when they belong to the same phase;
- do not create “test fix”, “lint fix”, “cleanup 2”, “cleanup 3” commit spam;
- final integration cleanup may be a single dedicated commit if necessary.

Every commit must leave the branch in a coherent state.

## 3.4 CI economy

CI budget is limited.

Therefore:

- run compatible validation locally before pushing;
- do not push after every small edit;
- push once per completed phase whenever practical;
- avoid repeated CI runs for trivial formatting;
- do not rerun identical failed CI without changing the cause;
- run the full CI only when a phase is ready for its acceptance gate;
- final merge requires one fully green authoritative CI run.

---

# 4. Test and Warning Policy

A phase is successful only when:

1. all tests compatible with the current execution environment pass;
2. type checking passes where supported;
3. lint/static checks pass where supported;
4. the project has **zero warnings** in the supported validation path;
5. regressions introduced by the phase are fixed;
6. existing warnings discovered during the phase must also be resolved even if they predate the phase;
7. incompatible tests/tools are documented with:
   - test/tool name;
   - reason it cannot run;
   - environment limitation;
   - expected execution environment;
   - whether an equivalent check was run.

An incompatible test does **not** fail a phase when the incompatibility is genuine, documented, and unrelated to a product defect.

Never:

- disable a valid test merely to obtain green status;
- lower coverage thresholds to make CI pass;
- silence warnings without understanding them;
- add broad exclusions instead of fixing the cause;
- convert a security gate to informational mode without explicit documentation.

---

# 5. Merge and CI Policy

BreachSignal remains a local-first FastAPI/Docker product.

Repository CI is the authoritative remote acceptance gate for every phase.

For each phase:

1. complete all compatible local validation before push;
2. push the completed phase only when it is ready for authoritative CI;
3. require the repository CI associated with the phase commit/PR to complete successfully;
4. do not mark the phase `PASS` until CI result readback is green;
5. after all phase gates and final CI succeed, merge the feature branch directly into `main`.

The authoritative merge gates are:

```text
Compatible local checks
+ Repository CI = PASS
+ Docker/container verification through the supported validation path
```

A phase with failed, cancelled, missing, or unresolved required CI is not `PASS`.

---

# 6. Canonical Adaptive Contracts

The implementation must introduce explicit typed contracts for:

```text
AdaptiveRun
Observation
Entity
Relationship
EvidenceLink
Hypothesis
PlannerCandidate
PlannerDecision
ExecutionPolicy
PlannerTrace
```

Minimum semantics:

## Observation

Represents a normalized fact emitted by a collector or derived from evidence.

Must retain:

```text
id
run_id
target_id
source
source_version
observation_type
subject_entity_id
payload
confidence
provenance
observed_at
dedupe_key
```

## Entity

Canonical object known to BreachSignal.

Initial entity types should stay small:

```text
DOMAIN
HOST
IP
SERVICE
TECHNOLOGY
ENDPOINT
CERTIFICATE
FINDING
```

Do not create a giant ontology in v1.

## Relationship

Examples:

```text
DOMAIN → RESOLVES_TO → IP
DOMAIN → HAS_ENDPOINT → ENDPOINT
HOST → EXPOSES → SERVICE
ENDPOINT → USES → TECHNOLOGY
HYPOTHESIS → AFFECTS → ENTITY
```

## Hypothesis

Required states:

```text
OPEN
SUPPORTED
WEAKENED
CONTRADICTED
CONFIRMED
REJECTED
SATURATED
```

A hypothesis must never become `CONFIRMED` from LLM output alone.

## PlannerCandidate

A possible next action, not yet authorized for execution.

Minimum fields:

```text
candidate_id
run_id
rule_id
target_entity_id
action_type
collector_id
priority_score
expected_value
estimated_cost
risk_class
required_policy
rationale
```

## PlannerDecision

Records the actual decision:

```text
selected / skipped / blocked / deferred / saturated
```

It must preserve:

```text
candidate
trigger
evidence
score
policy result
reason
selected collector/action
result reference
state change
```

## ExecutionPolicy

For v1 keep it simple:

```text
LOCAL_SAFE
```

The policy governs only existing safe collectors.

No destructive or exploit-validation action belongs to this plan.

---

# 7. Dependency Map

```text
Phase 0 — Baseline & Governance
        |
        v
Phase 1 — Adaptive Contracts + DB Schema
        |
        v
Phase 2 — Observation Normalization + Evidence Graph
        |
        v
Phase 3 — Hypothesis Engine
        |
        v
Phase 4 — Deterministic Planner
        |
        v
Phase 5 — Adaptive Run Loop + Saturation
        |
        +--------------------+
        |                    |
        v                    v
Phase 6 — Backend API     Phase 7 — Frontend
        |                    |
        +----------+---------+
                   |
                   v
Phase 8 — Hardening, Tests, Docs, Final Integration
                   |
                   v
Final CI / Docker
                   |
                   v
Merge → main
```

No phase may depend on a later phase.

---

# 8. Phase 0 — Baseline, Governance & Execution Freeze

## Goal

Create the implementation branch, persist the canonical plan/checklist, and freeze the exact baseline before code changes.

## Backend

No functional changes.

Record:

- base `main` commit SHA;
- current schema version;
- existing API surface;
- current collectors;
- current test count;
- current coverage gate;
- current CI jobs;
- Docker build status.

## Frontend

No functional changes.

Record the existing navigation and current scan/result surfaces that will later host adaptive views.

## Tests

Run only the existing compatible baseline checks.

Expected categories:

```text
compile
ruff
mypy
unit/behavioral tests
coverage
security gates
container build
browser E2E if locally compatible
```

## Documentation

Create at repository root:

```text
BREACHSIGNAL_ADAPTIVE_INTELLIGENCE_V1_EXECUTION_PLAN.md
BREACHSIGNAL_ADAPTIVE_INTELLIGENCE_V1_CHECKLIST.md
```

## Acceptance Gate

Phase passes when:

- branch created from latest green `main`;
- plan/checklist committed as first commit;
- baseline checks pass;
- zero warnings remain in compatible checks;
- unsupported checks are documented;
- no product behavior changed.

## Stop

Stop after Phase 0 and provide a concise report.

---

# 9. Phase 1 — Adaptive Contracts & SQLite Schema

## Goal

Build the persistent data foundation without changing collector behavior.

## Backend

Add typed models/contracts for:

```text
AdaptiveRun
Observation
Entity
Relationship
EvidenceLink
Hypothesis
PlannerCandidate
PlannerDecision
ExecutionPolicy
PlannerTrace
```

Add additive SQLite migration(s) for a minimal schema such as:

```text
adaptive_runs
entities
relationships
observations
evidence_links
hypotheses
hypothesis_evidence
planner_candidates
planner_decisions
planner_traces
```

Requirements:

- stable deterministic IDs where appropriate;
- foreign keys enabled;
- indexes for run/target/entity/hypothesis lookup;
- created/updated timestamps;
- provenance retained;
- no orphan evidence;
- idempotent inserts/upserts;
- migrations must preserve existing v1.0.x data.

Do not introduce another database.

## Frontend

No new UI required.

Only expose version/capability metadata if necessary for later phases.

## Tests

Add tests for:

- migration from current database;
- idempotent migration;
- FK integrity;
- stable ID generation;
- duplicate observation handling;
- no orphan relationships/evidence;
- database readback.

## Documentation

Update:

```text
docs/ARCHITECTURE.md
docs/API.md only if public contracts change
checklist
```

## Acceptance Gate

- existing functionality unchanged;
- schema migration passes on fresh and upgraded DB;
- all compatible checks pass;
- zero warnings;
- no new public planner behavior yet.

## Stop

Stop and provide a concise report.

---

# 10. Phase 2 — Observation Normalizer & Evidence Graph

## Goal

Convert existing collector outputs into durable normalized observations and graph relationships.

## Backend

Create an `ObservationNormalizer`.

Initial adapters should cover only current collectors.

Normalize, at minimum:

- Surface OSINT;
- DNS Hygiene;
- Certificate Transparency;
- GitHub live collector when enabled;
- urlscan when enabled;
- manual stealer ingest where applicable.

Create/update entities and relationships from normalized evidence.

Important rules:

- raw collector output is preserved;
- normalization must not invent evidence;
- failures remain failures, not negative findings;
- `SIMULATED` evidence remains explicitly simulated;
- stable entity identity precedes dedupe;
- repeated equivalent observations should not create graph spam.

Add graph/query service for:

```text
entities for target
relationships for entity
observations for run
evidence for hypothesis/finding
material delta since prior run
```

## Frontend

Do not build a large graph visualization.

Add only a minimal read-only “Adaptive Evidence” panel if backend contracts are stable:

- entity count;
- observation count;
- relationship count;
- material deltas.

No canvas/force-directed graph in v1.

## Tests

Add deterministic mocked tests proving:

- collector → observation normalization;
- repeated evidence dedupes correctly;
- CT subdomain creates stable domain entity;
- DNS failures do not create false absence evidence;
- simulated/live provenance survives normalization;
- graph readback matches committed state.

## Documentation

Document:

```text
Observation lifecycle
Entity identity rules
Relationship semantics
Provenance rules
```

## Acceptance Gate

Given existing collectors, the same evidence must produce deterministic entities, observations, and relationships.

All compatible checks pass with zero warnings.

## Stop

Stop and provide a concise report.

---

# 11. Phase 3 — Hypothesis Engine

## Goal

Introduce a deterministic hypothesis lifecycle on top of evidence.

## Backend

Implement:

```text
create_hypothesis
support_hypothesis
weaken_hypothesis
contradict_hypothesis
confirm_hypothesis
reject_hypothesis
saturate_hypothesis
```

Initial hypothesis types must remain limited and directly connected to current capabilities.

Examples:

```text
NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW
TECHNOLOGY_EXPOSURE_REQUIRES_CONTEXT
DNS_HYGIENE_GAP
EXTERNAL_SCAN_SIGNAL_REQUIRES_CORRELATION
SURFACE_CHANGE_REQUIRES_RETEST
```

Rules:

- evidence links are explicit;
- state transitions are validated;
- contradiction is retained, not overwritten;
- confidence changes are explainable;
- no hypothesis is confirmed only because a rule exists;
- no LLM in this phase.

## Frontend

Add a compact “Hypotheses” panel:

```text
state
type
target/entity
confidence
supporting evidence count
contradicting evidence count
last update
```

Read-only in v1 unless an existing safe analyst review pattern already exists.

## Tests

Test:

- valid/invalid state transitions;
- support vs contradiction;
- duplicate evidence;
- confidence recalculation;
- rejected/saturated hypotheses remain closed unless explicit new material evidence reopens them;
- persistence across restart.

## Documentation

Add the canonical hypothesis state machine to `docs/ARCHITECTURE.md`.

## Acceptance Gate

A hypothesis must be reconstructable from database state and evidence without relying on an in-memory object.

All compatible checks pass with zero warnings.

## Stop

Stop and provide a concise report.

---

# 12. Phase 4 — Deterministic Adaptive Planner

## Goal

Make BreachSignal choose relevant next actions from current evidence.

## Backend

Implement three simple components:

```text
RuleRegistry
PlannerScoring
PolicyGate
```

No LLM.

Initial rules should be few and testable.

Examples:

```text
CT_NEW_SUBDOMAIN
  → candidate: surface + DNS on new subdomain

TECHNOLOGY_NEW
  → candidate: targeted existing collector/recheck if relevant

DNS_QUERY_FAILURE
  → candidate: bounded retry or defer
  → never create "missing record" finding from failure

NO_MATERIAL_DELTA
  → lower priority for redundant branches

REPEATED_NO_YIELD
  → saturation candidate
```

Suggested priority model:

```text
priority =
  evidence_strength
+ novelty
+ target_criticality
+ expected_information_gain
- execution_cost
- repetition_penalty
- policy_risk
```

Keep scoring inspectable and bounded.

Persist every candidate and decision.

## Frontend

Add a compact “Planner Decisions” panel:

```text
decision
action
priority
trigger
reason
policy result
status
```

Do not expose internal secrets or raw credentials.

## Tests

Mandatory deterministic scenarios:

### Scenario A

```text
CT discovers new subdomain
→ planner selects Surface + DNS for that entity
→ unrelated collectors not selected
```

### Scenario B

```text
same state + no delta
→ redundant tests lose priority or are skipped
```

### Scenario C

```text
DNS timeout/query failure
→ retry/defer policy
→ no false "record absent" conclusion
```

### Scenario D

```text
policy blocks candidate
→ decision persists as BLOCKED
→ collector is never executed
```

## Documentation

Document every rule:

```text
rule ID
trigger
required evidence
candidate action
policy requirement
expected evidence
stop condition
```

## Acceptance Gate

Different evidence/state must produce materially different deterministic plans.

All compatible checks pass with zero warnings.

## Stop

Stop and provide a concise report.

---

# 13. Phase 5 — Adaptive Run Loop, Delta, Readback & Saturation

## Goal

Connect the planner to the existing collectors and prove a complete adaptive cycle.

## Backend

Add `AdaptiveRunService`.

Canonical lifecycle:

```text
START RUN
→ load previous target state
→ collect initial observations
→ normalize
→ update graph
→ update hypotheses
→ generate planner candidates
→ apply policy
→ execute selected existing collector action
→ normalize new evidence
→ recalculate
→ repeat while useful
→ saturation / stop
→ commit
→ readback
→ close
```

Required safety bounds:

```text
max planner iterations
max collector executions per run
max retries per collector
run timeout
per-action timeout
duplicate-action suppression
cancellation check
```

Add material-delta detection between runs.

Add saturation logic based on:

- repeated no-yield actions;
- no material delta;
- closed/rejected hypotheses;
- duplicate evidence;
- configured run bounds.

## Frontend

Extend the scan/run view to show:

```text
Adaptive Run status
iterations
new observations
material deltas
open hypotheses
selected actions
skipped/blocked actions
saturation reason
```

Keep existing scan functionality usable.

## Tests

Mandatory end-to-end deterministic proof:

### Run 1

```text
Surface → technology X
CT → subdomain A
DNS → normal

Planner:
→ prioritize Surface + DNS for subdomain A
→ avoid irrelevant repeat work
```

### Run 2

```text
same target
no material delta

Planner:
→ load prior state
→ skip redundant branches
→ mark low-yield branch SATURATED
```

### Run 3

Inject a new endpoint/technology observation representing a new capability trigger.

```text
new material observation
→ new hypothesis
→ relevant candidate activated
→ unrelated branches remain closed
```

For v1, if no existing GraphQL collector exists, do **not** invent one.  
Use a generic capability-trigger fixture or existing collector-compatible scenario to prove the state-dependent planner behavior.

## Documentation

Add run lifecycle, delta behavior, saturation, and restart behavior.

## Acceptance Gate

The same target with different persisted evidence must produce different next actions.

A second unchanged run must perform less redundant work than the first.

All compatible checks pass with zero warnings.

## Stop

Stop and provide a concise report.

---

# 14. Phase 6 — Backend API & Operational Controls

## Goal

Expose the adaptive layer cleanly without breaking existing API behavior.

## Backend

Add minimal read APIs:

```text
GET /api/adaptive/runs
GET /api/adaptive/runs/{run_id}
GET /api/adaptive/runs/{run_id}/observations
GET /api/adaptive/runs/{run_id}/hypotheses
GET /api/adaptive/runs/{run_id}/decisions
GET /api/adaptive/entities/{entity_id}
```

If an explicit adaptive-run start endpoint is needed, keep it admin/analyst protected and bounded by existing target authorization.

Do not expose raw secrets.

Reuse existing:

- auth;
- CSRF;
- rate limiting;
- audit;
- metrics;
- request ID;
- Pydantic strict models.

Add audit events for:

```text
ADAPTIVE_RUN_STARTED
PLANNER_DECISION
POLICY_BLOCK
HYPOTHESIS_STATE_CHANGED
ADAPTIVE_RUN_SATURATED
ADAPTIVE_RUN_COMPLETED
ADAPTIVE_RUN_FAILED
```

## Frontend

No additional UI beyond API integration needed in this phase.

## Tests

API authorization, validation, pagination/bounds, restart persistence, and audit provenance.

## Documentation

Update API reference and operations guide.

## Acceptance Gate

Existing public API contracts remain non-regressed.

All compatible checks pass with zero warnings.

## Stop

Stop and provide a concise report.

---

# 15. Phase 7 — Frontend Adaptive Intelligence UX

## Goal

Make adaptive behavior understandable without creating a complex analyst cockpit.

## Frontend

Add one coherent Adaptive Intelligence area.

Recommended sections:

```text
Run Summary
Material Changes
Evidence
Hypotheses
Planner Decisions
Saturation / Stop Reason
```

Requirements:

- light/current design system preserved;
- responsive mobile layout;
- PWA layout checked if PWA exists;
- no huge graph canvas;
- no hidden technical jargon without explanation;
- clear badges for LIVE / SIMULATED;
- clear distinction between:
  - evidence,
  - hypothesis,
  - planner decision,
  - confirmed finding;
- planner rationale shown in concise human-readable form;
- blocked/skipped actions visible;
- empty/loading/error states implemented.

## Backend

Only changes required to support frontend read models.

Do not leak internal planner implementation details that are not needed by UI.

## Tests

- frontend/browser smoke;
- mobile viewport;
- empty state;
- run with hypotheses;
- run with saturation;
- blocked policy action;
- no-XSS/escaping regression;
- no-console-warning gate where supported.

## Documentation

Add screenshots only if the repository already uses them; otherwise document the UX contract.

## Acceptance Gate

A user can answer from the UI:

```text
What changed?
What does BreachSignal suspect?
Why did it choose this action?
What evidence supports it?
Why did it stop?
```

All compatible checks pass with zero warnings.

## Stop

Stop and provide a concise report.

---

# 16. Phase 8 — Hardening, Non-Regression, Documentation & Release Gate

## Goal

Prove that Adaptive Intelligence v1 is complete, stable, and mergeable.

## Backend hardening

Verify:

- SQLite integrity;
- migrations;
- restart/crash recovery;
- bounded adaptive loop;
- no infinite planner recursion;
- no duplicate collector storm;
- planner cancellation;
- transaction correctness;
- audit provenance;
- metrics cardinality;
- backup/verify/restore with adaptive tables;
- no secrets in planner traces.

## Frontend hardening

Verify:

- desktop;
- mobile;
- PWA if applicable;
- loading/error/empty states;
- no console warnings;
- no layout regressions in existing main tabs.

## Full test gate

Run all compatible:

```text
python compile
ruff
mypy
unit tests
behavioral collector tests
adaptive planner tests
coverage
pip-audit
Bandit
secret scan
SBOM
browser E2E
Docker/container build
```

Coverage threshold must not be reduced.

Project must be zero warnings in the supported execution path.

## Incompatible tests

Document them in the checklist with:

```text
name
reason
environment gap
expected external runner
equivalent evidence
```

Do not fail the phase solely because a genuinely unsupported external test cannot run.

## Documentation

Final synchronization:

```text
README.md
CHANGELOG.md
docs/ARCHITECTURE.md
docs/API.md
docs/OPERATIONS.md
SECURITY.md
execution plan
checklist
```

Remove stale claims.

No documentation may claim capabilities not implemented.

## CI gate

The authoritative repository CI for the final feature-branch state must complete successfully.

```text
CI = PASS
```

Do not mark the release gate complete while any required CI job is failed, cancelled, pending, or unresolved.

## Final Acceptance Gate

The feature branch is mergeable only when:

- all compatible checks PASS;
- zero warnings;
- required coverage maintained;
- adaptive deterministic proof PASS;
- no existing BreachSignal behavior regressed;
- Docker build PASS;
- repository CI PASS;
- docs synchronized;
- checklist complete;
- branch diff reviewed;
- no secret/config leakage.

Then merge directly into:

```text
main
```

Do not merge a partially green branch.

## Stop

After merge, provide one concise final report and stop.

---

# 17. Non-Regression Boundaries

The following capabilities must remain intact throughout all phases:

```text
Single-instance architecture
Local administrator setup/login
Argon2id password handling
Session security
CSRF
API-key hashing/rotation/revocation
Persistent scan jobs
Crash recovery
DNS evidence correctness
Surface-header correctness
Stealer raw URL preservation
Threat-actor bounded matching
Privacy-aware urlscan behavior
STIX 2.1 validation
Audit initiated_by / executed_by
Metrics cardinality controls
SSRF protection
Webhook HMAC/replay protection
Strict Pydantic validation
SQLite WAL/FK/integrity
Backup/verify/restore
Docker hardening
Existing browser behavior
```

A phase that regresses any of these fails.

---

# 18. Definition of Done

BreachSignal Adaptive Intelligence v1 is complete only when the repository proves:

```text
Observation != Finding
Hypothesis != Finding
Planner Decision != Finding
LLM suggestion != Confirmation
```

and:

```text
same target + different evidence
→ different justified next action
```

and:

```text
same target + no material delta
→ less redundant work
→ saturation / branch closure
```

and every adaptive decision has:

```text
trigger
evidence
rule/scoring source
policy result
rationale
selected/skipped action
result
state change
```

The final system remains:

```text
Local-first
Single-company
Single-instance
Single-admin
SQLite
FastAPI
Docker
```

---

# 19. Checklist Update Protocol

`BREACHSIGNAL_ADAPTIVE_INTELLIGENCE_V1_CHECKLIST.md` is the persisted execution state.

After each phase update:

```text
Status
Commit SHA(s)
Changed files
Tests run
Tests passed
Warnings
Coverage
CI status
CI status/readback
Known limitations
Acceptance gate result
Next phase
```

Allowed phase states:

```text
NOT_STARTED
IN_PROGRESS
BLOCKED
PASS
```

A phase must not be marked `PASS` before readback of the actual commit and test results.

---

# 20. Executor Operating Rule

For every phase:

1. read this plan and the checklist;
2. confirm current branch and persisted state;
3. implement only the current phase;
4. run compatible local checks before push;
5. fix all warnings, including pre-existing warnings encountered by the gate;
6. use the minimum sensible commits;
7. push only when the phase is ready for CI;
8. verify CI/readback;
9. update the checklist;
10. stop;
11. return a short report containing:
   - phase;
   - result;
   - commit(s);
   - tests/gates;
   - warnings;
   - next phase.

Do not automatically continue into the following phase.

---

# Final Execution Principle

**Build the adaptive brain before expanding the offensive surface.**

BreachSignal v1 of this program succeeds when the platform can make deterministic, state-aware, evidence-backed decisions using its existing safe collectors — not when it contains more scanners.