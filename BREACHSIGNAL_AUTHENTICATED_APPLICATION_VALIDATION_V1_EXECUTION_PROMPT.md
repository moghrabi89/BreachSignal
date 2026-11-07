# BreachSignal — Authenticated Application Validation v1
## Full Professional Execution Prompt

**Program Status:** PLANNING READY → IMPLEMENTATION  
**Baseline:** BreachSignal v1.3.0  
**Canonical Baseline Commit:** `0ba92d888c5edc983c9d49137766ddd0068708c6`  
**Canonical Baseline CI:** `42298992616` — `7/7 PASS`  
**Baseline Test Suite:** `279/279 PASS`  
**Baseline Coverage:** `87%` across `7,386` statements  
**Architecture:** Local-first / Single-company / Single-instance / Single-admin / SQLite / FastAPI / Docker  
**Execution Model:** Evidence-driven / Adaptive / Policy-governed / Phase-by-phase / End-to-end verified

---

# 1. Mission

Implement **BreachSignal Authenticated Application Validation v1** as the next major capability program after the canonical closure of:

- Adaptive Intelligence v1
- Application Mapping
- Authorized Validation Workers v1
- API & Authorization Validation v1
- Authenticated Execution Contexts
- Authorization Matrix & Object Identity
- BOLA / IDOR bounded validation
- BFLA bounded validation
- Session / Token Intelligence
- Conditional GraphQL authorization intelligence
- Adaptive authorization retest / saturation
- Authorization Intelligence UX

The purpose of this program is to advance BreachSignal from:

> Authenticated Context + Authorization Reasoning + Bounded Authorization Validation

toward:

> Authenticated Application Understanding + Session-aware State + Role-aware Workflow Intelligence + Bounded Authenticated Validation

without converting the platform into a blind crawler, uncontrolled browser automation framework, generic DAST engine, or destructive workflow executor.

The implementation must extend the existing BreachSignal adaptive architecture rather than bypass, duplicate, or replace it.

---

# 2. Target Operational Loop

```text
Authorized Target
    ↓
Application Mapping
    ↓
Authenticated Execution Context
    ↓
Authenticated Navigation / Crawling
    ↓
Session-aware Application State
    ↓
Role-aware Workflow Model
    ↓
State Transitions
    ↓
Evidence Graph
    ↓
Hypotheses
    ↓
Deterministic Planner
    ↓
Policy / Scope Gate
    ↓
Bounded Authenticated Validator
    ↓
New Evidence
    ↓
Material Delta
    ↓
Hypothesis Update
    ↓
Re-plan / Retest / Saturate / Close
```

No authenticated active action should execute outside this chain:

```text
Evidence
→ Hypothesis
→ Planner Candidate
→ Policy Authorization
→ Bounded Worker
→ Evidence
```

Never allow:

```text
Worker
→ arbitrary authenticated exploration
```

---

# 3. Non-Negotiable Architecture

Preserve the canonical BreachSignal architecture:

```text
Local-first
Single-company
Single-instance
Single-admin
SQLite
FastAPI
Docker
Persistent Evidence Graph
Hypothesis Engine
Deterministic Planner
Policy Gate
Material Delta
Saturation
Bounded Workers
Persistent Readback
```

Do not introduce architectural replacements unless a verified technical defect makes them necessary.

Do **not** introduce by default:

- multi-tenant SaaS architecture
- PostgreSQL / Neon
- Redis
- Celery
- Kafka
- Temporal
- Kubernetes
- Neo4j
- distributed task queues
- cloud-only dependencies
- mandatory LLM execution
- separate crawler control plane
- separate evidence database
- separate planner
- separate authorization model
- separate session store unrelated to existing AuthContext

Reuse existing primitives first.

---

# 4. Existing Foundation to Reuse

Deeply inspect and reuse where applicable:

- `ApplicationMapper`
- `SecurityPostureValidator`
- `ApiContractValidator`
- `AuthContext`
- Authorization Matrix
- Object Identity model
- `BolaValidator`
- `BflaValidator`
- `TokenObserver`
- Evidence Graph
- Hypothesis Engine
- Deterministic Planner
- Policy Gate
- Material Delta
- Saturation
- Adaptive Run Service
- request safety primitives
- target authorization
- SQLite persistence
- audit logging
- backup / restore
- frontend Adaptive Intelligence
- frontend Authorization Intelligence
- Chromium E2E fixtures and browser acceptance tests

Do not assume exact symbols or files when the real codebase differs. The current repository is authoritative.

---

# 5. Program Security Boundary

This program is strictly for:

- applications owned by the user;
- explicitly authorized applications;
- local deterministic fixtures;
- controlled staging environments;
- controlled test personas;
- controlled test sessions.

All authenticated execution must be:

- scoped;
- bounded;
- rate-limited;
- timeout-controlled;
- cancelable;
- reproducible;
- auditable;
- evidence-producing;
- explainable;
- policy-governed.

The Planner may propose. The Policy Gate authorizes. The Worker executes only what Policy explicitly permits.

---

# 6. Explicitly Forbidden Behavior

Do not implement or enable:

- credential theft;
- password brute-force;
- password spraying;
- credential stuffing;
- MFA bypass;
- session theft;
- arbitrary session replay outside explicit test contexts;
- uncontrolled form submission;
- destructive state changes;
- uncontrolled POST / PUT / PATCH / DELETE execution;
- blind endpoint guessing;
- blind parameter guessing;
- unrestricted browser crawling;
- unrestricted authenticated crawling;
- privilege escalation automation;
- payload spraying;
- injection testing;
- exploit execution;
- business-logic exploitation;
- denial-of-service behavior;
- persistence on target systems;
- stealth / evasion behavior.

Those capabilities belong to later, explicitly governed programs if approved.

---

# 7. Permanent Evidence Semantics

```text
Authenticated visibility != authorization to mutate
Different page != privilege escalation
Different DOM != authorization bypass
Role-specific UI != backend authorization proof
Hidden UI control != protected backend operation
Successful navigation != workflow vulnerability
HTTP 200 != proof of unauthorized access
HTTP 403 != proof the complete authorization boundary is correct
Session expiry != correct logout semantics without evidence
CSRF token presence != CSRF protection
Missing CSRF token != exploitable CSRF without evidence
Form existence != safe mutation authorization
Different response != finding
Observation != Finding
Hypothesis != Finding
Planner Decision != Permission
Policy Blocked != Secure
TIMEOUT != CLEAN
QUERY_FAILED != ABSENT
SKIPPED != PASS
PARTIAL != COMPLETE
AI inference != evidence
```

All findings must be supported by evidence appropriate to the specific claim.

---

# 8. Program Terminology

## Authenticated Navigation
Navigation executed under an explicitly supplied, authorized application persona. It may include safe GET/HEAD/OPTIONS, browser page transitions, and same-origin route discovery. It does not imply permission for arbitrary mutation.

## Session-aware Application State
A structured representation of what the application exposes or permits under a specific authenticated context at a specific point in the workflow.

## Workflow
A sequence of observed application states and transitions. Do not infer missing transitions without evidence.

## State Transition
An observed transition from one application state to another. A transition is not a vulnerability by itself.

## Authenticated Differential
A controlled comparison between two or more authorized personas or application states.

---

# 9. Core Dependency Map

```text
ApplicationMapper
        ↓
Observed Application Surface
        ↓
AuthContext / Personas
        ↓
Authenticated Application Mapper
        ↓
Session-aware State Model
        ↓
Workflow / Transition Model
        ↓
Evidence Graph
        ↓
Hypothesis Engine
        ↓
Deterministic Planner
        ↓
Policy Gate
        ↓
Authenticated Validators
        ↓
Evidence Graph
        ↓
Material Delta
        ↓
Retest / Saturation
```

Do not duplicate URL normalization, request security, scope validation, credential redaction, authentication contexts, graph storage, hypothesis storage, planner scoring, policy enforcement, audit trails, persistence, or restart readback.

---

# 10. Execution Discipline

Execute exactly **one phase at a time**.

```text
Inspect
→ Design
→ Implement
→ Test
→ Fix
→ Retest
→ Verify
→ Readback
→ Update Checklist
→ Report
→ STOP
```

Do not automatically continue to the next phase. A phase is complete only when its Definition of Done passes.

---

# 11. Phase 0 — Baseline, Architecture & Safety Freeze

## Objective
Establish a verified baseline and integration map before changing production code.

## Inspect
Deeply inspect AuthContext, Authorization Matrix, ObjectIdentity, ApplicationMapper, ApiContractValidator, TokenObserver, BOLA/BFLA validators, Evidence Graph, Hypothesis Engine, Planner, Policy Gate, Run Service, request safety primitives, target authorization, SQLite schema, frontend Adaptive Intelligence, Authorization Intelligence UI, current browser fixtures, E2E suite, backup/restore, and current documentation.

## Create
Create:

```text
BREACHSIGNAL_AUTHENTICATED_APPLICATION_VALIDATION_V1_CHECKLIST.md
```

The checklist must track Phases 0–10 and include phase status, implementation summary, tests, coverage, warnings, security, frontend, persistence, readback, and Definition of Done.

## Baseline Gates
Verify the current canonical baseline still passes:

```text
279/279 tests
coverage >= 80%
Python 3.11
Python 3.12
Python 3.13
compileall
Ruff
MyPy
Bandit
pip-audit
secret checks
SBOM
Chromium E2E
Container build
```

## Required Architecture Decisions
Freeze authenticated navigation contract, session-state model, workflow-state model, state-transition model, mutation boundary, authenticated crawling bounds, persona comparison model, CSRF/session observation semantics, planner action families, policy classes, stop conditions, and persistence model.

## Definition of Done
- baseline verified;
- architecture mapped;
- no unnecessary parallel subsystem proposed;
- safety rules documented;
- checklist created;
- dependency map documented;
- zero regressions.

Then STOP.

---

# 12. Phase 1 — Authenticated Navigation & Session Contracts

## Objective
Create first-class contracts for authenticated application navigation while reusing `AuthContext`.

Introduce or extend concepts equivalent to:

```text
AuthenticatedNavigationContext
NavigationRequest
NavigationResult
SessionState
SessionBoundary
AuthenticatedPageState
NavigationEvidence
```

## Required Capabilities
Support anonymous and authenticated test personas, session cookie contexts, bearer-token contexts, same-origin enforcement, explicit target binding, expiration checks, safe header construction, credential redaction, bounded redirect handling, session provenance, and request class classification.

## Session Safety
Never persist raw credentials merely to support restart persistence. Persist only safe metadata, hashes/fingerprints where justified, expiration data, provenance, and redacted state.

## Tests
Test same-origin enforcement, cross-origin auth leakage prevention, expired contexts, anonymous context, malformed context, redirect boundaries, secret redaction, logging safety, and persistence/readback where applicable.

## Definition of Done
Authenticated navigation contracts exist, reuse AuthContext, do not leak credentials, and cannot escape target scope.

STOP.

---

# 13. Phase 2 — Authenticated Application Mapper

## Objective
Extend application understanding into authenticated states.

Possible output:

```text
AuthenticatedRoute
AuthenticatedPage
AuthenticatedEndpoint
AuthenticatedForm
AuthenticatedLink
AuthenticatedResourceReference
RoleVisibleElement
SessionBoundResource
```

## Discovery Sources
Use safe evidence from observed links, browser navigation, mapped routes, OpenAPI, application scripts already in scope, server redirects, previously observed resources, and authorized fixture data. Do not brute-force endpoints.

## Crawl Bounds
Enforce same-origin by default, max pages, max depth, max requests, max redirects, max response size, total timeout, per-request timeout, cancellation, duplicate suppression, and canonical URL normalization.

## Mutation Boundary
Forms and mutation-capable operations may be inventoried but not submitted by default. Record `FORM_OBSERVED`, `MUTATION_CAPABLE_OPERATION`, and `ACTION_REQUIRES_POLICY` rather than executing.

## Definition of Done
Authenticated mapping produces bounded, persistent, evidence-backed topology without mutation.

STOP.

---

# 14. Phase 3 — Workflow & State-Transition Model

## Objective
Represent authenticated application workflows and state transitions.

Introduce concepts equivalent to:

```text
ApplicationState
Workflow
WorkflowNode
WorkflowTransition
TransitionTrigger
TransitionExpectation
TransitionObservation
```

## Rules
Do not infer transitions solely from labels. Do not assume a button is executable because it is visible. Do not assume hidden controls imply denied backend operations. Track observed, inferred, unverified, blocked, and failed states separately.

## Transition Identity
Transitions should include persona/context, source state, destination state, HTTP/navigation class, observed route, evidence IDs, mutation classification, and policy requirement.

## Definition of Done
Workflows and state transitions are evidence-backed and survive persistence/readback.

STOP.

---

# 15. Phase 4 — Evidence Graph & Hypothesis Integration

## Objective
Integrate authenticated application intelligence into the Evidence Graph and Hypothesis Engine.

Add or extend observations such as:

```text
AUTHENTICATED_ROUTE_OBSERVED
AUTHENTICATED_PAGE_OBSERVED
ROLE_VISIBLE_RESOURCE
SESSION_BOUND_RESOURCE
WORKFLOW_STATE_OBSERVED
WORKFLOW_TRANSITION_OBSERVED
MUTATION_CAPABLE_ACTION_OBSERVED
CSRF_CONTROL_OBSERVED
SESSION_BOUNDARY_OBSERVED
AUTHENTICATED_DIFFERENTIAL
```

Potential hypotheses:

```text
ROLE_VISIBILITY_REQUIRES_VALIDATION
SESSION_BOUNDARY_REQUIRES_VALIDATION
WORKFLOW_TRANSITION_REQUIRES_VALIDATION
CSRF_BOUNDARY_REQUIRES_VALIDATION
STATE_DEPENDENT_AUTHORIZATION_REQUIRES_VALIDATION
AUTHENTICATED_SURFACE_CHANGED
```

Do not auto-promote these to findings.

## Definition of Done
Authenticated application observations produce deterministic hypotheses while preserving `Observation != Hypothesis != Finding`.

STOP.

---

# 16. Phase 5 — Planner & Policy Integration

## Objective
Teach the deterministic planner to reason about authenticated application-state validation.

Possible planner actions:

```text
MAP_AUTHENTICATED_SURFACE
COMPARE_ROLE_VISIBILITY
VALIDATE_SESSION_BOUNDARY
VALIDATE_STATE_TRANSITION
VALIDATE_CSRF_BOUNDARY
RETEST_AUTHENTICATED_DELTA
```

## Planner Scoring
Consider evidence strength, persona availability, session freshness, transition confidence, material delta, novelty, prior yield, repetition, execution cost, mutation risk, and policy eligibility.

## Policy Gate
Policy must evaluate target, persona/context, route, method, workflow state, transition, mutation class, expected impact, request budget, prior evidence, and scope. Default policy must block uncontrolled mutation.

## Definition of Done
Planner can propose authenticated validation; Policy independently authorizes or blocks execution.

STOP.

---

# 17. Phase 6 — Role-aware Authenticated Differential Validator

## Objective
Implement controlled comparisons between explicitly authorized personas.

Example:

```text
Persona A
→ Known route/resource
→ observed state

Persona B
→ same known route/resource
→ differential observation
```

Analyze page availability, route availability, resource visibility, response classification, stable identifiers, meaningful protected content, navigation transitions, and authorization behavior.

## Rules
Do not enumerate unknown resources, generate arbitrary IDs, guess privileged paths, use status-code differences alone as proof, or convert UI differences directly into backend findings.

## Stop-on-proof
Once sufficient evidence exists for the current hypothesis, stop redundant validation.

## Outcome States

```text
NOT_TESTED
POLICY_BLOCKED
INSUFFICIENT_EVIDENCE
EXPECTED_DIFFERENTIAL_OBSERVED
UNEXPECTED_VISIBILITY_OBSERVED
UNEXPECTED_ACCESS_OBSERVED
REQUIRES_REVIEW
CONFIRMED
```

## Definition of Done
Role-aware differential validation is bounded, deterministic, evidence-backed, and fixture-tested.

STOP.

---

# 18. Phase 7 — Session / CSRF / State Boundary Validation

## Objective
Validate selected authenticated application boundaries without broad exploitation.

## Session Observations
Assess session continuity, expiration behavior, logout invalidation evidence, cookie security, same-origin boundaries, context isolation, and post-logout access behavior in controlled fixtures. Do not claim logout correctness from UI disappearance alone.

## CSRF Observations
Observe anti-CSRF token presence, token placement, same-site cookies, mutation classification, and origin/referrer policies where applicable. Do not claim CSRF vulnerability solely because a token is absent.

## State Boundary Validation
Use deterministic local fixtures to validate whether known workflow states enforce expected transitions. Do not execute destructive workflow transitions against arbitrary external systems.

## Definition of Done
Session, CSRF, and state-boundary intelligence is represented and validated safely without entering full business-logic exploitation.

STOP.

---

# 19. Phase 8 — Adaptive Loop, Material Delta & Targeted Retest

## Objective
Prove adaptive authenticated behavior over multiple runs.

## Run A — Initial Authenticated Mapping

```text
AuthContext
→ Authenticated Mapping
→ Workflow States
→ Evidence
→ Hypothesis
→ Planner
→ Policy
→ Bounded Validation
→ Evidence Commit
→ Re-plan
```

## Run B — No Material Delta

```text
same personas
same sessions
same routes
same states
same transitions
same authorization behavior
        ↓
repetition penalty
        ↓
no redundant work
        ↓
SATURATED
```

## Run C — Material Authenticated Delta
Possible changes: new authenticated route, new role-visible resource, changed workflow transition, changed session behavior, changed CSRF control, changed authorization outcome.

Expected:

```text
Material Delta
→ targeted hypothesis reopen
→ targeted worker selection
→ bounded retest
```

Do not replay the entire authenticated crawl when only one bounded branch changed unless required by the dependency graph.

## Cross-run State
Persist/use where appropriate:

```text
last_authoritative_at
last_material_change
last_authenticated_map_at
last_workflow_change
last_validation_result
yield_history
repetition_count
staleness
```

## Definition of Done
Adaptive execution demonstrably changes based on prior evidence and authenticated material delta.

STOP.

---

# 20. Phase 9 — Frontend Authenticated Application Intelligence UX

## Objective
Expose authenticated application intelligence clearly and safely.

Recommended subsections:

### Authenticated Context Summary
Show persona, context type, status, target, role hint, expiration, provenance. Never show raw tokens or credentials.

### Authenticated Surface
Show authenticated routes, role-visible pages, session-bound resources, mapped forms/actions, and mutation classification.

### Workflow State
Show states, transitions, persona, evidence, and verified/inferred status.

### Differential Observations
Show Persona A, Persona B, route/resource, observed difference, evidence, and interpretation state.

### Planner / Policy
Show candidate, reason, score, policy result, execution result, and stop reason.

### Material Delta
Show added routes, removed routes, changed state transitions, changed visibility, changed session controls, and targeted retest reason.

## Frontend Rules
Mandatory: safe DOM rendering, no secrets, no token leakage, no hidden sensitive metadata, RTL-safe layout, responsive behavior, keyboard accessibility where appropriate, zero console errors, explicit empty/loading/error states, and evidence source labels.

## Browser E2E
Add dedicated assertions for the new authenticated application intelligence UI. Do not rely only on the previous browser smoke test.

## Definition of Done
Every major new authenticated application capability is visible, explainable, safe, responsive, and directly exercised by browser acceptance tests.

STOP.

---

# 21. Phase 10 — Hardening, Non-Regression & Final Closure

## Objective
Perform complete program-level acceptance.

Build a capability traceability matrix:

```text
Capability
↔ Backend
↔ API / Service
↔ Persistence
↔ Evidence Graph
↔ Planner
↔ Policy
↔ Frontend
↔ Tests
```

No orphan capability should remain.

---

# 22. Required Quality Gates

Run all project gates supported by the environment.

At minimum:

```bash
python -m compileall -q backend tests
ruff check backend tests
mypy --ignore-missing-imports backend
coverage run -m unittest discover -s tests -v
coverage report -m
coverage report --fail-under=80
pip-audit -r requirements.txt
bandit -r backend -q -ll
```

Also require secret checks, SBOM generation, Browser E2E Chromium, container build, SQLite integrity, foreign-key integrity, restart/readback, clean environment installation, backup/verify/restore, frontend console audit, authenticated UI assertions, and security regression matrix.

Do not lower existing quality thresholds. Do not add coverage exclusions solely to preserve percentage. Do not suppress real warnings. Fix root causes.

---

# 23. Security Regression Matrix

Explicitly verify no regression in:

```text
Authentication
Admin Sessions
API Keys
RBAC
CSRF
Rate Limiting
SSRF Protection
Request Size Limits
Safe Redirect Handling
Target Authorization
AuthContext
Authorization Matrix
BOLA Validator
BFLA Validator
TokenObserver
GraphQL conditional intelligence
ApplicationMapper
SecurityPostureValidator
ApiContractValidator
Evidence Graph
Hypothesis Engine
Planner
Policy Gate
Material Delta
Saturation
Audit Chain
Webhook Security
DLQ
Backup / Restore
STIX
TAXII
HIBP
DNS
Certificate Transparency
Surface OSINT
urlscan
GitHub collector
Stealer ingestion
Frontend
Browser E2E
Docker
```

---

# 24. Required Deterministic Test Application

Create or extend a local controlled fixture representing at minimum:

```text
Anonymous Persona
Standard User A
Standard User B
Privileged User
Administrator Test Persona
```

Include deterministic application states such as:

```text
/login
/dashboard
/profile
/orders
/orders/{known-id}
/settings
/admin-view
```

and workflow states such as:

```text
Draft
Review
Approved
```

All objects and transitions must be explicitly seeded. No blind enumeration.

The fixture should allow deterministic testing of role visibility, session state, workflow transitions, CSRF observations, authenticated material delta, targeted retest, and frontend readback.

---

# 25. Public Target Policy

Public domains may only be used for passive or harmless validation such as GET, HEAD, OPTIONS, DNS, TLS, headers, and safe public application mapping.

Do not perform authenticated application validation on arbitrary public systems.

Authenticated state validation must use local fixtures, user-owned applications, or explicitly authorized staging/test environments.

---

# 26. Mutation Boundary

Classify operations as:

```text
READ_ONLY
SAFE_NAVIGATION
STATE_OBSERVATION
MUTATION_CAPABLE
DESTRUCTIVE
UNKNOWN
```

Default policy:

```text
READ_ONLY → potentially eligible
SAFE_NAVIGATION → potentially eligible
STATE_OBSERVATION → potentially eligible
MUTATION_CAPABLE → blocked unless explicitly authorized
DESTRUCTIVE → blocked
UNKNOWN → blocked
```

Do not weaken this default merely to increase coverage.

---

# 27. Failure Semantics

Use explicit states such as:

```text
AUTH_CONTEXT_EXPIRED
AUTH_CONTEXT_INVALID
SESSION_EXPIRED
SESSION_INVALIDATED
NAVIGATION_FAILED
REQUEST_FAILED
TIMEOUT
POLICY_BLOCKED
TARGET_OUT_OF_SCOPE
CROSS_ORIGIN_BLOCKED
MUTATION_BLOCKED
STATE_UNKNOWN
TRANSITION_UNKNOWN
INSUFFICIENT_EVIDENCE
LIMIT_REACHED
CANCELLED
PARTIAL
```

Never convert them into PASS, CLEAN, SECURE, or ABSENT without evidence.

---

# 28. Saturation Rules

Stop authenticated execution when no new authenticated surface appears, no new workflow state appears, no material transition changes occur, repeated comparisons produce no new evidence, all eligible hypotheses are resolved/deferred/blocked, execution budget is exhausted, policy blocks remaining actions, required auth context is unavailable/expired, or authoritative evidence remains fresh.

Persist an explicit stop reason.

---

# 29. Persistence & Restart Requirements

Strategically relevant state must survive restart, including authenticated context metadata, authenticated route inventory, session-state metadata, workflow states, workflow transitions, role visibility observations, evidence links, hypotheses, planner decisions, policy decisions, validation outcomes, material delta, and saturation state.

Never persist raw credentials merely to satisfy restart persistence.

---

# 30. Explainability Requirements

Every authenticated application conclusion should answer:

```text
Which target was involved?
Which persona/context was used?
Which application state was observed?
Which route/resource was involved?
Which workflow transition was evaluated?
What was expected?
What happened?
What evidence supports the conclusion?
What evidence contradicts it?
Why did Planner select this action?
Why did Policy allow or block it?
Why did execution stop?
What changed since the prior run?
```

If the platform cannot answer these questions, the feature is incomplete.

---

# 31. Performance & Bounds

Introduce conservative limits for authenticated pages, crawl depth, redirects, requests per context, requests per route, workflows, states, transitions, personas, planner iterations, worker executions, response size, per-request timeout, per-worker timeout, and total run duration.

All limits should be configurable but safe by default.

---

# 32. Audit Requirements

Every active authenticated action should record:

```text
timestamp
target
persona/context ID
route
operation
workflow state
transition
planner decision
policy decision
worker
request class
mutation class
result
evidence IDs
duration
stop condition
```

Never log raw passwords, bearer tokens, session secrets, or API keys.

---

# 33. AI / LLM Boundary

Do not introduce mandatory LLM behavior.

AI may summarize, suggest, or prioritize, but:

```text
AI may NOT authorize execution
AI may NOT bypass Policy
AI output is NOT evidence
AI output is NOT confirmation
```

Deterministic behavior remains canonical.

---

# 34. Program Completion Criteria

The program may be marked `CLOSED / PASS` only when all of the following are true:

- authenticated navigation contracts implemented;
- safe session-aware execution implemented;
- authenticated application mapping implemented;
- workflow/state-transition model implemented;
- Evidence Graph integration complete;
- hypotheses implemented;
- Planner integration complete;
- Policy integration complete;
- role-aware differential validator operational;
- session boundary observations operational;
- CSRF boundary observations operational;
- mutation guard enforced;
- adaptive Run A/B/C proven;
- authenticated Material Delta proven;
- targeted retest proven;
- saturation proven;
- persistence/readback proven;
- frontend Authenticated Application Intelligence complete;
- dedicated Browser E2E assertions pass;
- no credential leakage;
- no uncontrolled mutation;
- coverage threshold passes;
- all compatible tests pass;
- security gates pass;
- Browser E2E passes;
- container build passes;
- warnings = 0;
- no known blocking regressions;
- final readback passes.

---

# 35. Required Final Acceptance Scenario

```text
Fresh Environment
    ↓
Initialize Database
    ↓
Authenticate BreachSignal Admin
    ↓
Register Authorized Test Application
    ↓
Create Explicit Test Personas
    ↓
Establish Authenticated Contexts
    ↓
Initial Application Mapping
    ↓
Authenticated Mapping
    ↓
Build Session-aware Application State
    ↓
Build Workflow / Transition Model
    ↓
Commit Evidence
    ↓
Generate Hypotheses
    ↓
Planner Selection
    ↓
Policy Authorization
    ↓
Bounded Authenticated Differential Validation
    ↓
Evidence Persistence
    ↓
Frontend Rendering
    ↓
Restart Application
    ↓
Readback
    ↓
Run Again Without Changes
    ↓
Saturation / Reduced Work
    ↓
Introduce Controlled Authenticated Delta
    ↓
Targeted Revalidation
    ↓
Backup
    ↓
Verify
    ↓
Restore
    ↓
Final Readback
```

---

# 36. Phase Reporting Contract

At the end of each phase report:

```text
Phase:
Status:

Implemented:
Architecture:
Backend:
Frontend:
Persistence:
Evidence Graph:
Hypotheses:
Planner:
Policy:
Safety:
Tests:
Coverage:
Security:
Warnings:
Readback:
Defects Found:
Defects Fixed:
Remaining Limitations:

Definition of Done:
PASS / BLOCKED / FAILED

Next Phase:
```

Then STOP. Do not continue automatically.

---

# 37. Final Program Report

At closure produce:

```text
Program:
Version:
Architecture:

Phase Matrix:
0 → 10

Capabilities Implemented:

Authenticated Navigation:
Session-aware State:
Authenticated Application Mapping:
Workflow Modeling:
State Transitions:
Role-aware Differential Validation:
Session Boundary Validation:
CSRF Boundary Validation:
Evidence Graph:
Hypothesis Engine:
Planner:
Policy:
Adaptive Loop:
Material Delta:
Saturation:
Frontend:
Persistence:
Restart Readback:

Tests:
Coverage:
Python Matrix:
MyPy:
Ruff:
Security Gates:
SBOM:
Browser E2E:
Container:
Warnings:

Regression Audit:
Evidence Integrity Audit:
Mutation Boundary Audit:
Defects Found & Fixed:
Known Limitations:
Final Readback:

FINAL STATUS:
PASS / BLOCKED / FAILED
```

---

# 38. Strategic Discipline

Do not optimize for maximum code volume.

Optimize for:

```text
Correctness
Evidence Integrity
Architectural Reuse
Session Safety
Credential Isolation
Determinism
Explainability
Policy Governance
Bounded Execution
Non-Regression
Operational Closure
```

A smaller authenticated mapper integrated into the adaptive loop is better than a large uncontrolled crawler.

---

# 39. Maturity Path

```text
L0 — Passive Intelligence
    ↓
L1 — Safe Validation
    ↓
L2 — Active Authorization & Authenticated Application Validation
    ↓
L3 — Controlled Exploitability Validation
    ↓
L4 — Retest / Regression / Closure
```

This program strengthens `L2`.

Do not prematurely implement generic SQLi, XSS exploitation, SSTI, SSRF exploitation, LFI/RFI, command injection, business-logic exploitation, or controlled exploit proof.

---

# 40. Post-Program Sequence

```text
Authenticated Application Validation v1
    ↓
DAST & Injection Validation v1
    ↓
Business Logic Intelligence & Validation v1
    ↓
Controlled Exploit Validation v1
    ↓
Continuous Retest & Closure
```

Do not merge future programs into the current one merely because the architecture can support them.

---

# 41. North-Star Alignment

```text
Discovery
→ Application Understanding
→ Authenticated Application Understanding
→ Evidence
→ Hypotheses
→ Adaptive Planning
→ Authorization / Scope Policy
→ Targeted Validation
→ Evidence
→ Material Delta
→ Re-plan
→ Retest
→ Closure
```

Strategic objective:

```text
OVP Functional Parity
+
BreachSignal Local-first Architecture
+
Adaptive Evidence-driven Intelligence
+
Policy-governed Execution
+
Persistent Memory
+
Explainable Retest / Closure
```

Functional parity does not require copying OVP infrastructure. It requires implementing validated equivalent capability classes inside BreachSignal's architecture.

---

# 42. Start Instruction

Begin with:

```text
PHASE 0 — Baseline, Architecture & Safety Freeze
```

First inspect the current project deeply.

Do not assume implementation details from this prompt if the real code differs. The current codebase is authoritative.

Establish the actual integration points, contracts, persistence model, frontend surfaces, test structure, policy boundaries, and browser acceptance capabilities.

Then:

1. execute Phase 0 completely;
2. run all required baseline gates;
3. fix any verified Phase 0 defects;
4. read back the result;
5. update the program checklist;
6. report Phase 0;
7. STOP.

Do not begin Phase 1 until explicitly instructed.
