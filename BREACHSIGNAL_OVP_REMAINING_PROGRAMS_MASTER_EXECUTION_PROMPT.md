# BreachSignal — OVP Remaining Programs Master Execution Prompt
## Business Logic Validation → Controlled Exploitability → Continuous Retest & Closure → Full OVP Functional Parity Review

**Current Canonical Baseline:** BreachSignal v1.5.0  
**Release Commit:** `d9d858cca59f3d0cd11f234b292a09f0ba09cc88`  
**Canonical Release CI:** `42400100517` — `7/7 PASS`  
**Current main documentation head:** `c9dce89eb4c359489b38a6267dffe99f53abba73`  
**Baseline Tests:** `351/351 PASS`  
**Baseline Coverage:** `86%` across `9,227 statements / 1,260 missed`  
**Baseline MyPy:** `59 source files / 0 issues`  
**Architecture:** Local-first / Single-company / Single-instance / Single-admin / SQLite / FastAPI / Docker  
**Execution Model:** Evidence-driven / Adaptive / Policy-governed / Bounded / Stop-on-proof / Readback-verified

---

# 1. Master Mission

Complete the remaining capability classes required for **OVP Functional Parity** in this exact order:

```text
Program A — Business Logic Intelligence & Validation v1
        ↓
Program B — Controlled Exploitability Proof v1
        ↓
Program C — Continuous Retest & Closure v1
        ↓
Program D — Full OVP Functional Parity Review
```

Do not start a later program until the previous one reaches verified canonical:

```text
CLOSED / PASS
```

with full CI, security, persistence/readback, E2E, container, and release evidence.

The permanent execution model is:

```text
Evidence
→ Hypothesis
→ Deterministic Planner
→ Policy Gate
→ Bounded Worker
→ Evidence
→ Material Delta
→ Targeted Retest
→ Closure
```

---

# 2. Existing Closed Capability Baseline

Treat the following as closed unless a verified regression proves otherwise:

- Adaptive Intelligence
- Evidence Graph
- Hypothesis Engine
- Deterministic Planner
- Policy Gate
- Material Delta
- Saturation
- Application Mapping
- API & Authorization Validation
- Authenticated Execution Contexts
- Authorization Matrix / Object Identity
- BOLA / IDOR
- BFLA
- Session / Token Intelligence
- Authenticated Application Mapping
- Workflow / State-Transition Intelligence
- Session / CSRF / State Boundary Validation
- Authenticated Material Delta / Targeted Retest
- DAST & Injection Validation
- SQLi / XSS / SSTI / SSRF / LFI-RFI / Command Injection
- API / GraphQL Targeted Validation
- Browser E2E
- SQLite persistence / audit / backup / restore

Do not rebuild parallel subsystems.

---

# 3. Global Safety Boundary

Only test:

- owned assets;
- explicitly authorized applications;
- local deterministic fixtures;
- controlled staging/test environments;
- approved test personas and test data.

Permanent restrictions:

- no credential attacks;
- no brute-force/spraying/stuffing;
- no MFA bypass;
- no persistence on targets;
- no lateral movement;
- no uncontrolled shell access;
- no destructive mutations;
- no denial-of-service behavior;
- no stealth/evasion modes;
- no arbitrary public-target exploitation;
- no uncontrolled sensitive-data extraction;
- no cross-target propagation.

Planner proposes. Policy authorizes. Workers execute only bounded proof.

---

# 4. Global Evidence Semantics

```text
Observation != Finding
Hypothesis != Finding
Planner Decision != Permission
Policy Authorization != Exploitability
Exploitability != Business Impact without evidence
Different Workflow != Vulnerability
Unexpected State != Exploitability
Successful Request != Business Logic Flaw
Single Proof != Generalized Compromise
Fix Deployed != Fix Verified
Retest Failure != Closure
AI Output != Evidence
TIMEOUT != CLEAN
BLOCKED != SECURE
QUERY_FAILED != ABSENT
SKIPPED != PASS
PARTIAL != COMPLETE
```

---

# PROGRAM A — BUSINESS LOGIC INTELLIGENCE & VALIDATION v1

## A1. Mission

Advance BreachSignal from technical vulnerability validation into evidence-driven workflow and business-rule validation.

Target loop:

```text
Authenticated Workflow
→ Business Rule Model
→ Expected Invariant
→ Evidence
→ Business Logic Hypothesis
→ Planner
→ Policy
→ Bounded Workflow Validation
→ Evidence
→ Impact Assessment
→ Material Delta
→ Targeted Retest
```

## A2. Target Capability Families

Implement bounded validation for:

- workflow-order enforcement;
- prerequisite enforcement;
- role/state-dependent operations;
- duplicate/replay behavior;
- single-use operations;
- idempotency expectations;
- quantity/limit enforcement;
- value-boundary enforcement;
- sequence integrity;
- approval-chain integrity;
- object/action dependency integrity;
- business-rule differential behavior across personas.

Do not infer a business rule without evidence or explicit configuration.

## A3. Core Contracts

Introduce concepts equivalent to:

```text
BusinessRule
BusinessRuleType
BusinessObject
BusinessOperation
WorkflowInvariant
StateInvariant
SequenceInvariant
LimitInvariant
RoleInvariant
SingleUseInvariant
IdempotencyInvariant
BusinessLogicHypothesis
BusinessLogicEvidence
BusinessLogicVerdict
```

Each result should preserve:

- source workflow;
- persona;
- state;
- operation;
- expected rule;
- observed behavior;
- evidence IDs;
- contradiction;
- impact estimate;
- provenance.

## A4. Phase Matrix

### Phase A0 — Baseline / Business Logic Safety Freeze

Create:

`BREACHSIGNAL_BUSINESS_LOGIC_VALIDATION_V1_CHECKLIST.md`

Freeze:

- business-rule taxonomy;
- allowed workflow mutations;
- deterministic fixtures;
- expected invariants;
- proof thresholds;
- rollback expectations;
- planner actions;
- policy classes;
- audit requirements;
- closure gates.

Verify current baseline remains green.

STOP.

### Phase A1 — Business Rule Model

Implement business-rule and invariant contracts.

Supported generic rule families:

```text
SEQUENCE
PREREQUISITE
ROLE
STATE
LIMIT
SINGLE_USE
IDEMPOTENCY
APPROVAL
VALUE_BOUNDARY
OBJECT_DEPENDENCY
```

Do not hard-code application-specific rules into generic core code.

STOP.

### Phase A2 — Workflow Invariant Extraction

Derive candidate invariants from:

- mapped workflow states;
- observed transitions;
- forms/actions;
- API contracts;
- authorization matrix;
- explicit fixture metadata.

Classify every invariant:

```text
OBSERVED
DECLARED
INFERRED
UNVERIFIED
```

STOP.

### Phase A3 — Sequence & Prerequisite Validator

Validate whether known steps can be skipped or reordered.

Use deterministic local/authorized fixtures.

Minimal proof only. Stop on sufficient evidence.

STOP.

### Phase A4 — Replay / Single-use / Idempotency Validator

Validate:

- duplicate submission;
- replay behavior;
- one-time action semantics;
- idempotency expectations.

Do not repeatedly trigger costly or destructive real-world transactions.

STOP.

### Phase A5 — Limit / Value / Quantity Boundary Validator

Validate:

- quantity constraints;
- allowed value ranges;
- business thresholds;
- controlled discount/credit/limit fixtures;
- state-dependent value restrictions.

No unauthorized financial impact.

STOP.

### Phase A6 — Role / State / Approval-chain Validator

Validate controlled workflows such as:

```text
Draft → Review → Approved
```

or:

```text
Requester → Reviewer → Approver
```

Do not bypass real organizational controls outside explicit authorization.

STOP.

### Phase A7 — Planner / Policy / Evidence Integration

Add actions equivalent to:

```text
VALIDATE_SEQUENCE_INVARIANT
VALIDATE_PREREQUISITE
VALIDATE_REPLAY
VALIDATE_IDEMPOTENCY
VALIDATE_LIMIT_INVARIANT
VALIDATE_ROLE_INVARIANT
VALIDATE_STATE_INVARIANT
VALIDATE_APPROVAL_CHAIN
RETEST_BUSINESS_LOGIC_DELTA
```

Policy must evaluate:

- workflow state;
- persona;
- mutation risk;
- business impact;
- rollback capability;
- test-object ownership;
- request budget;
- prior evidence.

STOP.

### Phase A8 — Adaptive Run A / B / C

Run A: initial validation.  
Run B: no material delta → saturation.  
Run C: changed rule/workflow → targeted retest.

Do not replay the whole workflow when only one invariant changed.

STOP.

### Phase A9 — Business Logic Intelligence UX

Expose:

- business rules;
- invariants;
- expected vs observed behavior;
- validation outcomes;
- planner reasoning;
- policy decisions;
- impact classification;
- material delta.

Dedicated Chromium assertions required.

STOP.

### Phase A10 — Hardening & Closure

Require:

- full compatible tests PASS;
- coverage >= 80%;
- Python matrix;
- Ruff;
- MyPy;
- Bandit;
- pip-audit;
- secret checks;
- SBOM;
- Chromium E2E;
- container build;
- persistence/readback;
- negative controls;
- no uncontrolled production mutation.

Final status:

```text
BUSINESS LOGIC INTELLIGENCE & VALIDATION v1 — CLOSED / PASS
```

Then STOP.

---

# PROGRAM B — CONTROLLED EXPLOITABILITY PROOF v1

## B1. Mission

Prove exploitability under strict authorization without turning BreachSignal into an unrestricted exploitation framework.

Target loop:

```text
Confirmed Vulnerability
→ Exploitability Hypothesis
→ Impact Boundary
→ Planner
→ High-assurance Policy
→ Minimal Proof Worker
→ Evidence
→ Immediate Stop
→ Cleanup / Rollback
→ Impact Classification
```

## B2. Core Principle

The platform should answer:

> Can this confirmed weakness produce the claimed security impact under authorized, bounded conditions?

Use the minimum viable proof.

## B3. Proof Classes

```text
NO_ACTIVE_PROOF
READ_ONLY_PROOF
CONTROLLED_MARKER_PROOF
CONTROLLED_CALLBACK_PROOF
CONTROLLED_STATE_CHANGE_PROOF
CONTROLLED_EXECUTION_BOUNDARY_PROOF
```

High-risk proof classes remain disabled by default.

## B4. Impact Classes

```text
CONFIDENTIALITY
INTEGRITY
AUTHORIZATION
WORKFLOW_CONTROL
SERVER_SIDE_EXECUTION_BOUNDARY
OUTBOUND_REQUEST_CAPABILITY
FILE_ACCESS_BOUNDARY
CLIENT_SIDE_EXECUTION
```

Do not generalize beyond the actual evidence.

## B5. Phase Matrix

### Phase B0 — Exploitability Safety Freeze

Create:

`BREACHSIGNAL_CONTROLLED_EXPLOITABILITY_V1_CHECKLIST.md`

Define:

- proof classes;
- impact classes;
- action-depth limits;
- cleanup model;
- rollback requirements;
- stop conditions;
- forbidden actions;
- approval requirements;
- evidence thresholds.

STOP.

### Phase B1 — Exploitability Contracts

Introduce concepts equivalent to:

```text
ExploitabilityHypothesis
ProofClass
ProofRequest
ProofBoundary
ProofObservation
ImpactClass
ExploitabilityVerdict
CleanupRequirement
CleanupResult
```

STOP.

### Phase B2 — Read-only Proof Framework

Implement low-risk proof where possible using controlled fixtures and benign markers.

Do not use real secrets as proof.

STOP.

### Phase B3 — Controlled Side-effect Framework

Only for explicitly authorized local/staging fixtures.

Require:

- pre-state capture;
- rollback definition;
- mutation budget;
- post-state verification;
- cleanup;
- audit trail.

STOP.

### Phase B4 — Impact Correlation

Correlate:

```text
Finding → Proof → Impact Class → Reachability → Business Context
```

Do not inflate severity based solely on vulnerability family.

STOP.

### Phase B5 — Attack-path Correlation

Correlate confirmed evidence:

```text
Asset
→ Application
→ Endpoint
→ Auth Context
→ Vulnerability
→ Exploitability Proof
→ Impact
```

No autonomous exploit chaining.

STOP.

### Phase B6 — High-assurance Policy Profile

Introduce a policy profile equivalent to:

```text
CONTROLLED_EXPLOITABILITY
```

Require:

- authorized target;
- confirmed finding;
- proof class;
- expected impact;
- rollback;
- request budget;
- timeout;
- cleanup;
- evidence sink.

STOP.

### Phase B7 — Planner Integration

Planner may propose proof only when:

- strong evidence already exists;
- proof adds meaningful value;
- target/context is eligible;
- policy class exists;
- prior proof is stale/absent;
- material delta justifies revalidation.

STOP.

### Phase B8 — Adaptive Proof / Saturation

Run A: first proof.  
Run B: unchanged state → no redundant proof.  
Run C: material change → targeted re-proof.

STOP.

### Phase B9 — Controlled Exploitability UX

Show:

- weakness;
- proof class;
- impact class;
- policy decision;
- proof result;
- cleanup status;
- stop reason;
- evidence chain.

Never expose secrets.

STOP.

### Phase B10 — Hardening & Closure

Require:

- deterministic fixtures;
- rollback tests;
- negative controls;
- cleanup verification;
- no persistence;
- no uncontrolled shells;
- no destructive proof;
- full quality gates.

Final status:

```text
CONTROLLED EXPLOITABILITY PROOF v1 — CLOSED / PASS
```

Then STOP.

---

# PROGRAM C — CONTINUOUS RETEST & CLOSURE v1

## C1. Mission

Complete the lifecycle:

```text
Finding
→ Remediation
→ Targeted Retest
→ Verified Closure
→ Regression Monitoring
→ Reopen if Necessary
```

## C2. Closure Semantics

Never close because:

- a user marked resolved;
- deployment happened;
- a scanner missed it once;
- a request failed;
- a target timed out.

Closure requires class-appropriate retest evidence.

## C3. Lifecycle States

```text
OPEN
CONFIRMED
REMEDIATION_REPORTED
RETEST_PENDING
RETEST_RUNNING
REMEDIATED
CLOSED_VERIFIED
REGRESSED
REOPENED
DEFERRED
ACCEPTED_RISK
POLICY_BLOCKED
STALE
```

## C4. Phase Matrix

### Phase C0 — Retest / Closure Contract Freeze

Create:

`BREACHSIGNAL_CONTINUOUS_RETEST_CLOSURE_V1_CHECKLIST.md`

Define:

- lifecycle states;
- closure thresholds;
- freshness;
- staleness;
- regression semantics;
- retest eligibility;
- evidence retention.

STOP.

### Phase C1 — Finding Lifecycle Model

Persist lifecycle state transitions.

Every transition must be auditable.

STOP.

### Phase C2 — Remediation Evidence Model

Support:

- remediation note;
- code/deployment reference;
- affected version;
- remediation timestamp;
- scope;
- expected behavioral change.

Remediation claim != proof.

STOP.

### Phase C3 — Targeted Retest Planner

Select the minimum relevant retest worker based on:

- finding family;
- prior proof;
- material delta;
- remediation evidence;
- freshness.

STOP.

### Phase C4 — Verified Closure Engine

Closure requires:

- successful targeted retest;
- expected fixed behavior;
- no contradictory active evidence;
- persistence/readback;
- closure reason.

STOP.

### Phase C5 — Regression Detection

If a closed weakness reappears:

```text
CLOSED_VERIFIED → REGRESSED → REOPENED
```

Preserve original closure history.

STOP.

### Phase C6 — Freshness / Staleness

Use fields such as:

```text
last_authoritative_at
last_material_change
last_retest_at
last_verified_fixed_at
evidence_ttl
staleness
```

STOP.

### Phase C7 — Continuous Retest Policy

Retest only on:

- material delta;
- remediation event;
- version change;
- evidence expiry;
- explicit schedule;
- policy allowance.

Do not continuously hammer targets.

STOP.

### Phase C8 — Adaptive Retest Run A / B / C

Run A: open finding → targeted retest.  
Run B: fresh verified closure → no redundant retest.  
Run C: relevant change → targeted reopen/retest.

STOP.

### Phase C9 — Closure / Regression UX

Expose:

- lifecycle;
- remediation evidence;
- retest evidence;
- closure reason;
- regression history;
- freshness;
- next eligible retest.

STOP.

### Phase C10 — Hardening & Closure

Require:

- lifecycle integrity tests;
- restart/readback;
- regression fixtures;
- closure negative controls;
- full quality gates.

Final status:

```text
CONTINUOUS RETEST & CLOSURE v1 — CLOSED / PASS
```

Then STOP.

---

# PROGRAM D — FULL OVP FUNCTIONAL PARITY REVIEW

## D1. Mission

Perform a final evidence-based parity audit.

Do not declare parity because roadmap items exist.

Declare parity only when every required capability class is:

```text
IMPLEMENTED
+
VALIDATED
+
INTEGRATED
+
EVIDENCE-BACKED
+
OPERATIONALLY USABLE
+
CLOSED
```

## D2. Parity Principle

Parity is functional, not infrastructural.

BreachSignal does not need to copy OVP's storage/orchestration/deployment technologies.

It must reproduce the required functional outcomes within BreachSignal's own architecture.

## D3. Canonical Capability Matrix

Build a matrix containing:

```text
Capability
OVP Requirement
BreachSignal Implementation
Status
Evidence
Tests
Frontend
Persistence
Planner
Policy
Retest
Known Gap
Closure Decision
```

Allowed states:

```text
NOT STARTED
PARTIAL
IMPLEMENTED
VALIDATED
CLOSED
```

Parity requires `CLOSED` for every required capability class.

## D4. Review Domains

Review at minimum:

### Intelligence & Adaptive Core
- Evidence Graph
- Hypotheses
- Planner
- Policy
- Material Delta
- Saturation

### Discovery & Mapping
- attack surface
- application mapping
- API mapping
- authenticated mapping
- workflow/state

### Authorization
- BOLA
- BFLA
- object identity
- persona differential
- token/session

### DAST
- SQLi
- XSS
- SSTI
- SSRF
- LFI/RFI
- command injection
- API/GraphQL validation

### Business Logic
- sequence
- prerequisite
- replay
- idempotency
- limits
- approval
- state integrity

### Controlled Exploitability
- proof classes
- impact classes
- cleanup
- bounded proof
- attack-path correlation

### Lifecycle
- remediation
- targeted retest
- verified closure
- regression
- reopen

### Governance
- audit
- provenance
- scope
- secrets
- backup/restore
- release quality

## D5. Phase Matrix

### Phase D0 — Freeze Parity Definition

Create:

`BREACHSIGNAL_OVP_FUNCTIONAL_PARITY_REVIEW_CHECKLIST.md`

Define the exact required capability set.

STOP.

### Phase D1 — Capability Inventory

Enumerate capabilities from the actual repository.

No assumptions.

STOP.

### Phase D2 — Evidence & Test Traceability

For every capability map:

```text
Code → Tests → Evidence → Planner → Policy → Frontend → Persistence → Retest
```

STOP.

### Phase D3 — Gap Detection

Identify:

- missing capability;
- incomplete integration;
- weak tests;
- missing frontend;
- missing persistence;
- missing retest;
- unsafe default;
- documentation-only capability.

STOP.

### Phase D4 — Gap Remediation

Fix only verified gaps.

Do not redesign already-closed systems without evidence.

STOP.

### Phase D5 — Non-regression Audit

Run the full historical regression suite.

STOP.

### Phase D6 — End-to-End OVP Scenario

Execute an authorized local/staging scenario:

```text
Asset Discovery
→ Application Mapping
→ Authenticated Mapping
→ Authorization Analysis
→ Workflow Intelligence
→ DAST Hypothesis
→ Targeted Validation
→ Business Logic Hypothesis
→ Bounded Validation
→ Controlled Proof
→ Evidence
→ Finding
→ Remediation Simulation
→ Targeted Retest
→ Verified Closure
→ Regression Simulation
→ Reopen
```

STOP.

### Phase D7 — Quality & Security Audit

Require:

- full parity matrix;
- no orphan capability;
- no policy bypass;
- no unbounded worker;
- no secret leakage;
- no destructive defaults;
- all standard quality gates.

STOP.

### Phase D8 — Documentation & Release Readiness

Update:

- README
- Architecture
- Security
- Changelog
- parity matrix
- roadmap
- release checklist

STOP.

### Phase D9 — Canonical Release Candidate

Produce a release candidate and run clean CI.

STOP.

### Phase D10 — Final OVP Parity Closure

Only if all required capability classes are `CLOSED` and all gates pass:

```text
OVP FUNCTIONAL PARITY ACHIEVED
```

Otherwise:

```text
OVP FUNCTIONAL PARITY — BLOCKED
```

with an exact gap list.

STOP.

---

# 5. Global Quality Gates

At minimum:

```bash
python -m compileall -q backend tests
ruff check backend tests e2e
mypy --ignore-missing-imports backend
coverage run -m unittest discover -s tests -v
coverage report -m
coverage report --fail-under=80
pip-audit -r requirements.txt
bandit -r backend -q -ll
```

Also require:

- secret checks;
- SBOM;
- Chromium E2E;
- container build;
- SQLite integrity;
- foreign-key integrity;
- clean environment installation;
- restart/readback;
- backup/verify/restore;
- frontend console audit;
- deterministic fixtures;
- negative controls;
- regression matrix.

Do not reduce thresholds.

Do not suppress genuine warnings.

Do not exclude new code merely to preserve coverage.

---

# 6. Global Persistence Requirements

Persist strategically relevant state for:

- business rules;
- workflow invariants;
- exploitability proofs;
- impact classifications;
- cleanup status;
- lifecycle status;
- remediation evidence;
- retest outcomes;
- regression history;
- parity status.

Never persist secrets unnecessarily.

---

# 7. Global Audit Requirements

Every active validation/proof/retest action should record:

```text
timestamp
target
persona/context
workflow state
operation
planner decision
policy decision
worker
proof class
mutation class
impact class
result
evidence IDs
duration
cleanup
stop condition
```

Never log raw passwords, tokens, or API keys.

---

# 8. AI Boundary

AI may:

```text
summarize
suggest
prioritize
explain
```

AI may not:

```text
authorize execution
bypass Policy
override scope
convert hypothesis to finding
convert narrow proof to generalized compromise
declare parity without evidence
```

Deterministic policy remains canonical.

---

# 9. Phase Reporting Contract

At the end of every phase report:

```text
Program:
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
Negative Controls:
Coverage:
Security:
Warnings:
Readback:
Defects Found:
Defects Fixed:
Known Limitations:

Definition of Done:
PASS / BLOCKED / FAILED

Next Phase:
```

Then STOP.

---

# 10. Program Closure Contract

At the end of each program produce:

```text
Program:
Version:
Baseline:
Final Commit:
CI Run:
Release:
Tag:

Phase Matrix:
Capabilities Implemented:
Evidence Integrity:
Planner:
Policy:
Safety:
Persistence:
Frontend:
Retest:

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
Negative Controls:
Known Limitations:
Final Readback:

FINAL STATUS:
CLOSED / PASS
or
BLOCKED
or
FAILED
```

---

# 11. Release Sequencing Rule

Do not predict exact future version numbers.

Use the next semantically correct version after each program closes.

Every release must satisfy:

```text
main release commit
=
tag target
=
release source
=
CI head SHA
```

If a documentation-only commit follows the release, record it separately and never rewrite the release truth.

Prefer signed tags/releases in future via an approved mechanism such as GPG, Sigstore, or cosign.

---

# 12. Final North Star

```text
Discovery
→ Application Understanding
→ Authenticated Understanding
→ Authorization Intelligence
→ Workflow Intelligence
→ Input Surface Intelligence
→ DAST Validation
→ Business Logic Validation
→ Controlled Exploitability Proof
→ Evidence-backed Impact
→ Remediation
→ Targeted Retest
→ Verified Closure
→ Regression Detection
→ Reopen
→ OVP Functional Parity
```

After parity:

```text
OVP Functional Parity
→ Competitive Capability Intelligence
→ Capability Gap Discovery
→ Clean-room Capability Engineering
→ Selective Capability Superiority
→ Continuous Adaptive Improvement
```

---

# 13. Start Instruction

Begin with:

```text
PROGRAM A
PHASE A0 — Baseline / Business Logic Safety Freeze
```

First inspect the real repository deeply.

The repository is authoritative.

Do not assume implementation details from this prompt when the actual code differs.

Then:

1. perform full baseline readback;
2. build the dependency map;
3. freeze the business-logic safety model;
4. create the checklist;
5. run baseline quality gates;
6. fix verified Phase A0 defects only;
7. read back the result;
8. report Phase A0;
9. STOP.

Do not begin Phase A1 until explicitly instructed.

Do not begin Program B until Program A reaches verified canonical `CLOSED / PASS`.

Do not begin Program C until Program B reaches verified canonical `CLOSED / PASS`.

Do not begin Program D until Program C reaches verified canonical `CLOSED / PASS`.
