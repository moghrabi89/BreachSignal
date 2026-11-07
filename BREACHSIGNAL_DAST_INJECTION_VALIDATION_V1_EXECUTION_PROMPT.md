# BreachSignal — DAST & Injection Validation v1
## Full Professional Execution Prompt

**Program Status:** PLANNING READY → IMPLEMENTATION  
**Baseline:** BreachSignal v1.4.0  
**Canonical Baseline Commit:** `aa390f3c76142cd0078977ad0bd6276ca6cea72b`  
**Canonical Baseline CI:** `42394317880` — `7/7 PASS`  
**Baseline Tests:** `314/314 PASS`  
**Baseline Coverage:** `87%` across `8,374` statements / `1,123` missed  
**Baseline MyPy:** `53 source files / 0 issues`  
**Architecture:** Local-first / Single-company / Single-instance / Single-admin / SQLite / FastAPI / Docker  
**Execution Model:** Evidence-driven / Adaptive / Policy-governed / Bounded / Phase-by-phase / End-to-end verified

---

# 1. Mission

Implement **BreachSignal DAST & Injection Validation v1** as the next major capability program after the canonical closure of:

- Adaptive Intelligence v1
- Authorized Validation Workers v1
- API & Authorization Validation v1
- Authenticated Application Understanding & Workflow Validation v1

Advance BreachSignal from:

> Authenticated Application Understanding + Authorization Intelligence + Workflow-aware Validation

to:

> Evidence-driven Targeted DAST + Injection Validation + Exploitability Evidence

The implementation must extend the existing adaptive architecture rather than become a standalone scanner.

---

# 2. Canonical Execution Loop

```text
Mapped + Authenticated Surface
→ Typed Input Surface
→ Injection Evidence
→ Hypothesis
→ Deterministic Planner
→ Policy / Scope Authorization
→ Payload Safety Gate
→ Bounded DAST Worker
→ Evidence
→ Exploitability Verdict
→ Material Delta
→ Targeted Retest / Saturation
```

No active validation may bypass:

```text
Evidence → Hypothesis → Planner → Policy → Worker → Evidence
```

---

# 3. Target Capability Families

Implement progressively:

- SQL Injection validation
- Cross-Site Scripting validation
- Server-Side Template Injection validation
- Server-Side Request Forgery validation
- LFI / RFI validation
- Command Injection validation
- schema-aware API input validation
- GraphQL-targeted validation when GraphQL is actually present
- authenticated DAST
- remediation-aware targeted retest

Do **not** optimize for payload count. Optimize for high-confidence, low-volume, explainable validation.

---

# 4. Non-Negotiable Architecture

Preserve and reuse:

- Evidence Graph
- Hypothesis Engine
- Deterministic Planner
- Policy Gate
- Material Delta
- Saturation
- ApplicationMapper
- AuthenticatedApplicationMapper
- AuthContext / personas
- Authorization Matrix
- ObjectIdentity
- workflow / state-transition model
- ApiContractValidator
- BOLA / BFLA validators
- Token / session intelligence
- boundary validation
- SQLite persistence
- audit / backup / readback
- existing frontend intelligence surfaces
- Chromium E2E

Do not introduce a separate scanner control plane, evidence store, policy engine, or planner.

Avoid unnecessary Redis, Celery, Kafka, Temporal, Kubernetes, Neo4j, or mandatory cloud/LLM dependencies.

---

# 5. Authorized Use & Safety Boundary

Only test:

- owned applications;
- explicitly authorized applications;
- local deterministic fixtures;
- controlled staging/test environments.

Mandatory controls:

- target scope enforcement;
- request budgets;
- rate limits;
- timeout/cancellation;
- payload safety classes;
- stop-on-proof;
- audit trail;
- provenance;
- secret redaction;
- bounded side effects.

Do not implement:

- blind payload spraying;
- unrestricted fuzzing;
- destructive payloads;
- denial-of-service behavior;
- arbitrary shell/reverse-shell behavior;
- persistence on targets;
- lateral movement;
- credential attacks;
- stealth/evasion modes;
- uncontrolled callback infrastructure;
- public-target exploitation without explicit authorization.

---

# 6. Permanent Evidence Semantics

```text
Interesting response != Vulnerability
Reflection != Exploitable XSS
SQL error != Confirmed SQLi
Timing variance != Blind SQLi
Outbound request indication != SSRF Impact
Template error != SSTI
Path error != LFI
Command-like output != Command Injection
HTTP 500 != Exploitability
HTTP 200 != Exploitability
Scanner heuristic != Finding
Observation != Finding
Hypothesis != Finding
Planner Decision != Permission
Policy Authorization != Exploitability
TIMEOUT != CLEAN
QUERY_FAILED != ABSENT
BLOCKED != SECURE
SKIPPED != PASS
AI output != Evidence
```

---

# 7. Payload Safety Model

Introduce explicit payload classes:

```text
OBSERVATIONAL
NON_MUTATING
LOW_IMPACT_PROBE
CONTROLLED_SIDE_EFFECT
HIGH_RISK
DESTRUCTIVE
UNKNOWN
```

Default policy:

```text
OBSERVATIONAL → potentially eligible
NON_MUTATING → potentially eligible
LOW_IMPACT_PROBE → potentially eligible
CONTROLLED_SIDE_EFFECT → explicit authorization required
HIGH_RISK → blocked by default
DESTRUCTIVE → blocked
UNKNOWN → blocked
```

Never weaken this default merely to increase test coverage.

---

# 8. Phase 0 — Baseline, Contracts & DAST Safety Freeze

Inspect the complete current architecture and create:

`BREACHSIGNAL_DAST_INJECTION_VALIDATION_V1_CHECKLIST.md`

Freeze:

- injection evidence contracts;
- payload safety classes;
- input-surface model;
- request budgets;
- negative-control strategy;
- callback/OAST policy;
- stop-on-proof rules;
- planner actions;
- policy profiles;
- persistence;
- frontend model;
- closure gates.

Verify canonical baseline:

```text
314/314 tests PASS
coverage >= 80%
Python 3.11 / 3.12 / 3.13 PASS
compileall PASS
Ruff PASS
MyPy PASS
Bandit PASS
pip-audit PASS
secret checks PASS
SBOM PASS
Chromium E2E PASS
Container build PASS
```

**Definition of Done:** baseline green, dependency map documented, safety model frozen, no regressions.

Then STOP.

---

# 9. Phase 1 — Injection Evidence & Payload Safety Contracts

Create first-class contracts equivalent to:

```text
InjectionFamily
InjectionHypothesis
InputLocation
InputCandidate
PayloadClass
PayloadSafetyClass
PayloadCandidate
ValidationRequest
ValidationObservation
InjectionEvidence
ExploitabilityVerdict
```

Supported input locations may include:

```text
QUERY
PATH
HEADER
COOKIE
JSON_BODY
FORM_BODY
MULTIPART
GRAPHQL_ARGUMENT
TEMPLATE_INPUT
```

Requirements:

- no arbitrary parameter guessing;
- small curated payload families;
- explicit safety class;
- expected evidence model;
- explicit stop condition;
- negative controls for every vulnerability family.

**Definition of Done:** contracts and negative-control semantics implemented and tested.

STOP.

---

# 10. Phase 2 — Targeted Input Surface Model

Build typed input candidates from existing evidence:

- mapped query/path parameters;
- forms;
- JSON schemas;
- OpenAPI;
- GraphQL arguments;
- authenticated workflow inputs;
- mapped application scripts where already in scope.

Model:

```text
InputSurface
InputParameter
InputProvenance
InputConstraint
InputType
InputEncoding
InputConfidence
```

Score candidates using:

- provenance confidence;
- type;
- schema hints;
- reflection;
- prior errors;
- workflow importance;
- auth context;
- material delta;
- prior yield.

Do not fuzz every field equally.

**Definition of Done:** workers consume evidence-backed typed input candidates, not raw endpoints.

STOP.

---

# 11. Phase 3 — SQL Injection Bounded Validator

Implement bounded SQLi validation using safe evidence classes such as:

- error signal;
- controlled boolean differential;
- controlled timing differential;
- response-shape differential.

Mandatory:

- baseline/control request;
- bounded repetition;
- strict timeout;
- stop-on-proof;
- no DB dump;
- no schema enumeration;
- no destructive statements;
- no filesystem operations.

Verdicts:

```text
NOT_TESTED
POLICY_BLOCKED
INSUFFICIENT_EVIDENCE
SQL_ERROR_SIGNAL
CONTROL_DIFFERENTIAL_OBSERVED
TIMING_SIGNAL_OBSERVED
REQUIRES_REVIEW
CONFIRMED
REJECTED
```

**Definition of Done:** deterministic vulnerable and patched fixtures prove both positive and negative behavior.

STOP.

---

# 12. Phase 4 — XSS Bounded Validator

Implement targeted XSS validation for:

- HTML context;
- attribute context;
- JavaScript context;
- URL context;
- controlled stored-XSS fixture where explicitly safe.

Reflection alone must never equal a finding.

Use controlled browser confirmation where required.

Forbidden:

- credential theft;
- cookie/session exfiltration;
- arbitrary external callbacks;
- persistent malicious payloads outside fixtures.

**Definition of Done:** the validator distinguishes reflection from executable browser impact and passes dedicated Chromium tests.

STOP.

---

# 13. Phase 5 — SSTI / SSRF / LFI-RFI Bounded Validators

## SSTI

Use harmless deterministic expressions.

Distinguish:

```text
literal reflection
template parsing
template evaluation
server-side execution boundary
```

Do not escalate directly to arbitrary command execution.

## SSRF

Use only controlled callback infrastructure or local deterministic fixtures.

Distinguish:

```text
URL accepted
outbound attempt
controlled callback observed
response relay observed
impact confirmed
```

Do not target arbitrary internal/cloud metadata services by default.

## LFI / RFI

Use seeded fixture files.

Do not read sensitive OS files on arbitrary targets.

Distinguish path-handling anomalies from actual inclusion.

**Definition of Done:** family-specific evidence models and negative controls pass.

STOP.

---

# 14. Phase 6 — Command Injection & API/GraphQL Targeted Validation

## Command Injection

Use harmless deterministic proof markers in controlled fixtures.

Do not:

- spawn shells;
- establish persistence;
- execute destructive commands;
- enumerate secrets.

Evidence must distinguish:

```text
reflection
shell-like error
controlled marker evidence
confirmed command boundary
```

## API

Use schema-aware tests based on:

- types;
- enums;
- formats;
- bounds;
- required fields;
- content types.

## GraphQL

Activate only when GraphQL is positively identified.

Use known mapped operations/arguments.

No schema/operation brute-forcing.

**Definition of Done:** command/API/GraphQL validation is bounded, schema-aware, policy-governed, fixture-tested.

STOP.

---

# 15. Phase 7 — Planner / Policy / Evidence Correlation Integration

Add planner actions equivalent to:

```text
VALIDATE_SQL_INJECTION
VALIDATE_XSS
VALIDATE_SSTI
VALIDATE_SSRF
VALIDATE_FILE_INCLUSION
VALIDATE_COMMAND_INJECTION
VALIDATE_API_INPUT
VALIDATE_GRAPHQL_INPUT
RETEST_INJECTION_FINDING
```

Planner scoring should consider:

- evidence strength;
- input confidence;
- applicability;
- auth context;
- workflow state;
- material delta;
- prior yield;
- cost/risk;
- policy eligibility.

Policy must evaluate:

- target;
- endpoint;
- input;
- auth context;
- vulnerability family;
- payload safety class;
- mutation/side-effect risk;
- callback requirement;
- request count;
- timeout;
- prior evidence.

**Definition of Done:** no DAST worker executes without Planner selection + Policy authorization.

STOP.

---

# 16. Phase 8 — Adaptive Loop, Material Delta & Targeted Retest

Implement deterministic Run A / B / C.

## Run A

```text
Input Surface
→ Hypothesis
→ Planner
→ Policy
→ Worker
→ Evidence
→ Verdict
```

## Run B

No material change:

```text
same input
same evidence
same outcome
→ repetition penalty
→ no redundant execution
→ SATURATED
```

## Run C

Material change:

```text
new/changed input or behavior
→ targeted hypothesis reopen
→ targeted validator
→ bounded retest
```

Do not rerun every payload family when only one relevant branch changed.

**Definition of Done:** adaptive behavior is proven across runs.

STOP.

---

# 17. Phase 9 — Frontend DAST Intelligence UX

Add DAST Intelligence views for:

## Input Surface
- endpoint;
- parameter;
- location;
- type;
- provenance;
- confidence.

## Hypotheses
- vulnerability family;
- evidence;
- contradictions;
- confidence;
- state.

## Planner / Policy
- candidate;
- score;
- reason;
- authorization/block reason.

## Results
- family;
- validation class;
- verdict;
- proof summary;
- stop reason.

## Material Delta
- changed surface;
- changed behavior;
- reopened hypothesis;
- retest reason.

Security:

- no unsafe HTML;
- no secrets;
- no raw tokens;
- no unnecessary dangerous payload display;
- safe encoding;
- responsive + RTL-safe;
- zero console errors.

Add dedicated Chromium assertions for the new DAST UI.

**Definition of Done:** new DAST surfaces are directly browser-tested and explainable.

STOP.

---

# 18. Phase 10 — Hardening, Non-Regression & Final Closure

Build traceability:

```text
Capability
↔ Input Surface
↔ Hypothesis
↔ Planner
↔ Policy
↔ Worker
↔ Evidence
↔ Persistence
↔ Frontend
↔ Tests
```

Run:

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

- secret scan;
- SBOM;
- Browser E2E Chromium;
- Docker build;
- SQLite/FK integrity;
- clean install;
- restart/readback;
- backup/verify/restore;
- DAST-specific fixtures;
- negative controls;
- console audit.

Do not lower quality thresholds or hide new files from coverage.

---

# 19. Security Regression Matrix

Verify no regression in:

```text
Authentication
Admin Sessions
API Keys
RBAC
CSRF
Rate Limiting
SSRF Protection
Request Size Limits
Redirect Safety
Target Authorization
AuthContext
Authorization Matrix
BOLA / BFLA
TokenObserver
GraphQL intelligence
ApplicationMapper
AuthenticatedApplicationMapper
Workflow / State Transitions
Boundary Validation
Evidence Graph
Hypothesis Engine
Planner
Policy Gate
Material Delta
Saturation
Audit
Backup / Restore
STIX / TAXII
Frontend
Browser E2E
Docker
```

---

# 20. Deterministic Fixtures & Negative Controls

Create local controlled fixtures for:

- SQLi signals;
- reflected XSS;
- browser-confirmed safe XSS;
- SSTI evaluation;
- SSRF callback behavior;
- file inclusion;
- command-injection proof marker;
- API schema validation;
- GraphQL inputs where applicable.

Every family must have a negative control.

The system must prove it can reject false positives.

---

# 21. Public Target Policy

Do not run active injection validation against arbitrary public targets.

Active DAST is limited to:

- local fixtures;
- owned systems;
- explicitly authorized systems.

Public targets may only receive harmless behavior that is explicitly authorized and within policy.

---

# 22. Failure Semantics

Use explicit states:

```text
TARGET_OUT_OF_SCOPE
POLICY_BLOCKED
PAYLOAD_BLOCKED
CALLBACK_BLOCKED
INPUT_NOT_APPLICABLE
REQUEST_FAILED
TIMEOUT
CONTROL_FAILED
INSUFFICIENT_EVIDENCE
SIDE_EFFECT_UNVERIFIED
LIMIT_REACHED
CANCELLED
PARTIAL
```

Never reinterpret them as secure/pass/absent without evidence.

---

# 23. Saturation

Stop when:

- no new relevant inputs exist;
- no new evidence appears;
- hypotheses are resolved/deferred/blocked;
- repeated validation yields no material delta;
- budget is exhausted;
- policy blocks remaining actions;
- evidence remains authoritative and fresh.

Persist the stop reason.

---

# 24. Persistence & Readback

Persist:

- input surfaces;
- payload-class metadata;
- hypotheses;
- planner decisions;
- policy decisions;
- validation observations;
- evidence;
- verdicts;
- material delta;
- retest state;
- saturation state.

Do not persist secrets or unnecessary dangerous runtime artifacts.

---

# 25. Explainability

Every conclusion must answer:

```text
What input was selected?
Why was it selected?
Which vulnerability family applies?
What evidence supported the hypothesis?
Which safety class was used?
Why did Policy authorize/block it?
What baseline/control was used?
What happened?
What proves or rejects exploitability?
Why did execution stop?
What changed since the prior run?
```

---

# 26. Audit Requirements

Record:

```text
timestamp
target
endpoint
input location/name
auth context ID
workflow state
injection family
payload safety class
planner decision
policy decision
worker
request class
result
evidence IDs
duration
stop condition
```

Never log raw credentials.

---

# 27. Program Completion Criteria

Mark the program:

```text
CLOSED / PASS
```

only when:

- evidence contracts complete;
- payload safety model complete;
- targeted input model complete;
- SQLi validator operational;
- XSS validator operational;
- SSTI validator operational;
- SSRF validator operational;
- LFI/RFI validator operational;
- command injection validator operational;
- API/GraphQL validation operational where applicable;
- negative controls pass;
- Planner/Policy integration complete;
- stop-on-proof enforced;
- Run A/B/C proven;
- Material Delta proven;
- targeted retest proven;
- saturation proven;
- persistence/readback proven;
- DAST Intelligence frontend complete;
- dedicated Chromium assertions pass;
- no uncontrolled spraying/destructive behavior;
- coverage gate passes;
- complete compatible test suite passes;
- security gates pass;
- container passes;
- warnings = 0;
- final readback passes.

---

# 28. Final Acceptance Scenario

```text
Fresh Environment
→ Initialize Database
→ Authenticate Admin
→ Register Authorized Test App
→ Map Application/API
→ Establish AuthContext
→ Build Authenticated Surface
→ Build Typed Input Surface
→ Generate Injection Hypotheses
→ Planner Selection
→ Policy Authorization
→ Payload Safety Gate
→ Bounded DAST Validation
→ Evidence Commit
→ Frontend Rendering
→ Restart
→ Readback
→ Repeat Unchanged Run
→ Saturation
→ Introduce Controlled Delta
→ Targeted Retest
→ Backup
→ Verify
→ Restore
→ Final Readback
```

---

# 29. Phase Reporting Contract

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
Payload Safety:
Tests:
Negative Controls:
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

Then STOP.

---

# 30. Final Program Report

At closure report:

```text
Program:
Version:
Architecture:

Phase Matrix:
0 → 10

Capabilities Implemented:

Input Surface:
Payload Safety:
SQLi:
XSS:
SSTI:
SSRF:
LFI/RFI:
Command Injection:
API:
GraphQL:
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

Negative Control Audit:
Evidence Integrity Audit:
Payload Safety Audit:

Defects Found & Fixed:
Known Limitations:
Final Readback:

FINAL STATUS:
PASS / BLOCKED / FAILED
```

---

# 31. Strategic Discipline

Optimize for:

```text
Correctness
Evidence Integrity
Low False-positive Rate
Determinism
Explainability
Payload Safety
Policy Governance
Bounded Execution
Stop-on-proof
Non-Regression
Operational Closure
```

Do not optimize for payload volume.

---

# 32. Post-Program Workflow

After canonical closure:

```text
DAST & Injection Validation v1
→ Business Logic Intelligence & Validation v1
→ Controlled Exploit Validation v1
→ Continuous Retest & Closure
→ OVP Functional Parity Review
→ Competitive Capability Intelligence
→ Selective Capability Superiority
```

---

# 33. Start Instruction

Begin with:

```text
PHASE 0 — Baseline, Contracts & DAST Safety Freeze
```

First inspect the real repository deeply.

The current codebase is authoritative.

Do not assume implementation details from this prompt if the actual code differs.

Then:

1. execute Phase 0 completely;
2. run the complete baseline gates;
3. fix verified Phase 0 defects;
4. perform readback;
5. update the checklist;
6. report Phase 0;
7. STOP.

Do not begin Phase 1 until explicitly instructed.
