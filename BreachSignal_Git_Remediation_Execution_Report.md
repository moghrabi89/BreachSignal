# BreachSignal — Git Remediation Execution Report

**Purpose:** Actionable remediation specification for a coding agent working directly on the BreachSignal Git repository.  
**Repository:** `moghrabi89/BreachSignal`  
**Source audit:** Adaptive forensic End-to-End audit dated 2026-11-08.  
**Current audited HEAD:** `a1acf078fb62d689d078c3762ebb1c57bfec9915`  
**Current audited CI:** `42415089948` — SUCCESS  
**Current independent verdict:** `PARTIAL`  
**Target state:** `Internal OVP Functional Parity = CLOSED / PASS — 17/17 Canonically Closed`

---

# 0. EXECUTION DIRECTIVE

Treat this document as a **remediation program**, not as a documentation-only cleanup.

The goal is to eliminate every material gap that prevented the independent audit from accepting:

> `BreachSignal — Internal OVP Functional Parity Review = CLOSED / PASS`  
> `17/17 Capability Classes Canonically Closed`

## Mandatory operating rules

1. **Executable Truth > Documentation**
2. Do not mark any item CLOSED because a checklist says PASS.
3. Every repaired capability must be proven through the actual production path.
4. Prefer small, auditable commits grouped by remediation phase.
5. Do not weaken security or policy gates to make tests pass.
6. Do not replace real execution with fixtures where production-path proof is required.
7. Do not delete historical evidence merely to remove contradictions.
8. Update canonical documentation only after executable proof is green.
9. Every phase must end with:
   - code diff,
   - focused tests,
   - full suite,
   - CI,
   - persistence/readback verification where applicable,
   - closure note.
10. The final closure gate must prove the chain:

`Requirement → Design → Code → Test → Production Dispatch → Persistence → API/UI → Retest → CI → Release Documentation`

---

# 1. PRIMARY ROOT CAUSE

The principal defect is not missing source code. It is a **broken execution-context and policy-profile chain** across the adaptive runtime.

Current production flow:

```text
Hypothesis
  ↓
DeterministicPlanner
  ↓
RuleCandidate
  ↓
Planner trace / decision persistence
  ↓
AdaptiveRunService
  ↓
run_adaptive_collector()
  ↓
ADAPTIVE_SAFE_COLLECTORS
  ↓
worker(domain, settings)
```

Multiple advanced workers require richer inputs than:

```text
domain + settings
```

Examples include:

- authenticated contexts,
- object identities,
- endpoint/method,
- input parameters,
- workflow invariants,
- business rules,
- exploitability hypotheses,
- finding lifecycle records,
- remediation/retest state.

The planner currently computes some of this context, but it is not preserved and reconstructed through the complete dispatch chain.

This root cause affects OVP Capability Classes **6–17**, with strongest closure blockers in **7 and 12–17**.

---

# 2. CRITICAL REMEDIATION — TYPED ADAPTIVE EXECUTION CONTEXT

## Problem

`RuleCandidate` contains fields such as:

- `endpoint_path`
- `http_method`
- `auth_context_id`
- `resource_type`

but the persisted planner `input_state` does not retain the full execution context.

`AdaptiveRunService` then invokes:

```python
self.collector_runner(
    collector_name,
    action_target,
    self.settings,
    timeout_seconds=...
)
```

The registry then executes:

```python
collector(domain, settings)
```

This discards worker-specific inputs.

## Required design

Introduce a single typed execution payload, for example:

```python
@dataclass(frozen=True)
class AdaptiveExecutionContext:
    run_id: str
    target: str
    action_type: str
    collector_name: str
    policy_class: str
    hypothesis_id: str | None
    target_entity_id: str | None
    endpoint_path: str
    http_method: str
    auth_context_id: str | None
    resource_type: str | None
    input_parameter_ids: tuple[str, ...]
    object_identity_ids: tuple[str, ...]
    invariant_ids: tuple[str, ...]
    lifecycle_record_ids: tuple[str, ...]
    metadata: dict[str, Any]
```

The exact schema may differ, but the architectural rule is mandatory:

> **Planner-selected execution context must survive persistence and reach the actual worker.**

## Required files likely involved

- `backend/adaptive/planner.py`
- `backend/adaptive/run_service.py`
- `backend/collectors/registry.py`
- `backend/adaptive/contracts.py` or equivalent contracts module
- advanced worker modules
- persistence serialization/deserialization code
- tests covering planner trace/readback

## Acceptance criteria

A test must prove:

```text
Hypothesis
→ planner candidate with rich context
→ persisted candidate/trace
→ readback
→ AdaptiveRunService
→ real registry
→ real worker
→ worker receives expected typed context
→ normalized evidence
→ SQLite persistence
```

Do not use `mock_runner` for the final production-path acceptance test.

---

# 3. CRITICAL REMEDIATION — ADVANCED POLICY PROFILE REACHABILITY

## Problem

Production `scan_service.py` constructs:

```python
AdaptiveRunService(db, settings, actor=actor)
```

with defaults equivalent to:

```text
policy_profile = LOCAL_SAFE
authorized_validation_allowed = False
```

`AdaptiveRunService.continue_run()` currently promotes execution only through:

- `AUTHORIZED_VALIDATION`
- `AUTHENTICATED_APP_VALIDATION`
- `DAST_INJECTION_VALIDATION`

It does not provide a production reachability path for:

- `BUSINESS_LOGIC_VALIDATION`
- `CONTROLLED_EXPLOITABILITY`
- `CONTINUOUS_RETEST`

Therefore Capability Classes 12–17 are not canonically closed.

## Required remediation

Create an explicit, safe, authorized mechanism for selecting advanced profiles.

Possible design:

```text
ScanRequest / AssessmentRequest
  ↓
authorized scope preset
  ↓
stored adaptive run provenance
  ↓
AdaptiveRunService resolves highest permitted profile
  ↓
PolicyGate
```

Recommended explicit presets:

```text
LOCAL_SAFE
AUTHORIZED_VALIDATION
AUTHENTICATED_APP_VALIDATION
DAST_INJECTION_VALIDATION
BUSINESS_LOGIC_VALIDATION
CONTROLLED_EXPLOITABILITY
CONTINUOUS_RETEST
```

## Safety requirements

Do not auto-escalate profiles merely because a hypothesis exists.

Require:

- explicit scope/authorization state,
- policy validation,
- target authorization,
- mutation restrictions,
- bounded execution limits,
- audit log entry,
- persisted selected profile.

## Acceptance tests

For every advanced profile:

1. Default `LOCAL_SAFE` must block it.
2. Explicitly authorized scope must permit it.
3. Invalid profile escalation must fail safely.
4. Selected profile must persist in run provenance.
5. API readback must show the effective profile.
6. Retest/restart must preserve governance semantics.

---

# 4. HIGH — FIX ORPHAN AUTHORIZATION MATRIX PLANNER ACTION

## Problem

Planner emits:

```text
collector_name = AuthorizationMatrixManager
```

PolicyGate explicitly allows it.

But `backend/collectors/registry.py` does not contain a corresponding registry entry.

Default dispatch therefore returns:

```text
Collector is outside the adaptive LOCAL_SAFE allowlist.
```

## Required remediation

Choose one canonical architecture:

### Option A — Register an executable matrix worker

Implement/register:

```text
AuthorizationMatrixManager
```

that consumes persisted auth contexts/resources/operations and emits:

```text
AUTHORIZATION_MATRIX_COMPILED
AUTHORIZATION_MATRIX_ENTRY
```

### Option B — Make matrix compilation an internal planner/runtime analytical action

If it is not a collector, remove the false collector abstraction and execute it through an explicit internal action handler.

## Mandatory acceptance test

Use the real production dispatcher.

Prove:

```text
auth contexts persisted
→ planner emits BUILD_AUTHORIZATION_MATRIX
→ policy allows
→ action executes
→ matrix entity/observations persisted
→ API readback returns matrix
→ frontend displays it
```

No mock runner in the final acceptance path.

---

# 5. HIGH — AUTHENTICATED APP / BOLA / BFLA / TOKEN CONTEXT

## Affected capabilities

- #6 Authenticated App Mapping
- #8 BOLA / IDOR
- #9 BFLA
- #10 Token & Session Telemetry

## Problem

Workers exist and unit tests are meaningful, but production dispatch does not consistently provide:

- persona/auth contexts,
- object identities,
- session metadata,
- role/resource expectations.

Existing integration tests frequently inject `mock_runner`.

## Required remediation

Persist and resolve IDs instead of raw secrets.

Example:

```text
planner candidate
  auth_context_id = ctx-...
  object_identity_ids = [...]
  endpoint_path = /api/users/123
  http_method = GET
```

At execution time:

```text
RunService
→ ContextResolver
→ safe redacted AuthContext
→ worker
```

## Security requirement

Never persist raw credentials, bearer tokens, passwords, or session secrets in planner traces.

Use:

- secret references,
- fingerprints,
- encrypted/ephemeral credential material where already supported,
- redacted metadata.

## Acceptance tests

Add real-registry tests for:

- authenticated surface mapper,
- BOLA,
- BFLA,
- token observer,
- authorization differential validator,
- boundary validator.

---

# 6. HIGH — DAST EXECUTION CONTEXT

## Affected capability

#11 Targeted DAST Validation

## Validators

- SQLi
- XSS
- SSTI
- SSRF
- LFI/RFI
- Command Injection
- API input validation
- GraphQL input validation

## Problem

Workers exist and tests cover validator logic, but production-path evidence does not prove that selected planner actions deliver required:

- endpoint,
- method,
- parameter,
- parameter location,
- baseline response,
- auth context,
- safety class.

## Required remediation

Persist a canonical input-surface entity and reference it from planner actions.

Example:

```text
INPUT_PARAMETER
- id
- endpoint_id
- method
- name
- location
- data_type
- baseline_value_class
- mutation_risk
- auth_context_id
```

Planner candidates should carry parameter IDs rather than only a domain.

Worker dispatch must resolve the parameter and execute only against the mapped bounded target.

## Mandatory negative controls

- no blind parameter fuzzing,
- no mutation outside authorized scope,
- no localhost/private-network SSRF target bypass,
- no destructive command payload,
- bounded attempts,
- stop-on-proof,
- evidence provenance.

## Production-path acceptance

For each validator family:

```text
mapped input
→ hypothesis
→ planner action
→ policy approval
→ real registry worker
→ evidence
→ normalizer
→ persistence
→ UI
→ targeted retest
```

---

# 7. CRITICAL — BUSINESS LOGIC EXECUTION

## Affected capabilities

- #12 Business Logic Sequencing
- #13 Replay & Idempotency
- #14 Limit & Boundary
- #15 Approval & Separation of Duties

## Problem

Workers are implemented but the standard production loop does not reach `BUSINESS_LOGIC_VALIDATION`.

The dispatcher also does not supply the workflow invariant or rule being tested.

## Required remediation

Persist first-class business logic entities:

```text
WORKFLOW
WORKFLOW_STATE
WORKFLOW_TRANSITION
BUSINESS_INVARIANT
PREREQUISITE
IDEMPOTENCY_RULE
LIMIT_RULE
APPROVAL_RULE
DUAL_CONTROL_RULE
```

Each planner action must reference explicit invariant IDs.

Example:

```text
VALIDATE_SEQUENCE_INVARIANT
context.invariant_ids = ["inv-checkout-review-before-confirm"]
```

The worker resolves only those invariant(s), executes bounded proof, emits verdicts, and persists evidence.

## Acceptance tests

Must demonstrate real production dispatch for:

1. Sequence/prerequisite
2. Replay
3. Idempotency
4. Numeric boundary
5. Quantity/limit
6. Role invariant
7. State invariant
8. Approval chain
9. Dual control

---

# 8. CRITICAL — CONTROLLED EXPLOITABILITY PROOF

## Affected capability

#16 Controlled Exploitability Proof

## Problem

The prover exists and component tests exist, but:

- normal production profile does not reach `CONTROLLED_EXPLOITABILITY`,
- the dispatcher does not pass a concrete exploitability hypothesis/proof plan.

## Required remediation

Add a persisted proof-plan contract, for example:

```text
EXPLOITABILITY_PROOF_PLAN
- hypothesis_id
- finding_id
- target_entity_id
- proof_class
- allowed_probe
- expected_signal
- cleanup_required
- rollback_plan
- max_attempts
```

Execution must require:

- authorized profile,
- safe proof class,
- deterministic stop conditions,
- cleanup verification,
- rollback evidence,
- impact correlation.

## Mandatory acceptance tests

At minimum:

```text
confirmed weakness
→ exploitability hypothesis
→ proof plan
→ planner
→ policy
→ real prover
→ controlled proof
→ cleanup
→ evidence persisted
→ UI
```

Also prove blocked behavior when authorization/profile is absent.

---

# 9. CRITICAL — CONTINUOUS RETEST / VERIFIED CLOSURE

## Affected capability

#17 Continuous Retest & Verified Closure

## Problem

`collect_targeted_retest()` accepts lifecycle state, but the default registry dispatch supplies only:

```text
domain + settings
```

Result: lifecycle records default to empty/missing operational state.

The production loop also does not reach `CONTINUOUS_RETEST`.

## Required remediation

Persist a first-class finding lifecycle store or equivalent canonical representation.

Required states include existing semantics such as:

```text
OPEN
CONFIRMED
REMEDIATION_REPORTED
RETEST_PENDING
RETEST_IN_PROGRESS
REMEDIATED
CLOSED_VERIFIED
REGRESSED
REOPENED
DEFERRED
ACCEPTED_RISK
POLICY_BLOCKED
STALE
```

The retest action must carry:

```text
finding_id
lifecycle_record_id
original evidence/proof class
target surface
authorized context
expected remediation condition
```

## Closure rule

A finding may become `CLOSED_VERIFIED` only when the authoritative retest confirms remediation.

Do not close based on:

- user click,
- deployment event,
- commit,
- timeout,
- absence in unrelated scan.

## Regression rule

Prove:

```text
CLOSED_VERIFIED
→ later material change / reproduction
→ REGRESSED
→ REOPENED
```

## Mandatory production-path test

No direct `TargetedRetestExecutor()` test is sufficient for final closure.

Required:

```text
persisted finding lifecycle
→ planner emits RETEST_TARGETED_FINDING
→ CONTINUOUS_RETEST profile
→ real registry
→ retest worker
→ verdict
→ persisted lifecycle transition
→ API/UI
→ second run regression simulation
→ REOPENED
```

---

# 10. HIGH — REPLACE MOCK-INTEGRATION GAPS WITH REAL REGISTRY INTEGRATION

Existing tests proving logic should remain.

Add **new** production-path tests; do not delete useful mock tests.

## Files currently showing limited integration proof

- `tests/test_auth_loop_integration.py`
- `tests/test_auth_app_loop_integration.py`
- `tests/test_dast_loop_integration.py`
- `tests/test_business_logic_loop_integration.py`
- `tests/test_exploitability_loop_integration.py`
- `tests/test_continuous_retest_loop_integration.py`

## Required new suite

Recommended:

```text
tests/test_production_adaptive_dispatch_e2e.py
```

or split by capability.

The tests must use:

- real `AdaptiveRunService`,
- real `run_adaptive_collector`,
- real registry,
- real SQLite,
- real normalizer,
- real EvidenceGraph,
- safe mocked network primitives only at the lowest outbound boundary.

Mocking external HTTP is acceptable.

Mocking the entire collector runner is **not** acceptable for canonical production-path closure.

---

# 11. HIGH — BROWSER E2E MUST DISTINGUISH UI E2E FROM CAPABILITY E2E

## Current behavior

`e2e/seed_adaptive_fixture.py` injects prebuilt `CollectorOutcome` objects for advanced capability panels.

This proves:

- rendering,
- readback,
- DOM safety,
- frontend behavior.

It does not prove worker execution.

## Required action

Keep the fixture test, but rename/document it accurately as UI/readback E2E.

Add a second browser acceptance flow that consumes state generated by a real backend production-dispatch test or pre-run server state generated through actual API/runtime execution.

Suggested labels:

```text
Browser UI Readback E2E
Production Capability Execution E2E
```

Do not use one as evidence for the other.

---

# 12. HIGH — COMPREHENSIVE ACCEPTANCE TEST MUST ACTUALLY COVER 17/17

Current file:

```text
tests/test_end_to_end_acceptance.py
```

is useful and must remain.

It proves core platform lifecycle:

```text
Setup
Auth
RBAC
Asset
Scan
Adaptive default loop
Readback
STIX/TAXII
Backup/Restore
Audit integrity
```

But it does not execute advanced profiles.

## Required expansion

Either extend it safely or add dedicated acceptance tests for:

- Authorization Matrix
- Authenticated Mapping
- BOLA
- BFLA
- Token/Session
- DAST
- Business Logic
- Controlled Exploitability
- Continuous Retest

The final checklist must not claim 17/17 unless all are exercised in executable test paths.

---

# 13. MEDIUM — COVERAGE GOVERNANCE

Current coverage excludes:

```text
backend/asgi.py
backend/collectors/surface_osint.py
backend/collectors/cert_transparency.py
backend/collectors/dns_hygiene.py
backend/collectors/github_live.py
backend/collectors/urlscan.py
```

## Required remediation

Review each exclusion.

Preferred outcomes:

1. Remove exclusion and cover with mocked boundary tests, or
2. keep only lines that truly cannot be executed in CI, using narrow `pragma: no cover`, or
3. publish two explicit metrics:
   - core deterministic coverage,
   - full backend coverage.

Do not advertise a single unqualified coverage percentage if entire modules are omitted.

## Special focus

Add/confirm tests for:

- Certificate Transparency collector behavior
- DNS query failure semantics
- Surface collector failure/success paths
- github live collector
- urlscan collector

---

# 14. MEDIUM — FIX CANONICAL 17/17 MATRIX PATHS

Current Program D matrix references incorrect/nonexistent paths.

Correct at minimum:

```text
test_surface_osint.py
test_dns_hygiene.py
test_cert_transparency.py
test_hibp.py
test_stealers.py
stealer_ingest.py
auth_nav.py
xss_validator.py
```

Where tests are consolidated in:

```text
tests/test_collectors.py
```

the matrix must reference the actual file and, preferably, test class.

Do not create fake dedicated files merely to satisfy the old table unless splitting improves maintainability.

---

# 15. MEDIUM — README / VERSION / METRIC DRIFT

## Known drift

README currently contains historical metrics and still identifies v1.6.0 as “Current” in release history.

Current executable truth at audited HEAD:

```text
409/409 tests
87%
10,250 statements
1,310 missed
69 MyPy source files
CI 42415089948
```

The newly added acceptance checklist incorrectly says:

```text
1,299 missed
```

while actual CI for the same SHA reports:

```text
1,310 missed
```

`backend/config.py` also contains a stale:

```python
version: str = "1.5.0"
```

while effective defaults and `pyproject.toml` are v1.8.0.

## Required remediation

Create a single version source or strict synchronization mechanism.

Recommended:

```text
pyproject.toml
→ runtime version import/read
→ README generated/manual readback
```

Avoid duplicated hardcoded version defaults.

---

# 16. MEDIUM — RELEASE HISTORY / v1.0.1

A historical commit:

```text
046c146d62aa...
```

records a v1.0.1 contract, but no `v1.0.1` tag or GitHub Release exists.

## Required action

Do not fabricate history.

Choose and document one:

- treat v1.0.1 as an internal post-release contract only, or
- create an explicit historical tag/release only if repository governance confirms it should exist and doing so is acceptable.

The safer path is usually to correct documentation to distinguish:

```text
release
vs
post-release contract milestone
```

---

# 17. LOW / GOVERNANCE — BRANCH PROTECTION

Audited `main` was not branch protected.

Recommended GitHub settings:

- require CI before merge,
- prevent force-push,
- prevent branch deletion,
- require PR or controlled admin bypass,
- optionally require signed commits/tags.

This is a governance hardening item, not a functional blocker by itself.

---

# 18. LOW / SUPPLY CHAIN — SIGNED RELEASE PROVENANCE

Annotated tags were unsigned.

Recommended future hardening:

- signed tags,
- release provenance,
- immutable release SHA references,
- SBOM digest associated with release,
- optional SLSA-style provenance if desired.

Do not rewrite existing signed/unsigned history merely to make the audit green.

---

# 19. SBOM / RELEASE ARTIFACT HARDENING

Current CI generates a CycloneDX SBOM artifact.

Recommended closure improvement:

For every release:

```text
tag SHA
CI run
SBOM digest
container digest
release metadata
```

should be mutually traceable.

If release assets remain empty, document that SBOM is a CI artifact and provide the run/digest.

Preferred stronger state:

- attach SBOM to release,
- publish digest,
- bind container digest to release.

---

# 20. DO NOT REGRESS EXISTING SECURITY INVARIANTS

All remediation must preserve:

- local-first architecture,
- SQLite Schema v8 unless a deliberate migration is required,
- single-company / single-instance / single-admin contract,
- Argon2id authentication,
- CSRF controls,
- rate limiting,
- no anonymous admin,
- explicit target authorization,
- safe outbound request controls,
- SSRF protections,
- HIBP `QUERY_FAILED != CLEAN`,
- bounded validator execution,
- no blind brute-force,
- no uncontrolled mutation,
- no raw secret persistence,
- backup/restore integrity,
- audit trail.

---

# 21. REQUIRED PHASE PLAN

## Phase R0 — Baseline Freeze

Record:

```text
HEAD
current CI
test count
coverage
known findings
```

Do not modify functionality.

Gate:

```text
baseline reproduced
```

---

## Phase R1 — Execution Context Contract

Implement typed adaptive execution context and persistence/readback.

Gate:

```text
planner context survives to dispatcher
```

---

## Phase R2 — Registry / Internal Action Repair

Fix `AuthorizationMatrixManager`.

Gate:

```text
BUILD_AUTHORIZATION_MATRIX executes through production path
```

---

## Phase R3 — Authorized / Authenticated Runtime Context

Wire auth contexts, object identities, endpoint state.

Gate:

```text
#6–#10 production-dispatch tests pass
```

---

## Phase R4 — DAST Runtime Context

Wire input parameters and endpoint metadata.

Gate:

```text
#11 production-dispatch proof passes
```

---

## Phase R5 — Business Logic Profile

Wire explicit profile selection + invariant context.

Gate:

```text
#12–#15 production-dispatch proof passes
```

---

## Phase R6 — Controlled Exploitability

Wire proof-plan context + cleanup.

Gate:

```text
#16 production-dispatch proof passes
```

---

## Phase R7 — Continuous Retest

Wire lifecycle records, authoritative closure, regression reopen.

Gate:

```text
#17 production-dispatch proof passes
```

---

## Phase R8 — Full Acceptance E2E

Run complete platform acceptance with actual capability execution.

Gate:

```text
17/17 capability execution matrix green
```

---

## Phase R9 — Browser / Persistence / Backup / Regression

Prove:

- API readback,
- UI readback,
- restart persistence,
- backup/restore,
- retest,
- regression detection.

Gate:

```text
Executable Truth survives restart/restore
```

---

## Phase R10 — CI / Supply Chain / Docs

Only after all executable gates pass:

- update README,
- update OVP checklist,
- update CHANGELOG,
- correct metrics,
- correct paths,
- update release evidence.

Gate:

```text
documentation == current CI == code == tags
```

---

# 22. REQUIRED FINAL 17/17 CLOSURE MATRIX

The coding agent must produce a final table with these columns:

| Capability | Implemented | Production-Reachable | Policy-Governed | Real Registry Dispatch | Context Supplied | Persisted | API Readback | UI Readback | Retestable | Regression Test | CI | Final |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|

Every row must be `PASS` before claiming:

```text
17/17 CANONICALLY CLOSED
```

No `N/A` is allowed unless the capability is genuinely non-applicable and the reason is documented.

---

# 23. FINAL ACCEPTANCE COMMANDS / GATES

Use repository-native commands as authoritative.

Minimum expected gates:

```bash
python -m compileall -q backend tests e2e
ruff check backend tests e2e
mypy --ignore-missing-imports backend
coverage run -m unittest discover -s tests -v
coverage report --fail-under=80
bandit -r backend -q -ll
pip-audit -r requirements.txt
```

Browser:

```bash
cd e2e
npm test
```

Container:

```bash
docker build .
```

Where feasible also run the built container and verify:

```text
/api/health
/api/health/ready
auth
adaptive readback
```

---

# 24. REQUIRED NEW FORENSIC ACCEPTANCE TEST

Create a dedicated acceptance suite whose explicit purpose is:

```text
OVP 17/17 Production Execution Closure
```

Recommended name:

```text
tests/test_ovp_17_capability_production_closure.py
```

It should:

1. create isolated SQLite DB,
2. seed only safe authorized fixtures,
3. use actual planner,
4. use actual policy gate,
5. use actual run service,
6. use actual registry,
7. mock only the lowest network boundary,
8. persist observations,
9. query API readback,
10. prove retest,
11. prove regression reopen,
12. restore from backup and re-read evidence.

This test becomes the primary executable proof for canonical OVP closure.

---

# 25. CLOSURE CONDITIONS

Do **not** set project verdict to PASS until all conditions below are true.

## Code

- No orphan planner actions.
- No worker requiring runtime context that production dispatch cannot provide.
- All advanced profiles explicitly reachable through authorized production controls.

## Tests

- Component tests pass.
- Real production-dispatch integration tests pass.
- 17/17 acceptance test passes.
- Browser UI readback test passes.
- Retest/regression tests pass.
- Backup/restore readback passes.

## CI

All mandatory jobs green on the same final SHA.

## Release integrity

Final release/tag resolves to the exact intended closure SHA or clearly documented release-closure SHA.

## Documentation

README, CHANGELOG, OVP matrix, architecture, metrics and current-state documentation exactly match executable truth.

---

# 26. FINAL REPORT REQUIRED FROM CODING AGENT

At completion, produce:

```text
BREACHSIGNAL_OVP_17_OF_17_REMEDIATION_CLOSURE.md
```

It must contain:

1. Final SHA
2. Full commit list for remediation
3. CI run ID
4. Exact test count
5. Exact coverage statements/missed/percentage
6. Exact MyPy source count
7. Security gate results
8. SBOM digest
9. Container result
10. 17/17 production execution matrix
11. Evidence for Authorization Matrix repair
12. Evidence for advanced profile reachability
13. Evidence for real worker context propagation
14. Business Logic proof
15. Exploitability proof
16. Continuous Retest / CLOSED_VERIFIED proof
17. Regression → REOPENED proof
18. Backup/restore readback
19. Browser/API readback
20. Remaining known limitations
21. Final verdict

The final verdict may be:

```text
CLOSED / PASS
```

only if no material blocker remains.

---

# 27. CURRENT PRIORITY ORDER

Execute in this order:

```text
P0 — typed execution context
P0 — production advanced-profile reachability
P0 — continuous retest lifecycle context
P1 — AuthorizationMatrixManager dispatch
P1 — authenticated/BOLA/BFLA context
P1 — DAST input-surface dispatch
P1 — business logic invariant dispatch
P1 — exploitability proof-plan dispatch
P1 — real-registry integration tests
P1 — 17/17 production acceptance test
P2 — Browser execution/readback separation
P2 — coverage governance
P2 — canonical matrix path corrections
P2 — README/version/metric synchronization
P3 — branch protection
P3 — signed provenance / release SBOM hardening
```

---

# 28. NON-NEGOTIABLE FINAL PRINCIPLE

The repaired project must prove:

> **The capability is not merely implemented. It is reachable, governed, executable, evidence-producing, persisted, observable, retestable, regression-safe, and reproducibly green in CI.**

Only then may BreachSignal legitimately claim:

# `Internal OVP Functional Parity = CLOSED / PASS`
# `17/17 Capability Classes Canonically Closed`
