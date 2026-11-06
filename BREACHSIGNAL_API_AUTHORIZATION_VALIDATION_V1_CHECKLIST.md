# BreachSignal API & Authorization Validation v1 — Execution Checklist

**Program:** BreachSignal API & Authorization Validation v1  
**Baseline:** BreachSignal v1.2.0 (Commit `d02e4f905de51f5f33342c55ebc16fa029a9c92d`)  
**Architecture:** Local-first / Single-company / Single-instance / Single-admin / SQLite Schema v8 / FastAPI / Docker  
**Status:** PHASE 0 COMPLETED — Baseline, Architecture & Safety Frozen  

---

## 1. Governance & Supervisory Team Structure

- **Session Director & Strict Lead Orchestrator:**
  Enforces multi-phase execution protocol, single-phase bounded turns, deterministic evidence invariants, zero-warning quality gates, and non-regression mandates.

- **15 Virtual Execution Agents:**
  1. *Auth Context Data Architect:* Defines `AuthContext`, credential redaction, lifecycle, and safe headers.
  2. *Authorization Matrix Engineer:* Structures `(Subject × Resource × Operation × Expected × Observed)`.
  3. *Evidence Graph & Ontology Integrator:* Extends schema entities, relationships, observations, and links.
  4. *Hypothesis Modeling Engineer:* Implements bounded, non-alarmist authorization hypothesis state machines.
  5. *Deterministic Planner Rule Architect:* Integrates candidate generation, information gain, and repetition penalties.
  6. *Policy Gate Security Engineer:* Implements `PolicyGate` authorization validation profiles, scope, and bounds.
  7. *BOLA/IDOR Differential Validator Specialist:* Designs comparative object-level authorization validation.
  8. *BFLA/Function Validator Specialist:* Designs bounded function-level validation and privilege boundary checks.
  9. *Session & Token Analysis Engineer:* Inspects session tokens, expiry, and claims safely without forgery.
  10. *Conditional GraphQL Inspector:* Handles conditional schema discovery and queries without brute-force.
  11. *Adaptive Execution Loop Orchestrator:* Validates Run A / Run B / Run C convergence and saturation.
  12. *Frontend Authorization UX Engineer:* Builds explainable UI for contexts, matrix, hypotheses, and decisions.
  13. *Test Fixture & Mock Scenarios Specialist:* Builds deterministic multi-persona fixtures (`Persona A/B/Admin`).
  14. *Performance & Bounded Execution Engineer:* Enforces action timeouts, request caps, and concurrency limits.
  15. *Documentation & Explainability Specialist:* Ensures full forensic auditability and explainability.

- **5 Supervisory Agents:**
  1. *Architecture & Local-First Integrity Guardian:* Prevents multi-tenant SaaS sprawl, external databases, and microservices.
  2. *Safety Boundary & Anti-Exploit Policy Supervisor:* Strictly prohibits brute-force, mutation, fuzzing, and credential stuffing.
  3. *Evidence Integrity & Forensic Semantics Auditor:* Upholds permanent evidence invariants (`200 != bypass`, `diff != BOLA`).
  4. *Quality Gates & Non-Regression Supervisor:* Enforces compileall, Ruff, MyPy, test coverage >= 80%, Bandit, pip-audit, and Chromium E2E.
  5. *UI/UX Accessibility & Safe Rendering Reviewer:* Enforces RTL layout integrity, zero DOM secret exposure, and no console errors.

- **3 Review & Delivery Agents:**
  1. *Code Quality & Typing Verification Lead:* Audits strict Pydantic models, MyPy compliance, and code clean-up.
  2. *Security & Redaction Assurance Officer:* Verifies constant-time operations, SSRF prevention, and token redaction.
  3. *Final Release & Acceptance Verification Lead:* Validates end-to-end acceptance run, restore, and release integrity.

---

## 2. Core Operational Loop & Invariants

```text
Mapped Application / API Surface
        ↓
Authenticated Execution Context (Personas)
        ↓
Authorization Matrix (Subject × Resource × Operation)
        ↓
Evidence Graph (Schema v8 Entities, Observations, Links)
        ↓
Authorization Hypotheses (Deterministic State Machine)
        ↓
Deterministic Planner (RuleRegistry + Scoring + Novelty)
        ↓
Policy / Scope Gate (Explicit Authorization Check)
        ↓
Bounded Authorization Validator (BOLA / BFLA Probes)
        ↓
New Evidence (Structured Typed Observations)
        ↓
Hypothesis Confirm / Reject / Defer (Evidence-Driven)
        ↓
Material Delta (State Comparison vs Prior Run)
        ↓
Re-plan / Saturate / Retest / Close
```

### Mandatory Invariants

```text
Different response != Authorization Bypass
HTTP 200 != Unauthorized Access
HTTP 403 != Entire Resource Class Protected
Object existence inference != Data Exposure
Object identifier difference != BOLA
Role difference != BFLA
Authenticated Persona != Platform Tenant
Hypothesis != Finding
Planner Decision != Authorization
QUERY_FAILED != ABSENT
TIMEOUT != CLEAN
BLOCKED != SECURE
SKIPPED != PASS
PARTIAL != COMPLETE
AI inference != proof
```

---

## 3. Phase 0 Baseline Verification Snapshot

| Gate / Metric | Expected Threshold | Verified Baseline (Phase 0) | Status |
|---|---|---|---|
| **Codebase Branch / HEAD** | `main` clean | Commit `d02e4f9` | **PASS** |
| **Python Syntax & Bytecode** | `compileall` 0 errors | 0 errors across `backend` & `tests` | **PASS** |
| **Ruff Linter** | 0 warnings, 0 errors | All checks passed (0 errors) | **PASS** |
| **MyPy Static Typing** | 0 issues | Success: 0 issues in 41 source files | **PASS** |
| **Security SAST (Bandit)** | 0 High / Medium issues | 0 High, 0 Medium issues | **PASS** |
| **Dependency Audit (pip-audit)** | 0 known vulnerabilities | No known vulnerabilities found | **PASS** |
| **Unit & Integration Tests** | 100% passing | 226/226 tests PASS (39.68s) | **PASS** |
| **Code Coverage** | >= 80% threshold | 86% local / 85% CI (6010 stmts) | **PASS** |
| **Chromium Browser E2E** | 100% passing, 0 console errors | 1/1 suites PASS (13.76s) | **PASS** |
| **Architecture Vision** | Single-company / Single-instance / Single-admin | Fully unified in `docs/ARCHITECTURE.md` | **PASS** |

---

## 4. Phase Gates Tracking Matrix (API & Authorization Validation v1)

| Phase | Phase Name | Scope & Key Deliverables | Status | Tests | Coverage | Warnings | Output Artifacts |
|---|---|---|---|---|---|---|---|
| **0** | **Baseline, Architecture & Safety Freeze** | Deep architecture review, baseline verification, integration points, checklist creation, safety invariants. | **PASS** | 226/226 | 86% | 0 | `BREACHSIGNAL_API_AUTHORIZATION_VALIDATION_V1_CHECKLIST.md` |
| **1** | **Authenticated Execution Contexts** | `AuthContext`, `AuthContextType`, redacted metadata, expiry, safe request headers, separation of persona vs admin. | **PASS** | 238/238 | 86% | 0 | `backend/adaptive/auth_context.py`, `tests/test_auth_context.py` |
| **2** | **Authorization Matrix & Object Identity** | `AuthorizationSubject`, `AuthorizationResource`, `AuthorizationOperation`, `AuthorizationMatrixEntry`, `ObjectIdentity`. | **PASS** | 246/246 | 86% | 0 | `backend/adaptive/auth_matrix.py`, `tests/test_auth_matrix.py` |
| **3** | **Authorization Evidence & Hypotheses** | New observation types, hypothesis engine integration (`OBJECT_AUTHORIZATION_REQUIRES_VALIDATION`, etc.). | **PASS** | 251/251 | 87% | 0 | `backend/adaptive/auth_evidence.py`, `tests/test_auth_evidence_hypotheses.py` |
| **4** | **Adaptive Planner & Policy Integration** | Candidate generation, scoring, explicit `PolicyGate` evaluation for authorization validation, repetition penalties. | **PASS** | 258/258 | 86% | 0 | `backend/adaptive/planner.py`, `tests/test_auth_planner.py` |
| **5** | **BOLA / IDOR Bounded Validator** | Safe bounded object-level authorization comparison between authorized personas, stop-on-proof, zero blind enumeration. | **PASS** | 264/264 | 87% | 0 | `backend/adaptive/workers/bola_validator.py`, `tests/test_bola_validator.py` |
| **6** | **BFLA / Function Authorization Validator** | Privilege boundary validation, role checks, read-only default probes, mutation guard. | **PASS** | 271/271 | 87% | 0 | `backend/adaptive/workers/bfla_validator.py`, `tests/test_bfla_validator.py` |
| **7** | **Session / Token Observation & Conditional GraphQL** | Session token boundary analysis, claims/expiry inspection, conditional GraphQL discovery and schema-aware checks. | **PASS** | 278/278 | 87% | 0 | `backend/adaptive/workers/token_observer.py`, `tests/test_token_observer.py` |
| **8** | **Adaptive Loop & Retest Semantics** | Bounded multi-iteration loops, Run A / Run B / Run C validation (initial -> saturated -> targeted delta retest). | **PASS** | 279/279 | 87% | 0 | `backend/adaptive/run_service.py` updates, integration tests |
| **9** | **Frontend Authorization Intelligence UX** | Personas/contexts panel, interactive matrix grid, hypotheses & decisions view, safe rendering, responsive RTL. | **PASS** | 279/279 | 87% | 0 | `frontend/adaptive.js`, `frontend/index.html` updates |
| **10** | **Hardening, Non-Regression & Final Closure** | Full acceptance scenario (install -> scan -> matrix -> validate -> delta -> backup/restore), full quality gates. | **PASS** | 279/279 | 87% | 0 | Full Release Verification & Closure Sign-off |

---

## 5. Frozen Architectural Decisions

### 1. Authenticated Context Model Freeze
- **Identity Abstraction:** Target application personas (`Anonymous`, `Persona A`, `Persona B`, `Privileged Test Persona`).
- **Context Types:** `ANONYMOUS`, `SESSION_COOKIE`, `API_KEY`, `BEARER_TOKEN`, `TEST_ACCOUNT`.
- **Zero Plaintext Secret Storage:** Secrets are never persisted in SQLite, never emitted to Evidence Graph, never included in logs or traces. Only stable context IDs, fingerprints/hashes, role hints, and expiration timestamps are stored.
- **Tenant vs Persona Separation:** Target personas represent testing subjects in the assessed application, completely decoupled from BreachSignal's single-admin local-first architecture.

### 2. Authorization Matrix Model Freeze
- **Structured 7-Tuple Representation:**
  `Subject (Persona) × Resource (Endpoint/Object) × Operation (Method) × Expected Permission × Observed Result × Evidence Links × Status`
- **Trivalent Expectation:** `EXPECTED_ALLOW`, `EXPECTED_DENY`, `UNKNOWN`. Never assume an expectation without OpenAPI evidence or user-specified baseline.
- **Pure Analytical Model:** The matrix can be constructed and queried statically prior to executing any active probe.

### 3. Authorization Evidence Model Freeze
- **Typed Observations:** `AUTH_CONTEXT_OBSERVED`, `AUTHORIZATION_EXPECTATION`, `OBJECT_REFERENCE_OBSERVED`, `ROLE_HINT_OBSERVED`, `AUTH_RESPONSE_OBSERVED`, `AUTHORIZATION_DIFFERENTIAL`, `AUTHORIZATION_VALIDATION_FAILURE`.
- **Deterministic Namespaced IDs:** `auth-ctx-...`, `auth-matrix-...`, `auth-obs-...` using UUIDv5 under `_ADAPTIVE_NAMESPACE`.
- **Finding Isolation:** Observations and Hypotheses are never classified as confirmed findings without definitive unauthorized access evidence.

### 4. Policy & Scope Boundary Freeze
- **Strict Separation of Concerns:** Deterministic Planner proposes candidate actions; `PolicyGate` alone holds authority to permit or deny execution.
- **Profile:** Extends `LOCAL_SAFE` with an explicit `AUTHORIZED_VALIDATION` policy profile requiring verified target authorization, method whitelist, context validation, and rate/concurrency limits.
- **Scope Verification:** Candidate endpoints must strictly match the authorized root target and same-origin rules.

### 5. Mutation Boundary Freeze
- **Read-Only Default:** Active authorization probes default strictly to non-mutating HTTP methods (`GET`, `HEAD`, `OPTIONS`).
- **State-Modifying Probes (`POST`, `PUT`, `PATCH`, `DELETE`):** Prohibited by default. Any testing of state-changing operations requires explicit local test fixture configurations and dedicated mock scopes.
- **Zero Fuzzing / Zero DoS:** Prohibited behaviors include payload spraying, parameter fuzzing, arbitrary object enumeration, and volume-based requests.

### 6. Identity / Object Model Freeze
- **Derivation Sources:** Known object instances are extracted solely from observed application crawl topology, OpenAPI parameter declarations, or explicitly supplied scope configurations.
- **No Blind Guessing:** Prohibits sequential ID increments (`id=1`, `id=2`, ...), GUID spraying, or dictionary enumeration.
- **Object Representation:** Immutable tuple `(Resource Type, Identifier, Owning Persona, Canonical Path)`.

### 7. Differential Validation Model Freeze
- **Comparative Baseline Methodology:**
  1. Persona A accesses Object A (Authorized Baseline: status, body structure, identity attributes).
  2. Persona B accesses Object A (Comparative Probe: observe status, body structure, data disclosure).
  3. Anonymous accesses Object A (Unauthenticated Baseline).
- **Substantive Disclosure Assertion:** An authorization bypass is asserted only if Persona B observes unauthorized data or functional access belonging to Persona A; status code variation alone is insufficient.
- **Stop-on-Proof Guarantee:** As soon as differential evidence confirms or refutes the hypothesis, the probe budget for that object/operation is terminated immediately.

---

## 6. Integration Points in Existing Codebase

1. **`backend/adaptive/contracts.py` & `app_contracts.py`:**
   - Add typed authorization contracts, enums, observation payloads, and deterministic ID generators.
2. **`backend/database.py`:**
   - Store authorization metadata and observations using existing Evidence Graph tables (`entities`, `observations`, `evidence_links`, `hypotheses`). Schema v8 handles flexible payloads via `attributes_json`, `value_json`, and `provenance_json` without destructive migrations.
3. **`backend/adaptive/hypotheses.py`:**
   - Register authorization hypothesis generators triggered by mapped API endpoints, auth surfaces, and declared role hints.
4. **`backend/adaptive/planner.py`:**
   - Add authorization validation rules to `RuleRegistry`, scoring heuristics, repetition dampening, and `PolicyGate` validation profiles.
5. **`backend/adaptive/workers/`:**
   - Introduce `bola_validator.py` and `bfla_validator.py` implementing bounded, SSRF-safe, cancelable execution matching `ApiContractValidator` standards.
6. **`backend/adaptive/run_service.py`:**
   - Coordinate authorization validation candidates within the bounded adaptive execution loop across Run A/B/C.
7. **`frontend/adaptive.js` & `frontend/index.html`:**
   - Render Authorization Intelligence section: Authenticated Contexts, Authorization Matrix, Hypotheses, Decisions, and Results with RTL Arabic styling and zero secret leakage.

---

## 7. Definition of Done for Phase 0

- [x] Full architecture review completed across contracts, planner, policy gate, graph, hypotheses, workers, database, frontend, and tests.
- [x] No unnecessary parallel subsystems proposed (no Redis, Celery, Postgres, Neo4j, or SaaS sprawl).
- [x] Integration points in current codebase mapped and documented.
- [x] Safety, mutation, and evidence invariants formally frozen.
- [x] Verified baseline passes 100% of quality gates:
  - `compileall`: PASS
  - `Ruff`: PASS
  - `MyPy`: PASS (41 source files)
  - `Bandit`: PASS
  - `pip-audit`: PASS
  - 226/226 Unit & Integration Tests: PASS
  - Test Coverage: 86% local / 85% CI (Threshold >= 80%)
  - Chromium E2E: PASS
- [x] Execution checklist `BREACHSIGNAL_API_AUTHORIZATION_VALIDATION_V1_CHECKLIST.md` created in root.
- [x] Zero regressions introduced.

