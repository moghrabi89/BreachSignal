# BreachSignal — Internal OVP Functional Parity Review

## Final Canonical Closure — 17/17 Capability Classes

**Version:** 1.8.0  
**Canonical executable closure SHA:** `515f7733668d3d9538ffdc81a679c8280b9a59b1`  
**Primary remediation lineage:** `4f2c035` → `6e5636a` → `23b37ce` → `515f773`  
**Canonical executable CI:** GitHub Actions `42422434814`  
**Status:** **CLOSED / PASS — 17/17 CANONICALLY CLOSED ✅**  
**Date:** 2026-11-08

---

## 1. Final Independent Closure Basis

The final closure is based on executable evidence, not checklist assertions alone.

The previously identified gap between:

`Implemented/Tested → Production-Reachable → Policy-Governed → Correct Runtime Context → Real Registry Dispatch → Worker Execution → Evidence → Persistence → API Readback → Retest/Regression`

has been remediated and revalidated.

The final acceptance model deliberately separates two security domains:

1. **Persisted evidence context** — safe, redacted, durable metadata in SQLite / Evidence Graph.
2. **Ephemeral authorized runtime context** — credentials/session material held in memory only for an authorized execution and never serialized into planner traces, SQLite, audit payloads, or API read models.

Persisted redacted authentication metadata is **never promoted back into a plaintext credential**.

---

## 2. Canonical End-to-End Dependency Map

### Production entry/readback path

```text
POST /api/scans
  ↓
Target policy + authorization guard
  ↓
Persistent Scan Job / Job Runner
  ↓
scan_service.run_scan()
  ↓
Collectors + ObservationNormalizer
  ↓
EvidenceGraphService → SQLite Schema v8
  ↓
HypothesisEngine
  ↓
DeterministicPlanner + PolicyGate
  ↓
planner_traces.input_state_json
  ↓
AdaptiveRunService.continue_run()
  ↓
_build_dispatch_context() — evidence-only typed resolver
  ↓
optional runtime_context — ephemeral in-memory authorization material only
  ↓
Required Context Gate
  ├─ context complete → real registry dispatch
  └─ context missing → SKIPPED_CONTEXT / MISSING_EXECUTION_CONTEXT
  ↓
run_adaptive_collector()
  ↓
Concrete Worker
  ↓
ObservationNormalizer
  ↓
Evidence Graph / SQLite persistence
  ↓
GET /api/adaptive/runs/{run_id}
GET /api/adaptive/runs/{run_id}/observations
GET /api/adaptive/runs/{run_id}/hypotheses
GET /api/adaptive/runs/{run_id}/decisions
```

### Closure invariant

A capability is not treated as executed merely because its worker exists or returns `completed`.

For context-dependent workers, execution requires the evidence/runtime prerequisites for that specific worker. Missing prerequisites produce a non-executing `SKIPPED_CONTEXT` trace rather than fabricated execution material.

---

## 3. Final Forensic Gap Remediation

### G-01 — Synthetic execution-context fallbacks

**Previous defect:** production context resolution could fabricate default object IDs, parameters, workflow invariants, lifecycle records, exploitability hypotheses, and authentication material.

**Final state: REMEDIATED.**

- `AdaptiveRunService._build_dispatch_context()` resolves typed objects only from persisted observations and explicit candidate metadata.
- Planner fallback IDs such as `usr-100`, placeholder invariant IDs, and `finding-01` were removed from the production decision path.
- Missing required context is detected before collector dispatch.
- Missing context is recorded as `SKIPPED_CONTEXT`.
- An iteration containing only context skips terminates safely with `MISSING_EXECUTION_CONTEXT`.
- `test_context_resolver_is_evidence_only_and_never_synthesizes_context` verifies both absence of synthetic fallback material and typed reconstruction from real evidence.

### G-02 — Full production entrypoint and API readback proof

**Previous defect:** the former “master production” test created an adaptive run manually, called `continue_run()` directly, and read state from the database snapshot rather than proving the HTTP entrypoint and API readback.

**Final state: REMEDIATED.**

`test_master_production_pipeline_end_to_end_full_reachability` now:

- starts the real `TestServer`,
- creates the authorized asset through `/api/assets`,
- submits the scan through real `POST /api/scans`,
- uses `scope_preset=CONTINUOUS_RETEST`,
- polls the persistent job through `/api/scans/{job_id}`,
- reads the generated adaptive run through `/api/adaptive/runs`,
- reads run details, observations, hypotheses, and decisions through the protected HTTP API,
- verifies the selected policy profile is persisted and returned through the API.

External/deep collectors are disabled in this acceptance path; the reserved `example.com` target is used to keep the test deterministic and bounded.

### G-03 — Authenticated execution without secret persistence

**Final state: REMEDIATED.**

`AdaptiveRunService` now accepts an optional `runtime_context` for authorized, ephemeral execution material.

- It exists only in memory for the service instance.
- It is merged only immediately before the context gate / worker dispatch.
- It is never written into planner traces or SQLite.
- Redacted `AUTH_CONTEXT_OBSERVED` records may reconstruct analytical metadata, but do not recreate the credential.
- Existing authenticated lifecycle tests now supply their real in-memory bearer contexts explicitly instead of relying on fabricated credentials.

---

## 4. Canonical 17-Capability Matrix

| # | Capability Class | Production Reachable | Policy Governed | Context Gate | Real Registry / Worker Proof | Persistence / Readback | Retest / Regression | Final |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | Surface OSINT & Discovery | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 2 | DNS Hygiene & Defenses | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 3 | Certificate Transparency | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 4 | Credential Exposure & Stealer Ingestion | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 5 | Application Surface Mapping | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 6 | Authenticated App Mapping | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 7 | Authorization Matrix Analysis | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 8 | BOLA / IDOR Detection | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 9 | BFLA Detection | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 10 | Token & Session Telemetry | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 11 | Targeted DAST Validation | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 12 | Business Logic Sequencing | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 13 | Replay & Idempotency | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 14 | Limit & Boundary Enforcement | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 15 | Approval & Separation of Duties | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 16 | Controlled Exploitability Proof | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 17 | Continuous Retest & Closure | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |

The taxonomy is strictly **17 classes**. Passive exposure remains part of Surface OSINT; stealer ingestion remains part of Credential Exposure.

---

## 5. Acceptance Evidence by Layer

### A. Full HTTP production path

Primary proof:

- `tests/test_ovp_17_capability_production_closure.py::test_master_production_pipeline_end_to_end_full_reachability`

Proves the real server entrypoint, persistent scan job, scan service, adaptive run creation, policy-profile persistence, and protected API readback.

### B. Real registry capability dispatch

Primary proof:

- `tests/test_ovp_17_capability_production_closure.py::test_ovp_17_capabilities_production_dispatch_matrix`

This suite uses the real registry, not a mock runner, for the capability worker matrix.

Specific strict assertions include:

- BOLA verdict must be conclusive; `INCONCLUSIVE` is rejected and at least one differential comparison is required.
- Targeted SQLi DAST must evaluate at least one real `InputParameter`.
- Authorization Matrix must normalize and persist its entity/observation.
- Business-logic workers receive explicit invariants.
- Controlled exploitability and targeted retest execute through registered worker adapters.

### C. Evidence-only context integrity

Primary proof:

- `test_context_resolver_is_evidence_only_and_never_synthesizes_context`

Verifies no object identity, input parameter, invariant, lifecycle record, hypothesis, or credential is fabricated when evidence is absent.

### D. Authenticated lifecycle

Primary proof:

- `tests/test_auth_loop_integration.py`
- `tests/test_auth_app_loop_integration.py`
- `tests/test_bola_validator.py`
- `tests/test_bfla_validator.py`
- `tests/test_auth_app_mapper.py`
- `tests/test_auth_diff_validator.py`
- `tests/test_boundary_validator.py`

The integration loops use explicit ephemeral runtime authorization context. Secrets are not reconstructed from persisted evidence.

### E. DAST / Business Logic / Exploitability / Retest

Primary proof families:

- `tests/test_sqli_validator.py`
- `tests/test_xss_validator.py`
- `tests/test_ssti_ssrf_lfi_validators.py`
- `tests/test_command_api_validators.py`
- `tests/test_dast_loop_integration.py`
- `tests/test_sequence_prereq_validator.py`
- `tests/test_replay_idempotency_validator.py`
- `tests/test_limit_boundary_validator.py`
- `tests/test_approval_state_validator.py`
- `tests/test_business_logic_loop_integration.py`
- `tests/test_exploitability_prover.py`
- `tests/test_exploitability_loop_integration.py`
- `tests/test_retest_executor.py`
- `tests/test_continuous_retest_loop_integration.py`

---

## 6. Canonical CI Evidence

### GitHub Actions Run `42422434814`

Target SHA: `515f7733668d3d9538ffdc81a679c8280b9a59b1`

| Gate | Result |
|---|---|
| Python 3.11 | PASS |
| Python 3.12 | PASS |
| Python 3.13 | PASS |
| Security gates | PASS |
| Software Bill of Materials | PASS |
| Container build | PASS |
| Browser E2E (Chromium) | PASS |

Python 3.13 executable metrics:

- **415 / 415 tests PASS**
- **Coverage: 88%**
- **10,784 statements / 1,335 missed**
- **Ruff: PASS**
- **MyPy: 69 source files / 0 issues**

Security evidence:

- `pip-audit`: **No known vulnerabilities found**
- Bandit medium/high gate: **PASS**
- committed-secret gate: **PASS**

Browser evidence:

- **1 test / 1 pass / 0 fail**
- browser smoke: auth, identity, SSE, asset write

Supply-chain artifacts:

- `breachsignal-sbom` digest: `sha256:bdb4a90c44cce61d766610b06a1fe0f2ef0d2bde3d7ab2a496cb51e3b9756764`
- `coverage-3.13` digest: `sha256:faf62f54f6d814f9f4e6162e09029840d48335325f600041d84dd9e5468b48c0`

---

## 7. Remediation / CI Audit Trail

The final green state was not accepted until the full gates passed:

1. `6e5636a` — introduced evidence-only resolution, required-context gate, removed Planner synthetic fallback IDs, and replaced the master acceptance path with real HTTP scan/API readback.
   - CI `42422127166`: failed two legacy authenticated lifecycle tests because the new gate correctly refused execution without runtime credentials.
2. `23b37ce` — introduced explicit in-memory `runtime_context` and updated authenticated lifecycle tests to supply their existing ephemeral credentials.
   - CI `42422379613`: stopped at Ruff due one import-order issue.
3. `515f773` — import-order-only correction.
   - CI `42422434814`: **7/7 PASS**.

No security gate was weakened to obtain the green result.

---

## 8. Security Invariants Preserved

The closure preserves the project’s established safety model:

- local-first / single-company / single-instance / single-admin architecture,
- SQLite Schema v8 integrity,
- no anonymous administration,
- Argon2id, CSRF and throttling controls,
- SSRF protections,
- bounded non-destructive validators,
- no blind brute force,
- no uncontrolled mutation,
- no plaintext session/token persistence,
- `HIBP QUERY_FAILED != CLEAN`,
- evidence provenance and auditability,
- backup/restore integrity.

---

## 9. Residual Governance Items — Not Functional-Parity Blockers

These remain governance/supply-chain hardening opportunities and are **not** counted as OVP functional capability failures:

- `main` branch protection is currently disabled.
- current commits are unsigned.
- release provenance can be strengthened further by binding future signed tags, immutable release SHAs, SBOM digest, and container digest.

They should be handled as a separate repository-governance program rather than conflated with the 17 OVP functional capabilities.

---

## 10. Final Canonical Verdict

```text
========================================================================================
BREACHSIGNAL INTERNAL OVP FUNCTIONAL PARITY: CLOSED / PASS
17 / 17 CAPABILITY CLASSES CANONICALLY CLOSED
========================================================================================
Executable closure SHA: 515f7733668d3d9538ffdc81a679c8280b9a59b1
Canonical CI:          42422434814 — 7/7 PASS
Tests:                 415/415 PASS
Coverage:              88% — 10,784 statements / 1,335 missed
Ruff:                  PASS
MyPy:                  69/69 source files, 0 issues
Security gates:        PASS
Browser E2E:           1/1 PASS
Container build:       PASS
SBOM:                  PASS
Context integrity:     Evidence-only persisted resolver + ephemeral runtime credentials
Missing context:       SAFE SKIP — never synthetic execution
========================================================================================
```

**Closure state:** **CLOSED — EXECUTABLE TRUTH VERIFIED.**
