# BreachSignal — Forensic Remediation Dependency & Trust Map

**Date:** 2026-11-08  
**Program:** Post-audit executable-truth remediation  
**Audit baseline:** `v1.11.0 / 4f0371cd6ff835152a1cc11fe7a8178038310d80`  
**Remediation implementation baseline:** `e58d979211b48182c30a1f5656e3765ac544c2e2`  
**Implementation verification CI:** `42510283291 — 8/8 PASS`  
**Canonical parity state:** **REMEDIATION IMPLEMENTED / INDEPENDENT 17/17 RE-CERTIFICATION PENDING**

> This record closes the engineering remediation program for the independently reproduced counterexamples. It does **not** convert remediation into an automatic 17/17 canonical closure. A fresh independent forensic review must re-establish the complete closure chain on the post-remediation executable baseline.

---

## 1. Canonical Dependency Map

```text
Authenticated Admin / Analyst
        │
        ├── Target authorization + policy profile
        │
        ├── Execution grant (advanced/mutating validation)
        │
        └── Ephemeral runtime_context
             ├── owner AuthContext
             ├── challenger AuthContext(s)
             ├── unauthorized AuthContext(s)
             └── RFI controlled canary URL + secret marker
        │
        ▼
POST /api/scan or /api/scans
        │
        ▼
scan_service.run_scan()
        │
        ├── consume/validate execution authority
        ├── convert secrets to in-memory AuthContext
        └── never persist ScanRequest.runtime_context
        │
        ▼
AdaptiveRunService
        │
        ├── reconstruct persisted evidence/lifecycle state
        ├── merge memory-only runtime material
        ├── required-context gate
        └── derive finding-specific endpoint map
        │
        ▼
DeterministicPlanner
        │
        ├── Evidence Graph / material delta
        ├── policy class
        └── RFI candidate only when FILE_INCLUSION_SUSPECTED
        │
        ▼
PolicyGate
        │
        ├── operation methods
        ├── mutation authorization
        └── execution-grant identity
        │
        ▼
run_adaptive_collector()
        │
        ├── allowlist
        ├── dispatch-time execution-semantics revalidation
        └── explicit-signature context forwarding
        │
        ▼
Concrete Worker
        │
        ├── DAST / RFI
        ├── Business Logic
        ├── Controlled Exploitability
        └── Targeted Retest
        │
        ▼
ObservationNormalizer
        │
        ├── typed injection evidence
        ├── typed business-logic evidence
        ├── typed exploitability evidence
        └── typed retest/regression evidence
        │
        ▼
EvidenceGraphService → SQLite
        │
        ▼
Protected Adaptive API
        │
        ▼
Pure-DOM Operator UI / Browser E2E
        │
        ▼
Retest / Regression / Re-open lifecycle
        │
        ▼
GitHub CI: Python ×3 + Security + SBOM + Container + Providers + Chromium
```

### Trust invariant

No layer may upgrade **missing, failed, ambiguous or transport-only evidence** into a successful security verdict. Missing authoritative evidence must remain `INCONCLUSIVE`, `INSUFFICIENT_EVIDENCE`, `SKIPPED_CONTEXT`, or another explicitly non-closing state.

---

## 2. True RFI End-to-End Dependency Map

```text
Authorized operator
  │
  ├─ target application endpoint + typed file/include parameter
  ├─ rfi_probe_url = operator-controlled remote canary
  └─ rfi_canary_marker = secret exact marker (memory only)
  │
  ▼
ScanRequest.runtime_context (excluded from serialization)
  │
  ▼
scan_service → AdaptiveRunService runtime merge
  │
  ▼
Planner: VALIDATE_REMOTE_FILE_INCLUSION
  │
  ▼
Required-context gate
  ├─ no URL/marker/parameter → SKIPPED_CONTEXT
  └─ complete → PolicyGate
  │
  ▼
Registry → RfiValidator
  │
  ├─ validate absolute HTTP(S) canary
  ├─ reject embedded credentials
  ├─ require target origin != canary origin
  ├─ negative control: breachsignal-rfi-control.invalid
  └─ controlled remote-canary probe
  │
  ▼
Target application performs server-side fetch
  │
  ▼
Exact remote marker appears in TARGET response
  │
  ▼
CONFIRMED + CONTROLLED_REMOTE_CANARY metadata
  │
  ▼
ObservationNormalizer
  │
  ▼
INJECTION_SIGNAL_OBSERVED
  │
  ▼
SQLite Evidence Graph
  │
  ▼
Protected Adaptive API
  │
  ▼
DAST Intelligence UI
  │
  ▼
Chromium assertion: "RFI in parameter 'file'" + proof summary
```

### RFI acceptance proof

The CI fixture uses **two real local HTTP origins**:
1. an authorized target fixture;
2. a separate operator-canary fixture.

The target performs the server-side fetch itself. The RFI worker does not infer RFI from reflection, local traversal, or a mocked verdict. The exact canary marker must traverse the remote origin → target include → target response → typed evidence → SQLite → API → browser chain.

---

## 3. Continuous Retest / Closure Dependency Map

```text
Persisted FindingLifecycleRecord
        +
Finding-specific endpoint
        +
Class-specific verification signal
        │
        ▼
TargetedRetestExecutor
        │
        ├─ same-origin redirect enforcement
        ├─ status 0 / 5xx → INCONCLUSIVE_RETRY
        ├─ missing endpoint → INCONCLUSIVE_RETRY
        └─ unsupported generic class → INCONCLUSIVE_RETRY
        │
        ▼
RetestEvidence
        │
        ├─ VERIFIED_FIXED → only authoritative class-specific evidence
        ├─ STILL_VULNERABLE → regression/re-open path
        └─ INCONCLUSIVE_RETRY → lifecycle unchanged
        │
        ▼
retest_verdicts / regression_events
        │
        ▼
Normalizer → RETEST_VERDICT_OBSERVED
        │
        ▼
SQLite → API → Browser
```

The browser fixture now creates the lifecycle record and remediation claim, executes the real retest worker, and refuses to continue unless the typed closure observation is actually readable from SQLite.

---

## 4. Forensic Finding → Remediation Matrix

| Finding | Material defect | Remediation dependency | Executable proof |
|---|---|---|---|
| F1 | transport/5xx could become verified closure | class-aware fail-closed retest semantics | adversarial status 0/5xx tests + real Browser closure chain |
| F2 | fallback `/api/test`; typed retest evidence absent | endpoint map + signature-aware registry + normalizer contract | registry request target assertion + SQLite `RETEST_VERDICT_OBSERVED` |
| F3 | rollback inferred from status equality | canonical pre/post state equivalence | failed DELETE with unchanged HTTP status but changed body → cleanup FAILED |
| F4 | equal 2xx status treated as idempotency | resource/effect identity comparison | two `201` responses with different IDs → violation |
| F5 | 5xx could become ENFORCED; synthetic 400 | explicit rejection set + observed status preservation | 503 → INCONCLUSIVE with status 503 |
| F6 | failure conflated with approval/state enforcement | explicit policy status semantics | 0/500/503/202 → INCONCLUSIVE |
| F7 | 404/202 treated causally | prerequisite + positive-control sequence | 404/202 → INCONCLUSIVE; three-step causal proof for violation |
| F8 | browser rendered seeded closure | real worker → typed SQLite → protected API → browser | Chromium requires real retest evidence before rendering |
| F9 | LFI label overstated RFI proof | independent controlled `RfiValidator` | two-origin HTTP RFI + typed persistence + browser readback |
| F10 | historical/current docs could be read as one authority | explicit supersession markers + current remediation record | repository + Drive current-state synchronization |
| F11 | retest could follow cross-origin redirect | same-origin redirect handler | second origin remains unreachable in regression test |
| F12 | normal scan entrypoint lacked ephemeral credentials | memory-only runtime context handoff | serialization/redaction tests + production `scan_service` handoff |

---

## 5. Backend / Frontend / Test Dependency Matrix

| Layer | Required truth | Primary implementation | Acceptance |
|---|---|---|---|
| API model | runtime secrets cannot be durable request state | `backend/models.py` | runtime context excluded from serialization/repr |
| Scan orchestration | runtime material reaches only current authorized run | `backend/services/scan_service.py` | real AuthContext construction tests |
| Adaptive orchestration | persisted evidence + ephemeral secrets are merged without invention | `backend/adaptive/run_service.py` | required-context and lifecycle tests |
| Planner / Policy | candidates remain evidence/policy gated | `backend/adaptive/planner.py`, PolicyGate | planner + production closure suite |
| Registry | only allowlisted worker + declared args | `backend/collectors/registry.py` | real registry dispatch tests |
| RFI worker | remote content inclusion must be exact and controlled | `ssti_ssrf_lfi_validators.py::RfiValidator` | local two-origin HTTP integration |
| Business logic | verdict must express business effect, not transport heuristic | sequence/replay/limit/approval workers | adversarial counterexample suite |
| Exploitability | cleanup means restored state | `exploitability_prover.py` | pre/post canonical state comparison |
| Retest | no evidence = no closure | `retest_executor.py` | transport, endpoint, redirect and lifecycle regressions |
| Normalizer | worker verdict must become typed operator evidence | `normalizer.py` | SQLite observation-type assertions |
| Persistence | typed evidence survives durable readback | Evidence Graph / SQLite | snapshot and restart-oriented tests |
| Frontend | UI renders persisted evidence, not invented fixture verdict | `frontend/adaptive.js` | Chromium DAST + retest assertions |
| CI | same HEAD passes all acceptance families | `.github/workflows/ci.yml` | 8 required jobs |

---

## 6. Coverage and Evidence Integrity

Coverage source is the complete `backend` package. Selected OSINT collectors are no longer omitted from line measurement. The headline percentage therefore cannot silently imply that excluded backend modules were measured.

Coverage remains a **quality signal**, not parity proof. A green percentage cannot override an executable counterexample.

---

## 7. Residual / Non-Closure Items

- Historical commits are largely unsigned. This is supply-chain governance debt and is not rewritten because history rewriting would destroy forensic lineage.
- Older releases and Drive charters remain historical records; they must not be used as current closure authority.
- Generic finding types without class-specific retest semantics intentionally remain `INCONCLUSIVE_RETRY`. This prevents false closure but does not claim universal automated retest coverage.
- Current remediation removes the reproduced blockers. **Independent post-remediation forensic re-certification remains mandatory before restoring `17/17 CLOSED / PASS`.**

---

## 8. Engineering Closure Rule

```text
REMEDIATION COMPLETE
≠
CANONICAL PARITY RE-CERTIFIED
```

Engineering remediation is accepted only when the same executable HEAD passes:
- Python 3.11 / 3.12 / 3.13;
- Ruff / MyPy / unit + integration + adversarial tests;
- security gates;
- SBOM;
- container build;
- provider profiles;
- Chromium Browser E2E.

Canonical 17/17 closure requires an additional independent forensic review over the post-remediation baseline.
