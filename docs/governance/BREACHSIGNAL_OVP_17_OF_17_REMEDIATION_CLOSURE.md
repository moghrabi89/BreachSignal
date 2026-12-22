# BreachSignal — Internal OVP Functional Parity Review

> [!CAUTION]
> **HISTORICAL CLOSURE RECORD — SUPERSEDED 2026-11-08.** The v1.9.1 17/17 closure claim below is preserved for forensic lineage only. A later independent audit disproved the composite claim through executable counterexamples. The counterexamples have been remediated on current `main`, but canonical 17/17 closure remains **INDEPENDENT RE-CERTIFICATION PENDING** until a fresh post-remediation forensic review closes every capability under the current executable baseline.

## Final Canonical Closure — v1.9.1 / 17 of 17 Capability Classes

**Executable release:** `v1.9.1`  
**Executable source SHA:** `b6d5acbb64f0e6ddb10a3e166c15c30caa867bca`  
**Canonical release CI:** GitHub Actions `42450984244` — **7/7 PASS**  
**Release provenance workflow:** `42451132064` — **SUCCESS**  
**Status:** **CLOSED / PASS — 17/17 CANONICALLY CLOSED**  
**Date:** 2026-11-08

This document supersedes the earlier v1.8.0 closure record while preserving its remediation lineage as historical evidence. The final claim is based on executable production-chain evidence, policy-negative controls, real registry dispatch, persistence/readback, CI, release provenance, and a connected-chain acceptance test for the advanced capability classes.

---

## 1. Canonical Dependency / Trust Map

```text
Authenticated Admin
  ↓
Admin-only execution-grant creation
  ↓
target + policy_profile + TTL + mutation_allowed + single-use state
  ↓
POST /api/scan or POST /api/scans
  ↓
target policy / authorization enforcement
  ↓
scan_service.run_scan()
  ↓
atomic execution-grant consumption
  ↓
AdaptiveRunService
  ↓
DeterministicPlanner
  ↓
PolicyGate
  ↓
truthful operation_methods + is_mutation + execution_grant_id
  ↓
planner persistence / trace readback
  ↓
evidence-only execution-context resolution
  ↓
required-context gate
  ↓
real run_adaptive_collector registry dispatch
  ↓
dispatch-time execution-semantics revalidation
  ↓
concrete worker
  ↓
ObservationNormalizer
  ↓
Evidence Graph / SQLite Schema v9
  ↓
protected API readback
  ↓
targeted retest / regression lifecycle
```

Closure invariant:

> A worker is not considered production-reachable merely because it exists, has unit tests, or returns `completed`. The production path must preserve the authorized policy decision and evidence-backed prerequisites all the way to dispatch and persistence.

---

## 2. Critical Remediation Closure

### C-01 — PolicyGate mutation semantics were not truthful

**Final state: REMEDIATED.**

The advanced workers now declare the complete HTTP method set they can actually execute:

- Business Logic Sequence / Replay / Limit / Approval: `POST`
- Controlled Exploitability: `GET + POST + DELETE`
- Continuous Retest: `GET + POST`

The immutable execution-semantics contract is evaluated in **both** PolicyGate and registry dispatch.

Negative controls prove that capabilities 12–17 are **BLOCKED** when:

- `mutation_allowed = false`,
- the declared method set does not match the worker contract,
- explicit mutation authorization is absent,
- or the authoritative execution-grant identity is absent.

No policy/security gate was weakened to obtain green CI.

### H-01 — Profile reachability could be influenced by persisted/request-derived state

**Final state: REMEDIATED.**

Advanced profile selection is server-authoritative. Persisted evidence, material-delta hints, or prior run state cannot silently escalate a `LOCAL_SAFE` execution into an advanced profile.

### H-02 — Synthetic prerequisites in advanced workers

**Final state: REMEDIATED.**

Canonical production execution no longer fabricates:

- workflow invariants,
- exploitability hypotheses,
- lifecycle records,
- authorization identities,
- or credential/session material.

Missing required evidence produces a safe non-executing skip/block rather than synthetic proof.

### H-04 — Caller-selectable advanced execution authority

**Final state: REMEDIATED.**

Advanced scan profiles require:

- an authenticated **Admin**,
- an admin-created execution grant,
- exact target binding,
- exact policy-profile binding,
- expiry,
- explicit mutation permission when applicable,
- and atomic single-use consumption.

An Analyst cannot start an advanced scan even when supplied a valid grant.

---

## 3. Connected Advanced Production-Chain Acceptance — v1.9.1

The v1.9.1 acceptance extension proves capabilities 12–17 through the connected chain rather than isolated worker invocation:

```text
Persisted Evidence
  → Open Hypothesis
  → DeterministicPlanner
  → PolicyGate
  → Persisted Planner Decision / Trace
  → AdaptiveRunService
  → Evidence-backed Context Resolver
  → Real Registry
  → Concrete Worker
  → Normalizer
  → SQLite Readback
```

The test mocks only the **lowest outbound transport boundary** to keep execution deterministic and safe. It does **not** use a mock collector runner as closure evidence.

The connected-chain test also verifies:

- exact operation-method semantics,
- mutation classification,
- authoritative execution-grant identity,
- context completeness,
- real worker dispatch,
- durable planner traces,
- normalized evidence,
- and persistence/readback.

---

## 4. Canonical 17-Capability Closure Matrix

| # | Capability Class | Implemented | Production Reachable | Policy Governed | Context / Preconditions | Real Dispatch | Persistence / Readback | Retest / Regression | Final |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | Surface OSINT & Discovery | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 2 | DNS Hygiene & Defenses | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 3 | Certificate Transparency | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 4 | Credential Exposure & Stealer Ingestion | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 5 | Application Surface Mapping | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 6 | Authenticated App Mapping | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 7 | Authorization Matrix Analysis | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 8 | BOLA / IDOR Detection | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 9 | BFLA Detection | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 10 | Token & Session Telemetry | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 11 | Targeted DAST Validation | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 12 | Business Logic Sequencing | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 13 | Replay & Idempotency | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 14 | Limit & Boundary Enforcement | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 15 | Approval & Separation of Duties | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 16 | Controlled Exploitability Proof | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |
| 17 | Continuous Retest & Closure | PASS | PASS | PASS | PASS | PASS | PASS | PASS | **CLOSED** |

Taxonomy remains exactly **17 capability classes**.

---

## 5. Executable Quality Evidence

### GitHub Actions — `42450984244`

Target SHA: `b6d5acbb64f0e6ddb10a3e166c15c30caa867bca`

| Gate | Result |
|---|---|
| Python 3.11 | PASS |
| Python 3.12 | PASS |
| Python 3.13 | PASS |
| Security gates | PASS |
| Software Bill of Materials | PASS |
| Container build | PASS |
| Browser E2E (Chromium) | PASS |

Python 3.12 metrics:

- **418 / 418 tests PASS**
- **Coverage: 88%**
- **10,923 statements / 1,333 missed**
- **Ruff: PASS**
- **MyPy: 70 source files / 0 issues**

Security evidence:

- `pip-audit`: **No known vulnerabilities found**
- Bandit medium/high gate: **PASS**
- committed-secret gate: **PASS**

---

## 6. Release / Supply-Chain Binding

### Release `v1.9.1`

- tag `v1.9.1` resolves directly to `b6d5acbb64f0e6ddb10a3e166c15c30caa867bca`
- release is published, non-draft, non-prerelease
- release provenance workflow `42451132064` succeeded
- release assets:
  - `sbom.cyclonedx.json`
  - `sbom.sha256`
  - `image-digest.txt`
  - `release-provenance.json`

Release-asset SHA-256 digests reported by GitHub:

- `sbom.cyclonedx.json`: `ed8bcc8c9d48db7f6e6c1af904cdca48cd5780259812c5e7ae983e486fc21ea9`
- `sbom.sha256`: `9546c23df9dc47cfada8f0f3b7dfb7ae8c4ac285cde06770f389a764adcd80b3`
- `image-digest.txt`: `e1c81fe212bfb18daa11f5dca8a1c8f8468a955dbea25ecb295c4737a07d765e`
- `release-provenance.json`: `70ec2c75f24de9292b7af1da15418863194a2bd296c8dca2ab7bbcfd08f26089`

---

## 7. Residual Repository-Governance Items

These are **not functional-parity blockers**, but remain governance hardening items:

- GitHub reports `main.protected = false`.
- the canonical executable commit is unsigned.

They must not be misrepresented as completed. They belong to a separate repository-governance / provenance-hardening program.

---

## 8. Final Canonical Verdict

```text
================================================================================
BREACHSIGNAL — INTERNAL OVP FUNCTIONAL PARITY REVIEW: CLOSED / PASS
17 / 17 CAPABILITY CLASSES: CANONICALLY CLOSED
================================================================================
Executable release:       v1.9.1
Executable source SHA:    b6d5acbb64f0e6ddb10a3e166c15c30caa867bca
Canonical CI:             42450984244 — 7/7 PASS
Tests:                    418/418 PASS
Coverage:                 88% — 10,923 statements / 1,333 missed
Ruff:                     PASS
MyPy:                     70 source files / 0 issues
Security gates:           PASS
Browser E2E:              PASS
Container build:          PASS
SBOM:                     PASS
Release provenance:       42451132064 — SUCCESS
SQLite:                   Schema v9
Policy semantics:         Truthful and revalidated at dispatch
Advanced authorization:  Admin-bound, target/profile-bound, expiring, single-use grant
Synthetic prerequisites: Prohibited from canonical production proof
================================================================================
```

**Closure state:** **CLOSED / PASS — EXECUTABLE TRUTH VERIFIED.**
