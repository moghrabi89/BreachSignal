# BreachSignal Adaptive Intelligence v1 — Execution Checklist

**Branch:** `feature/breachsignal-adaptive-intelligence-v1`  
**Base:** `main`  
**Status:** PASS

---

## Persisted State

- Base main SHA: `046c146d62aa5c99d7018d5ada35731e74fa374c`
- Feature branch SHA at Phase 0 acceptance: `da5c49eb6655867b7bfd69abf46a5e19f87eba66`
- Current phase: `Phase 2 — NOT_STARTED`
- Last completed phase: `Phase 1`
- CI: `PASS — GitHub Actions run 42045820546 (7/7 jobs)`
- Coverage: `81% — 83 tests`
- Warnings: `0 validation/product warnings`

### Phase 0 Baseline Snapshot

- Release: `1.0.1`
- SQLite schema version: `7`
- Execution model: Local-first / Single-company / Single-instance / Single-admin / SQLite / FastAPI / Docker
- API surface: health/readiness/config; stats/findings; scan; stealer ingest/revoke; IAB; assets; STIX/TAXII read APIs; local admin/session/API-key administration; audit anchoring; backup/verify/restore.
- Existing collectors: Surface OSINT, DNS Hygiene, Certificate Transparency, GitHub live, urlscan, manual stealer ingest; deterministic simulated/demo collectors remain explicitly labelled and gated.
- Frontend navigation: Domain Scanner, Alerts, Stealer Logs, IAB, Assets, Integrations, Executive Report.
- Baseline test count: `75`
- Coverage gate: `>= 80%`
- CI jobs: Python 3.11, Python 3.12, Python 3.13, Security gates, SBOM, Browser E2E (Chromium), Container build.
- Base `main` CI: `PASS — run 41993989895`
- Phase 0 CI: `PASS — run 42037994676`
- Docker build: `PASS` in authoritative CI.
- Product behavior changes in Phase 0: `None`.

---

## Phase Gates

| Phase | Name | Status | Commit(s) | Local Checks | CI | Warnings | Notes |
|---|---|---|---|---|---|---|---|
| 0 | Baseline, Governance & Execution Freeze | PASS | `da5c49e` | PASS — governance/readback | PASS — 42037994676 | 0 | First commit contains only canonical plan/checklist; no product behavior changed |
| 1 | Adaptive Contracts & SQLite Schema | PASS | `5ab861b`, `07b7e94`, `12e1834` | PASS — schema/readback tests | PASS — 42043262404 | 0 actionable | Schema v8, typed contracts, deterministic IDs; collector behavior unchanged |
| 2 | Observation Normalizer & Evidence Graph | NOT_STARTED | — | — | — | — | — |
| 3 | Hypothesis Engine | NOT_STARTED | — | — | — | — | — |
| 4 | Deterministic Adaptive Planner | NOT_STARTED | — | — | — | — | — |
| 5 | Adaptive Run Loop, Delta & Saturation | NOT_STARTED | — | — | — | — | — |
| 6 | Backend API & Operational Controls | NOT_STARTED | — | — | — | — | — |
| 7 | Frontend Adaptive Intelligence UX | NOT_STARTED | — | — | — | — | — |
| 8 | Hardening, Non-Regression & Release Gate | NOT_STARTED | — | — | — | — | — |

---

## Mandatory Quality Gates

- [x] All compatible tests pass.
- [x] Repository CI for the phase is green before marking `PASS`.
- [x] Zero validation/product warnings in the supported execution path.
- [x] Ruff clean.
- [x] MyPy clean.
- [x] Coverage threshold not reduced.
- [x] Security gates pass.
- [x] No valid test disabled to obtain green status.
- [x] Incompatible tests documented with reason/environment/equivalent evidence.
- [x] Existing BreachSignal security invariants preserved.
- [x] SQLite integrity/readback passes.
- [x] Docker/container build passes where supported.
- [x] Browser E2E passes where supported.
- [x] Documentation synchronized with implementation.
- [x] No secret/config leakage.
- [x] Checklist updated before phase closure.

---

## Incompatible / Environment-Limited Checks

| Check | Status | Reason | Required Environment | Equivalent Evidence |
|---|---|---|---|---|
| Local Docker build | ENV_LIMITED | Docker CLI is unavailable in the executor environment | Docker-capable runner | Authoritative CI `Container build` PASS in run 42037994676 |
| Full local browser E2E | ENV_LIMITED | Repository browser runtime is not provisioned in the connector executor | Playwright + Chromium runner | Authoritative CI `Browser E2E (Chromium)` PASS in run 42037994676 |
| Full local repository suite | ENV_LIMITED | Execution is performed through the connected GitHub repository rather than a local repository checkout | Repository checkout with project dependencies | Authoritative CI ran the full compatible matrix and PASSed 7/7 jobs |

---

## Phase Closures

### Phase 0 — Baseline, Governance & Execution Freeze

- Status: `PASS`
- Commit SHA(s): `da5c49eb6655867b7bfd69abf46a5e19f87eba66`
- Files changed: `BREACHSIGNAL_ADAPTIVE_INTELLIGENCE_V1_EXECUTION_PLAN.md`, `BREACHSIGNAL_ADAPTIVE_INTELLIGENCE_V1_CHECKLIST.md`
- Local tests: governance/content/readback checks PASS; environment-limited repository checks delegated to authoritative CI
- CI: `PASS — run 42037994676 — 7/7 jobs`
- Coverage: `80% — 75 tests`
- Warnings: `0 validation/product warnings`; GitHub runner emitted only its standard `git init` default-branch hint
- Security checks: `PASS — pip-audit + Bandit + secret check`
- Docker: `PASS — CI Container build`
- Browser E2E: `PASS — Chromium`; teardown hardened to close browser/SSE first and terminate the child server deterministically
- Incompatible checks: documented above with equivalent CI evidence
- Acceptance gate: `PASS`
- Known limitations: local executor does not provide Docker or a materialized repository browser environment; authoritative CI is the phase success gate by policy
- Next phase: `Phase 1 — Adaptive Contracts & SQLite Schema`


### Phase 1 — Adaptive Contracts & SQLite Schema

- Status: `PASS`
- Commit SHA(s): `5ab861bc51a3c50fb888d0623af9ad1fddeb4810`, `07b7e947575f17c78ca7163629d4511d01aba599`, `12e1834bed5cf6eb6f8c938e3b22c63a7e188db3`
- Files changed: `backend/database.py`, `backend/adaptive/contracts.py`, `backend/adaptive/__init__.py`, `tests/test_adaptive_schema.py`, `e2e/browser.test.mjs`, `docs/ARCHITECTURE.md`, `docs/OPERATIONS.md`
- Schema: `v7 → v8` additive migration; existing v1.0.x data preserved
- Contracts: `AdaptiveRun`, `Observation`, `Entity`, `Relationship`, `EvidenceLink`, `Hypothesis`, `PlannerCandidate`, `PlannerDecision`, `ExecutionPolicy`, `PlannerTrace`
- Identity: deterministic namespaced adaptive IDs
- Persistence: FK-backed adaptive tables, indexes, idempotent run/entity/observation upserts, readback and foreign-key verification
- Existing collector behavior: `UNCHANGED`
- Public planner behavior/API: `NONE`
- CI: `PASS — run 42045820546 — 7/7 jobs`
- Tests: `83 PASS` on Python 3.11/3.12/3.13
- Coverage: `81%` (gate remains >= 80%)
- Security checks: `PASS — pip-audit + Bandit + secret check`
- Docker: `PASS — Container build`
- Browser E2E: `PASS — Chromium`
- Warnings: `0 actionable validation/product warnings`; runner/tool informational hints are non-product and non-blocking
- Acceptance gate: `PASS`
- Known limitations: Phase 1 intentionally does not normalize collector output or activate hypotheses/planner logic
- Next phase: `Phase 2 — Observation Normalizer & Evidence Graph`

---

## Final Merge Gate

- [x] Phase 0 PASS
- [x] Phase 1 PASS
- [ ] Phase 2 PASS
- [ ] Phase 3 PASS
- [ ] Phase 4 PASS
- [ ] Phase 5 PASS
- [ ] Phase 6 PASS
- [ ] Phase 7 PASS
- [ ] Phase 8 PASS
- [ ] Final branch CI green
- [ ] Final warnings = 0
- [ ] Final coverage gate maintained
- [ ] Adaptive proof scenario PASS
- [ ] Documentation readback PASS
- [ ] Merge to `main`
- [ ] Post-merge readback
