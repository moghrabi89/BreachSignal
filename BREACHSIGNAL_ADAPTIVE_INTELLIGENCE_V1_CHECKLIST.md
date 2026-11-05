# BreachSignal Adaptive Intelligence v1 — Execution Checklist

**Branch:** `feature/breachsignal-adaptive-intelligence-v1`  
**Base:** `main`  
**Status:** NOT_STARTED

---

## Persisted State

- Base main SHA: `TBD`
- Feature branch SHA: `TBD`
- Current phase: `Phase 0`
- Last completed phase: `None`
- CI: `TBD`
- Coverage: `TBD`
- Warnings: `TBD`

---

## Phase Gates

| Phase | Name | Status | Commit(s) | Local Checks | CI | Warnings | Notes |
|---|---|---|---|---|---|---|---|
| 0 | Baseline, Governance & Execution Freeze | NOT_STARTED | — | — | — | — | — |
| 1 | Adaptive Contracts & SQLite Schema | NOT_STARTED | — | — | — | — | — |
| 2 | Observation Normalizer & Evidence Graph | NOT_STARTED | — | — | — | — | — |
| 3 | Hypothesis Engine | NOT_STARTED | — | — | — | — | — |
| 4 | Deterministic Adaptive Planner | NOT_STARTED | — | — | — | — | — |
| 5 | Adaptive Run Loop, Delta & Saturation | NOT_STARTED | — | — | — | — | — |
| 6 | Backend API & Operational Controls | NOT_STARTED | — | — | — | — | — |
| 7 | Frontend Adaptive Intelligence UX | NOT_STARTED | — | — | — | — | — |
| 8 | Hardening, Non-Regression & Release Gate | NOT_STARTED | — | — | — | — | — |

---

## Mandatory Quality Gates

- [ ] All compatible tests pass.
- [ ] Repository CI for the phase is green before marking `PASS`.
- [ ] Zero warnings in the supported execution path.
- [ ] Ruff clean.
- [ ] MyPy clean.
- [ ] Coverage threshold not reduced.
- [ ] Security gates pass.
- [ ] No valid test disabled to obtain green status.
- [ ] Incompatible tests documented with reason/environment/equivalent evidence.
- [ ] Existing BreachSignal security invariants preserved.
- [ ] SQLite integrity/readback passes.
- [ ] Docker/container build passes where supported.
- [ ] Browser E2E passes where supported.
- [ ] Documentation synchronized with implementation.
- [ ] No secret/config leakage.
- [ ] Checklist updated before phase closure.

---

## Incompatible / Environment-Limited Checks

| Check | Status | Reason | Required Environment | Equivalent Evidence |
|---|---|---|---|---|
| TBD | TBD | TBD | TBD | TBD |

---

## Phase Closure Template

### Phase X — NAME

- Status:
- Commit SHA(s):
- Files changed:
- Local tests:
- CI:
- Coverage:
- Warnings:
- Security checks:
- Docker:
- Browser E2E:
- Incompatible checks:
- Acceptance gate:
- Known limitations:
- Next phase:

---

## Final Merge Gate

- [ ] Phase 0 PASS
- [ ] Phase 1 PASS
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