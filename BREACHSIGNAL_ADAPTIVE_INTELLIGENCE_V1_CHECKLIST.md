# BreachSignal Adaptive Intelligence v1 — Execution Checklist

**Branch:** `feature/breachsignal-adaptive-intelligence-v1`  
**Base:** `main`  
**Status:** PASS

---

## Persisted State

- Base main SHA: `046c146d62aa5c99d7018d5ada35731e74fa374c`
- Feature branch SHA at Phase 0 acceptance: `da5c49eb6655867b7bfd69abf46a5e19f87eba66`
- Current phase: `Phase 4 — NOT_STARTED`
- Last completed phase: `Phase 3`
- CI: `PASS — GitHub Actions run 42051971081 (7/7 jobs)`
- Coverage: `83% — 100 tests`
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
| 1 | Adaptive Contracts & SQLite Schema | PASS | `5ab861b`, `07b7e94`, `12e1834` | PASS — schema/readback tests | PASS — 42045820546 | 0 actionable | Schema v8, typed contracts, deterministic IDs; collector behavior unchanged |
| 2 | Observation Normalizer & Evidence Graph | PASS | `8692852`, `84872b6`, `da4ca0f` | PASS — deterministic normalization/readback | PASS — 42048707793 | 0 actionable | Existing collectors normalized; no planner/API/UI activation |
| 3 | Hypothesis Engine | PASS | `6bd01f7`, `f98abb4`, `df0710e` | PASS — lifecycle/rules/restart | PASS — 42051971081 | 0 actionable | Deterministic evidence-backed state machine; compact read-only UI; no planner/LLM |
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
- Browser E2E: `PASS — Chromium`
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


### Phase 2 — Observation Normalizer & Evidence Graph

- Status: `PASS`
- Commit SHA(s): `86928523cb64c304cc3cfe953c3f251b105f48d2`, `84872b653512764a578ccac372e7b6fdddac25b5`, `da4ca0f0755ae39865b241b55e9603130383757a`
- Files changed: `backend/adaptive/normalizer.py`, `backend/adaptive/graph.py`, `backend/adaptive/__init__.py`, `backend/database.py`, `backend/services/scan_service.py`, `backend/main.py`, `tests/test_adaptive_normalizer.py`, `docs/ADAPTIVE_INTELLIGENCE.md`, `docs/ARCHITECTURE.md`
- Normalization: existing Surface OSINT, DNS Hygiene, Certificate Transparency, GitHub findings, urlscan results, and sanitized manual stealer ingest mapped into durable observations/evidence
- Raw evidence: collector details/findings retained in `COLLECTOR_RAW` observations
- Entity identity: stable natural identity key plus run-scoped deterministic entity IDs before dedupe
- Graph semantics: evidence-derived relationships only; equivalent evidence dedupes without graph spam
- DNS integrity: timeout/query/malformed failures remain `QUERY_FAILURE`; no false absence or MX relationships are generated
- Provenance: `LIVE`, `MANUAL`, `SIMULATED`, and collector status/layer survive normalization
- Material delta: compares entity/relationship/normalized observation state to explicit `previous_run_id`, excluding volatile raw timing payloads
- Manual stealer boundary: only sanitized parser records are normalized; plaintext passwords and original upload text are not copied
- Public adaptive API: `NONE`
- Frontend graph/UI: `NONE` — intentionally deferred until later API/UX phases
- CI: `PASS — run 42048707793 — 7/7 jobs`
- Tests: `90 PASS` on Python 3.11/3.12/3.13
- Coverage: `81%` (gate remains >= 80%)
- Security checks: `PASS — pip-audit + Bandit + secret check`
- Docker: `PASS — Container build`
- Browser E2E: `PASS — Chromium`
- Warnings: `0 actionable validation/product warnings`
- Acceptance gate: `PASS`
- Known limitations: Phase 2 stores/querys evidence internally only; hypothesis lifecycle and planner decisions are not active
- Next phase: `Phase 3 — Hypothesis Engine`


### Phase 3 — Hypothesis Engine

- Status: `PASS`
- Commit SHA(s): `6bd01f79bbde4f05a194b946b949a1f2295884e6`, `f98abb43bd878cc87d3683e0ab551a487161561b`, `df0710efdaf409b3de6c38da8761fef19f7cac19`
- Core: deterministic `HypothesisEngine` with `OPEN`, `SUPPORTED`, `WEAKENED`, `CONTRADICTED`, `CONFIRMED`, `REJECTED`, and `SATURATED`
- Operations: `create_hypothesis`, `support_hypothesis`, `weaken_hypothesis`, `contradict_hypothesis`, `confirm_hypothesis`, `reject_hypothesis`, `saturate_hypothesis`
- Evidence integrity: every state-changing relation references persisted evidence; duplicate relations are idempotent and contradictions remain retained
- Confidence: deterministic evidence-weighted recalculation with persisted explanation in rationale
- Confirmation safety: no automatic confirmation; prior support plus distinct `LIVE` or `MANUAL` evidence is required; `SIMULATED/NONE` cannot confirm
- Closed states: `REJECTED` and `SATURATED` remain closed unless explicit new material evidence reopens the hypothesis
- Initial rules: new CT subdomain, technology exposure, DNS hygiene gap, external urlscan signal, and material surface change
- Persistence: hypothesis state and evidence counts reconstruct successfully after database restart
- Frontend: compact read-only Hypotheses table rendered inside the existing scan result; no new graph UI
- Public API family: `NONE`; only an additive `adaptive_hypotheses` summary is returned by the existing scan response, with dedicated adaptive APIs deferred to Phase 6
- Planner / LLM: `NONE`
- CI: `PASS — run 42051971081 — 7/7 jobs`
- Tests: `100 PASS` on Python 3.11/3.12/3.13
- Coverage: `83%` (gate remains >= 80%)
- Security checks: `PASS — pip-audit + Bandit + secret check`
- Docker: `PASS — Container build`
- Browser E2E: `PASS — Chromium`
- Warnings: `0 actionable validation/product warnings`
- Acceptance gate: `PASS`
- Known limitations: hypotheses do not select or execute actions in Phase 3; deterministic planner work begins only in Phase 4
- Next phase: `Phase 4 — Deterministic Adaptive Planner`

---

## Final Merge Gate

- [x] Phase 0 PASS
- [x] Phase 1 PASS
- [x] Phase 2 PASS
- [x] Phase 3 PASS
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
