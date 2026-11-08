# BreachSignal — Competitive Capability Intelligence (CCI) v1
## End-to-End Execution Plan, Dependency Map, and Closure Gates

**Plan status:** APPROVED FOR EXECUTION  
**Implementation status:** NOT STARTED  
**Prepared:** 2026-11-08  
**Canonical executable baseline:** BreachSignal v1.10.1  
**Executable SHA:** `813f7b7efdcdb633368067d36ac56fb8a9746b48`  
**Canonical CI:** `42461251590` — `8/8 PASS`  
**Release provenance:** `42461400620` — `SUCCESS`  
**Tests:** `434/434 PASS`  
**Coverage:** `85%` — `11,792 statements / 1,741 missed`  
**Persistence:** SQLite Schema v10  
**Architecture:** Local-first / Single-company / Single-instance / Single-admin / FastAPI / SQLite / Docker

---

## 1. Mission

Build a lawful, evidence-backed Competitive Capability Intelligence layer that continuously discovers, normalizes, verifies, compares, scores, and tracks public/reference capabilities, then converts material and reproducible gaps into governed roadmap candidates.

CCI v1 must answer:

1. What capability is claimed or observable?
2. What independent evidence supports or contradicts it?
3. How fresh, reproducible, and legally usable is the evidence?
4. What is the closest canonical BreachSignal capability?
5. Is the relationship `PARITY`, `PARTIAL`, `GAP`, `SUPERIOR`, or `UNVERIFIED`?
6. Does the delta justify a benchmark or engineering candidate?
7. Can the conclusion be reconstructed after restart from persisted state?

CCI is an intelligence and prioritization program. It does not authorize copying proprietary implementation or expanding offensive execution scope.

---

## 2. Permanent Truth Rules

```text
Marketing claim != observed capability
Documentation claim != executable proof
Single source != corroboration
Stale evidence != current truth
Unreachable source != capability absent
Unknown != gap
Partial coverage != parity
Similarity != copied implementation
Benchmark result != universal superiority
Roadmap candidate != implementation approval
LLM output != evidence
No evidence = no closure
```

Required claim classifications:

- `OBSERVED_FACT`
- `DOCUMENTATION_CLAIM`
- `MARKETING_CLAIM`
- `INFERRED_BEHAVIOR`
- `REPRODUCED_BEHAVIOR`
- `CONTRADICTED`
- `UNKNOWN_UNVERIFIED`

Required comparison verdicts:

- `PARITY`
- `PARTIAL`
- `GAP`
- `SUPERIOR`
- `NOT_APPLICABLE`
- `UNVERIFIED`

`UNAVAILABLE`, `UNVERIFIED`, `STALE`, and `PARTIAL` must never be normalized to `CLEAN`, `ABSENT`, or `PARITY`.

---

## 3. Scope

### In scope

- Public product documentation and release notes.
- Public standards, papers, repositories, security advisories, and lawful demonstrations.
- User-supplied licensed/reference material whose provenance permits analysis.
- Reference/source registry with legal, freshness, and access metadata.
- Capability ontology and canonical mapping.
- Evidence confidence, contradiction, and freshness semantics.
- Reproducible local benchmark fixtures.
- Comparative scoring with explainable dimension-level results.
- Material-delta and revalidation scheduling.
- Roadmap candidate generation with policy approval state.
- SQLite persistence, API readback, frontend operator workflow, audit trail, and export.

### Out of scope for CCI v1

- Scraping behind authentication without explicit authorization.
- Circumventing paywalls, access controls, robots restrictions, or rate limits.
- Copying proprietary source code or protected implementation details.
- Autonomous engineering implementation from competitor claims.
- Unbounded scanning of third-party systems.
- Declaring market-wide superiority from a single fixture.
- Automatic publication of comparative claims.
- Changing the closed OVP 17/17 capability semantics.

---

## 4. End-to-End Dependency Map

```mermaid
flowchart TD
    A["Source Registry"] --> B["Evidence Intake"]
    B --> C["Normalizer + Provenance"]
    C --> D["Capability Ontology"]
    D --> E["Mapping + Contradiction Engine"]
    E --> F["Benchmark Registry"]
    F --> G["Comparative Scoring"]
    G --> H["Material Delta + Freshness"]
    H --> I["Roadmap Candidates"]
    I --> J["Policy Approval"]
    C --> K["SQLite Readback"]
    E --> K
    G --> K
    I --> K
    K --> L["FastAPI"]
    L --> M["CCI Intelligence UI"]
    M --> N["Browser E2E"]
    N --> O["CI + Release Evidence"]
    O --> P["Drive Readback + Closure"]
```

### Cross-layer ownership

| Capability | Backend | Persistence | API | Frontend | Tests | Documentation |
|---|---|---|---|---|---|---|
| Source registry | contracts + service | sources/revisions | CRUD/read models | source inventory | unit/integration | source policy |
| Evidence intake | collector/import service | evidence/provenance | ingest/readback | evidence detail | fixtures/security | evidence rules |
| Ontology | ontology service | classes/aliases | ontology endpoints | taxonomy browser | mapping tests | schema reference |
| Mapping | deterministic mapper | mappings/decisions | comparison endpoints | matrix/filters | contradiction tests | mapping semantics |
| Benchmarks | registry + runner | definitions/runs | run/result API | benchmark console | deterministic E2E | fixture catalog |
| Scoring | scoring service | scores/dimensions | score read models | scorecards | boundary tests | scoring model |
| Freshness/delta | scheduler/service | snapshots/deltas | status/retest API | freshness indicators | clock tests | TTL policy |
| Roadmap candidates | candidate service | candidates/approvals | workflow API | review queue | policy tests | decision record |

---

## 5. Target Architecture

### 5.1 Backend modules

Use the existing adaptive architecture; do not create a parallel platform.

Proposed module boundaries:

```text
backend/cci/
├── contracts.py
├── source_policy.py
├── registry.py
├── evidence.py
├── ontology.py
├── mapper.py
├── benchmarks.py
├── scoring.py
├── freshness.py
├── roadmap.py
├── service.py
└── api.py
```

Required integration points:

- Existing Evidence Graph for evidence relationships.
- Existing hypothesis semantics for supported, weakened, contradicted, and unknown states.
- Existing deterministic planner for revalidation and benchmark proposals.
- Existing Policy Gate for intake, benchmark, and roadmap-candidate actions.
- Existing provider architecture for bounded source adapters.
- Existing audit hash chain and optional external anchoring.
- Existing redaction utilities and authorization model.
- Existing SQLite transaction, migration, backup, and restore mechanisms.

### 5.2 Core contracts

Minimum contracts:

```text
ReferenceSource
SourceAccessClass
SourcePolicyDecision
CapabilityClass
CapabilityAlias
CapabilityClaim
ClaimClassification
EvidenceArtifact
EvidenceProvenance
EvidenceFreshness
CapabilityMapping
MappingVerdict
ContradictionRecord
BenchmarkDefinition
BenchmarkFixture
BenchmarkRun
BenchmarkResult
ComparisonDimension
ComparativeScore
MaterialCapabilityDelta
RoadmapCandidate
CandidateDecision
```

Every persisted evidence record must include:

- stable identifier;
- source identifier and canonical URL/reference;
- capture/retrieval timestamp;
- publication/effective date where known;
- content hash or immutable reference;
- claim classification;
- confidence and freshness state;
- licensing/access classification;
- extraction method and actor;
- supporting and contradicting evidence IDs;
- redaction/sensitivity state;
- supersession relationship.

### 5.3 SQLite schema

Create an additive migration from Schema v10. No destructive rewrite.

Proposed tables:

- `cci_sources`
- `cci_source_revisions`
- `cci_capabilities`
- `cci_capability_aliases`
- `cci_claims`
- `cci_evidence`
- `cci_mappings`
- `cci_contradictions`
- `cci_benchmark_definitions`
- `cci_benchmark_runs`
- `cci_benchmark_results`
- `cci_scores`
- `cci_snapshots`
- `cci_material_deltas`
- `cci_roadmap_candidates`
- `cci_candidate_decisions`

Persistence gates:

- Foreign keys and uniqueness constraints are explicit.
- Natural keys are deterministic.
- Raw sensitive content is never returned through read APIs.
- Migration is forward-safe and backup/restore compatible.
- Restart reconstruction reproduces the same mapping and score state.
- Deletion/retention behavior is defined before implementation.

### 5.4 API surface

Proposed authenticated endpoints:

```text
GET    /api/cci/summary
GET    /api/cci/sources
POST   /api/cci/sources
GET    /api/cci/sources/{source_id}
POST   /api/cci/evidence/import
GET    /api/cci/evidence
GET    /api/cci/capabilities
GET    /api/cci/mappings
GET    /api/cci/contradictions
GET    /api/cci/benchmarks
POST   /api/cci/benchmarks/{benchmark_id}/runs
GET    /api/cci/benchmarks/runs/{run_id}
GET    /api/cci/scores
GET    /api/cci/deltas
GET    /api/cci/roadmap-candidates
POST   /api/cci/roadmap-candidates/{candidate_id}/decision
```

API gates:

- Strict Pydantic response models with `extra="forbid"`.
- Pagination and bounded filters on every collection.
- CSRF protection for session-based mutations.
- Admin-only creation, benchmark execution, and candidate decisions.
- Redaction of credentials, tokens, cookies, raw private payloads, and local paths.
- Stable error taxonomy: validation, policy block, unavailable, stale, conflict, and execution failure.
- Idempotency keys for imports and benchmark requests.
- Audit event emitted for every mutation and policy decision.

### 5.5 Frontend

Add one CCI Intelligence workspace using the existing frontend stack and visual language.

Required operator views:

1. **Overview** — source health, evidence freshness, mapped capabilities, gaps, contradictions, benchmark status.
2. **Source Registry** — access class, provenance, freshness, last successful read, and policy state.
3. **Capability Matrix** — BreachSignal capability ↔ reference capability ↔ verdict ↔ confidence.
4. **Evidence Inspector** — supporting/contradicting evidence, provenance, hashes, and supersession.
5. **Benchmark Console** — fixture, bounded execution state, dimension results, and readback.
6. **Material Delta Timeline** — new, changed, stale, downgraded, or resolved capability deltas.
7. **Roadmap Candidate Queue** — impact, confidence, reproducibility, cost, policy state, and decision.

Frontend gates:

- No verdict shown without evidence/confidence/freshness context.
- `UNVERIFIED`, `STALE`, `PARTIAL`, and `CONTRADICTED` are visually distinct.
- Mutating actions require explicit confirmation and authorization feedback.
- Loading, empty, unavailable, policy-blocked, partial, and error states are tested.
- Desktop and mobile layouts have no overflow.
- Keyboard navigation and semantic labels are preserved.
- No secret or raw sensitive evidence reaches the DOM.

---

## 6. Adaptive Intelligence Integration

CCI must use the existing loop:

```text
Source Observation
→ Normalized Evidence
→ Capability Claim
→ Hypothesis / Contradiction
→ Planner Candidate
→ Policy Gate
→ Bounded Fetch or Benchmark
→ Persisted Result
→ Material Delta
→ Re-plan or Saturate
```

Initial planner actions:

- `CCI_REFRESH_SOURCE`
- `CCI_ENRICH_CLAIM`
- `CCI_SEEK_CONTRADICTION`
- `CCI_MAP_CAPABILITY`
- `CCI_RUN_BENCHMARK`
- `CCI_RETEST_BENCHMARK`
- `CCI_RECALCULATE_SCORE`
- `CCI_CREATE_ROADMAP_CANDIDATE`
- `CCI_CLOSE_STALE_CANDIDATE`

Every action requires a registered worker, policy class, bounded input contract, persisted decision trace, and test fixture. Planner actions without workers and workers without policy are release blockers.

Saturation is reached only when the configured source/claim paths produce no material confidence, freshness, mapping, benchmark, or roadmap delta.

---

## 7. Scoring and Material Delta

Comparison dimensions:

- detection or discovery quality;
- false-positive resistance;
- false-negative awareness;
- exploitability/evidence confirmation quality;
- time-to-evidence;
- explainability;
- policy compliance;
- persistence/readback quality;
- retest/closure quality;
- operator clarity;
- local-first operational cost;
- resource efficiency.

The score must preserve dimension-level evidence. A weighted aggregate may assist prioritization but must not erase unknown or contradictory dimensions.

Material delta examples:

- verified new capability;
- capability removed or materially narrowed;
- evidence confidence crosses a governed threshold;
- source becomes stale or unavailable;
- benchmark result changes beyond tolerance;
- mapping changes between parity/partial/gap/superior;
- roadmap candidate changes priority or becomes invalid.

Non-material changes, duplicate claims, and timestamp-only refreshes must not generate roadmap churn.

---

## 8. Phase Plan

### Phase 0 — Baseline and CCI Governance Freeze

Deliverables:

- CCI checklist and frozen vocabulary.
- Source access/legal policy.
- Confidence, freshness, contradiction, and saturation semantics.
- Named initial reference set and deterministic local fixtures.
- Threat model, privacy classification, retention rules, and closure gates.

Exit gate: v1.10.1 baseline remains green; no implementation begins before governance approval.

### Phase 1 — Reference and Source Registry

Deliverables:

- Source contracts and registry service.
- Access class, licensing/provenance, health, and freshness state.
- SQLite persistence and admin API.
- Source Registry frontend view.

Exit gate: create → persist → restart → API/UI readback proven.

### Phase 2 — Capability Ontology

Deliverables:

- Canonical capability taxonomy, aliases, versions, and parent/child relations.
- Mapping to the existing 17 OVP classes without changing their closure semantics.
- Ontology API and frontend taxonomy browser.

Exit gate: deterministic mapping fixtures and collision handling pass.

### Phase 3 — Evidence Extraction and Confidence Model

Deliverables:

- Evidence intake/import pipeline.
- Claim classification, provenance hashing, confidence, freshness, and contradiction states.
- Evidence Graph relationships and safe API read models.
- Evidence Inspector UI.

Exit gate: documentation/marketing/inference/reproduced evidence cannot collapse into one truth state.

### Phase 4 — Capability Mapping and Gap Analysis

Deliverables:

- Deterministic mapping engine.
- `PARITY/PARTIAL/GAP/SUPERIOR/UNVERIFIED` verdicts.
- Contradiction-first enrichment planning.
- Capability Matrix UI.

Exit gate: every verdict resolves to persisted supporting/contradicting evidence.

### Phase 5 — Benchmark Registry and Reproducible Fixtures

Deliverables:

- Benchmark definitions, bounded runner interface, fixture versioning, and expected results.
- Local deterministic fixtures; no uncontrolled third-party execution.
- Benchmark console and result readback.

Exit gate: same fixture/version/config produces reproducible result within documented tolerance.

### Phase 6 — Comparative Scoring

Deliverables:

- Dimension-level scoring with explainability.
- Explicit unknown/partial handling.
- Score snapshots and regression comparison.
- UI scorecards with evidence drill-down.

Exit gate: no aggregate score can hide an unverified critical dimension.

### Phase 7 — Market Delta and Freshness Tracking

Deliverables:

- TTL/freshness policies and snapshot comparison.
- Material-delta detection, deduplication, revalidation scheduling, and saturation.
- Delta timeline UI.

Exit gate: stale/unavailable sources downgrade confidence without creating false absence.

### Phase 8 — Roadmap Candidate Generation

Deliverables:

- Candidate model with evidence, impact, confidence, reproducibility, cost, and risk.
- Planner proposal and Policy Gate approval/rejection.
- Admin decision workflow and audit trail.
- Candidate queue UI.

Exit gate: no candidate becomes an implementation commitment without explicit human approval.

### Phase 9 — CCI Intelligence UX

Deliverables:

- Integrated navigation and overview.
- All state/error/partial/stale/contradicted views.
- Mobile, accessibility, and performance hardening.
- Operator documentation.

Exit gate: Browser E2E demonstrates source → evidence → mapping → benchmark → delta → candidate readback.

### Phase 10 — Hardening, Release, and Canonical Closure

Deliverables:

- Full non-regression suite.
- Security gates, SBOM, container, backup/restore, and migration verification.
- Release provenance and tag/SHA binding.
- GitHub and Google Drive documentation synchronization plus readback.

Exit gate: all closure gates below pass with no unresolved Critical/High finding.

---

## 9. Test Strategy

### Unit tests

- Contract validation and enum exhaustiveness.
- Confidence/freshness boundary behavior.
- Alias collision and ontology mapping.
- Contradiction and supersession handling.
- Score calculations with unknown/partial dimensions.
- Material-delta thresholds and duplicate suppression.
- Redaction and safe serialization.
- Policy decisions and planner determinism.

### Integration tests

- Registry → SQLite → restart → API readback.
- Evidence → graph → mapping → score traceability.
- Planner → Policy Gate → worker → normalizer → persistence.
- Benchmark request idempotency and persisted results.
- Roadmap candidate approval/rejection audit trail.
- Backup/restore with all CCI tables and hashes.
- Schema migration v10 → next schema from a real fixture.

### Security tests

- Authentication, role enforcement, and CSRF on every mutation.
- SSRF/allowlist protections for source adapters.
- Secret and raw-payload redaction.
- Malicious document/content treated as untrusted data.
- Import size/type limits and parser failure isolation.
- Command execution prohibition except registered bounded runners.
- Audit-chain integrity and optional anchor receipt verification.

### Browser E2E

One canonical Chromium scenario must prove:

```text
Admin registers reference source
→ imports deterministic evidence
→ sees claim classification and provenance
→ maps capability
→ runs local benchmark fixture
→ reads comparative score
→ observes material delta
→ reviews roadmap candidate
→ approves/rejects under policy
→ reloads application
→ confirms persisted state
```

Additional assertions:

- mobile viewport;
- keyboard navigation;
- partial/unavailable/stale/error states;
- no sensitive content in rendered DOM;
- non-admin cannot mutate CCI state.

### CI matrix

- Python 3.11 / 3.12 / 3.13.
- Ruff and compileall.
- MyPy with zero issues.
- Coverage gate with no unjustified exclusions.
- pip-audit, Bandit, and secret gate.
- SBOM generation and checksum.
- Chromium Browser E2E.
- Container build and health smoke.
- SQLite migration + backup/restore smoke.
- Deterministic CCI benchmark profile.

Skipped tests require an explicit reason and may not satisfy closure evidence.

---

## 10. Documentation Deliverables

Required repository documentation:

- `BREACHSIGNAL_CCI_V1_CHECKLIST.md`
- `BREACHSIGNAL_CCI_V1_ARCHITECTURE.md`
- `BREACHSIGNAL_CCI_SOURCE_POLICY.md`
- `BREACHSIGNAL_CCI_ONTOLOGY.md`
- `BREACHSIGNAL_CCI_BENCHMARK_CATALOG.md`
- README, Architecture, Operations, Security, API, Changelog, and `.env.example` updates.

Required Google Drive updates:

- `00` Current State.
- `01` Architecture Decisions.
- `02` Future Roadmap.
- `03` OVP Alignment Map.
- `05` Execution Ledger.
- `06` Future Vision.
- `07` CCI Future Vision.
- `12` CCI Program Charter.

Drive closure requires post-write readback of version, SHA, CI, tests, schema, verdict, and next state. A statement that readback is required is not evidence that readback occurred.

---

## 11. Release and Closure Gates

CCI v1 may be declared `CLOSED / PASS` only when all are true:

- Implemented across Backend, SQLite, API, and Frontend.
- Integrated with Evidence Graph, Planner, Policy Gate, Material Delta, and Audit Trail.
- Unit, integration, security, migration, backup/restore, and Browser E2E tests pass.
- Benchmark fixtures are deterministic and versioned.
- Every comparison verdict is evidence-backed and freshness-aware.
- Provider/source failure cannot create false parity or false absence.
- Persistence readback succeeds after process restart.
- Retest and regression semantics are proven.
- CI, SBOM, container, and release provenance pass.
- Tag, release, executable SHA, and CI SHA resolve consistently.
- GitHub and Drive are synchronized and independently read back.
- No Critical or High finding remains open.
- Medium/Low residual debt is explicitly recorded with owner and rationale.

Final closure statement:

```text
BreachSignal Competitive Capability Intelligence v1 = CLOSED / PASS
```

must not be used before these gates pass.

---

## 12. Execution Discipline

For every phase:

```text
Baseline readback
→ dependency validation
→ implementation
→ focused tests
→ full regression
→ security gates
→ persistence/API/UI readback
→ material-delta review
→ documentation update
→ phase closure
```

- Prefer one coherent commit per phase; split only when independent rollback boundaries justify it.
- Do not weaken an existing security or OVP invariant to make CCI pass.
- Do not start a later phase while an earlier phase has unresolved closure blockers.
- Treat historical text as history and add explicit supersession rather than silently rewriting evidence.
- Keep the v1.10.1 executable baseline reproducible throughout the program.

---

## 13. Immediate Phase 0 Actions

1. Create the CCI phase checklist.
2. Freeze initial source access classes and legal/provenance policy.
3. Select the named initial reference set.
4. Approve the capability ontology and alias rules.
5. Freeze confidence, freshness, contradiction, and saturation thresholds.
6. Create deterministic source/evidence/benchmark fixtures.
7. Define migration and rollback procedure.
8. Add a threat model for source intake and comparative claims.
9. Confirm CI job additions and closure metrics.
10. Record Phase 0 readback before implementation begins.

---

## 14. Current Decision

```text
v1.10.1 documentation closure: COMPLETE after Drive readback
CCI v1 plan: APPROVED FOR EXECUTION
CCI v1 implementation: NOT STARTED
Next authorized action: Phase 0 — Baseline and CCI Governance Freeze
```


---

## 15. Execution Supersession — Phase 10 Release Candidate

The original Section 14 decision is preserved as the plan-entry historical state. Execution has subsequently completed Phases 0–9 with their own persisted closure evidence.

Current executable state for Phase 10:

```text
CCI v1 Phases 0–9 = CLOSED / PASS
Phase 10 hardening verification HEAD = 9cc19875fd254dce6589691cde49d3e4f1d3a41a
Phase 10 hardening CI = 42500664499 — 8/8 PASS
Phase 10 hardening tests = 519/519 PASS
Coverage = 85% — 14,840 statements / 2,211 missed
SQLite = Schema v18
Release target = v1.11.0
Database content = experimental/test
OVP 17/17 = PRESERVED
```

Final closure remains governed by the original release gates: exact-head full CI must pass on the v1.11.0 release commit; the release workflow must prove tag/SHA, GitHub Release target, SBOM, container digest, provenance and downloaded asset checksums; canonical Google Drive documents must then be synchronized and independently read back. Only after those dynamic gates pass may the final statement `BreachSignal Competitive Capability Intelligence v1 = CLOSED / PASS` be recorded.
