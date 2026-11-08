# BreachSignal — CCI v1 Architecture
## Phase 0 Frozen Integration Architecture

**Status:** FROZEN FOR PHASE 0  
**Runtime implementation:** NOT STARTED  
**Baseline:** BreachSignal v1.10.1 / SQLite Schema v10

> **Phase 10 supersession:** the lines above are preserved Phase 0 baseline evidence. Runtime CCI v1 is implemented through Phase 9; the final release target is BreachSignal v1.11.0 on SQLite Schema v18.

## 1. Architectural law

CCI extends the existing BreachSignal adaptive platform; it must not create a parallel control plane, datastore, authentication stack, evidence model, or execution engine.

```text
Reference Source
→ Source Policy
→ Evidence Intake
→ Provenance / Normalization
→ Capability Ontology
→ Mapping + Contradiction
→ Benchmark Registry
→ Dimension Scoring
→ Freshness + Material Delta
→ Roadmap Candidate
→ Policy / Human Decision
→ SQLite SSOT
→ FastAPI read/write model
→ CCI Intelligence UI
→ Browser E2E
→ CI / Release / Drive readback
```

## 2. Mandatory reuse boundaries

CCI must reuse:
- `EvidenceGraphService` for evidence relationships;
- existing hypothesis semantics for support/weakening/contradiction/unknown;
- `DeterministicPlanner` / `RuleRegistry` for bounded candidate planning;
- `PolicyGate` for governed actions;
- `ProviderRegistry` for bounded provider/source adapters where applicable;
- current authentication, authorization, CSRF, redaction, request-safety, audit-chain, backup/restore, and SQLite transaction primitives;
- existing pure-DOM frontend safety rules.

No Phase 0 change alters OVP 17/17 semantics.

## 3. Target module boundary

Reserved Phase 1+ module layout:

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

The directory is not created in Phase 0 because runtime implementation is not authorized yet.

## 4. Persistence boundary

CCI persistence was staged by phase rather than pre-creating future tables. Schema v11 introduced `cci_sources` and `cci_source_revisions`; v12 added `cci_capabilities` and `cci_capability_aliases`; v13 added `cci_claims`, `cci_evidence`, and `cci_contradictions`; v14 added `cci_mappings`; v15 added `cci_benchmark_definitions`, `cci_benchmark_runs`, and `cci_benchmark_results`; v16 added `cci_scores` and `cci_snapshots`; v17 added `cci_material_deltas`; v18 added `cci_roadmap_candidates` and `cci_candidate_decisions`. No CCI v1 persistence table remains deferred after Phase 8.

Rules: additive migration only, explicit FKs/uniqueness, deterministic natural keys, restart reconstruction, verified backup/restore, and no sensitive raw evidence in read models.

## 5. ACRIP adaptive binding

CCI follows the ACRIP architecture sequence:

```text
Authority / Governance
→ Hot-Start / baseline
→ Delta
→ adaptive method allocation
→ evidence normalization
→ identity / provenance / reverse-dedupe
→ hypothesis / contradiction / negative-space
→ priority
→ saturation
→ governed commit
→ readback
```

The ACRIP three-independent-no-yield branch stop rule is adopted, but only after unresolved high-value gaps and material deltas have been reviewed.

## 6. Phase dependency gates

- Phase 1 cannot start until Phase 0 is CLOSED/PASS.
- Phase 2 depends on persisted source identities from Phase 1.
- Phase 3 depends on source + ontology identity.
- Phase 4 cannot emit verdicts without evidence provenance.
- Phase 5 benchmarks must be fixture-versioned and bounded.
- Phase 6 aggregate scores cannot hide unknown critical dimensions.
- Phase 7 stale/unavailable state cannot become absence.
- Phase 8 candidate generation cannot become implementation approval.
- Phase 9 UI must expose confidence/freshness/contradiction context.
- Phase 10 requires exact-head CI, release provenance, restart readback, and Drive closure.

## 7. Security architecture freeze

- No unauthenticated mutation.
- No source adapter may bypass existing SSRF/private-address protections.
- No raw credential/token/cookie/private payload persistence.
- No instructions embedded in retrieved documents are executable authority.
- No uncontrolled third-party benchmark execution.
- No license/provenance-unknown artifact may be promoted to implementation evidence.
- No LLM output is evidence.

## 8. Phase 0 non-goals

No runtime CCI API, UI, schema migration, source network activity, benchmark execution, or roadmap automation is implemented in this phase.


## 9. Phase 1 implementation addendum

Phase 1 advances the source-identity persistence boundary to SQLite Schema v11 and activates only:

- `backend/cci/contracts.py`;
- `backend/cci/source_policy.py`;
- `backend/cci/registry.py`;
- `backend/cci/api.py`;
- `cci_sources`;
- `cci_source_revisions`;
- `/api/cci/summary`;
- `/api/cci/sources`;
- `/api/cci/sources/{source_id}`;
- the Source Registry frontend view.

No source fetcher, evidence extractor, ontology runtime, mapper, benchmark runner, scoring service, delta scheduler, or roadmap workflow is activated in Phase 1.

The v10 -> v11 CCI migration is additive and transaction-bound. Source revision 1 is immutable, source canonical references are unique, and source deletion is deliberately unavailable. Registration records metadata and policy state only; it is not verification.


## 10. Phase 2 implementation addendum

Phase 2 activates only:

- `backend/cci/ontology.py`;
- `CapabilityCreate`, `CapabilityAliasCreate`, `CciCapability`, `CapabilityPage`, `CapabilityResolution`;
- `cci_capabilities`;
- `cci_capability_aliases`;
- immutable `OVP-01..OVP-17` root seeding and verification;
- taxonomy list/detail/resolve API;
- admin child/alias creation;
- the CCI taxonomy browser and OVP filter;
- deterministic mapping and alias-collision fixtures.

The ontology service applies ACRIP identity-before-dedupe: normalized identity is resolved before persistence, collisions fail closed, and no label similarity is allowed to merge different behavior scopes. Parent/child writes are constrained to the parent's OVP class.

No Phase 3 claim/evidence runtime, Phase 4 comparative mapping verdict, or later benchmark/scoring/delta/candidate behavior is activated.


## 11. Phase 3 implementation addendum

Phase 3 activates only:

- `backend/cci/evidence.py`;
- claim/evidence/contradiction contracts and enums;
- `cci_claims`;
- `cci_evidence`;
- `cci_contradictions`;
- structured evidence import;
- safe claim/evidence/graph read models;
- evidence-backed contradiction resolution;
- the Evidence Inspector UI;
- deterministic classification/freshness/contradiction/security regressions.

The CCI evidence graph is additive to the existing Adaptive Intelligence Evidence Graph. Phase 3 does not reinterpret existing adaptive observations/hypotheses and does not create Phase 4 comparative mappings.

The evidence graph preserves these relationship semantics:

```text
SOURCE --PROVIDES--> EVIDENCE --SUPPORTS--> CLAIM --ABOUT--> CAPABILITY
CLAIM --CONTRADICTS--> CLAIM
CLAIM --SUPERSEDES--> CLAIM
```

Raw content is never a graph node and is not persisted. Claims of different classifications remain distinct identities even when their normalized statements match. Contradiction and supersession are explicit relationships, not destructive state replacement.


## 12. Phase 4 implementation addendum

Phase 4 activates only `backend/cci/mapper.py`, mapping/dimension/verdict contracts, `cci_mappings`, deterministic evidence-backed verdict derivation, contradiction-first analysis-only enrichment planning, immutable supersession, mapping list/detail/summary/create API, Capability Matrix UI, and deterministic mapping regressions.

The mapper validates evidence IDs against persisted capability identity before deriving a verdict. Confidence is conservative across material dimensions and never increases by evidence count. Phase 4 reuses the adaptive `RuleRegistry` for bounded CCI analysis-rule IDs; all resulting actions remain advisory with `execution_authorized=false`.

No benchmark execution, score aggregation, material-delta scheduler, or roadmap candidate workflow is activated. `SUPERIOR` remains blocked until Phase 5.

## 13. Phase 5 implementation addendum

Phase 5 advances persistence to SQLite Schema v15 and activates only `backend/cci/benchmarks.py`, strict benchmark contracts, `cci_benchmark_definitions`, `cci_benchmark_runs`, `cci_benchmark_results`, authenticated benchmark readback, Admin-only definition/run mutations, the pure-DOM Benchmark Console, and mapping consumption of reproduced run IDs for a fixture-scoped `SUPERIOR` gate.

The runner is not a generic execution engine. It consumes only immutable bounded numeric fixtures, performs deterministic arithmetic-mean comparison, applies persisted direction/tolerance, and hashes the semantic result. It has no network, command, provider or target-execution path.

Phase 5 preserves ACRIP evidence-first and contradiction/negative-space rules: benchmark evidence cannot erase stale/unknown/contradicted dimensions; idempotency cannot fabricate reproducibility; source/benchmark count does not create confidence; and a reproduced result remains scoped to its fixture/version/config. Phase 6 scoring, Phase 7 delta scheduling and Phase 8 candidates remain unimplemented.

## 14. Phase 6 implementation addendum

Phase 6 activates only:

- `backend/cci/scoring.py`;
- server-owned `CCI_SCORE_V1` profile and strict score/snapshot contracts;
- `cci_scores`;
- `cci_snapshots`;
- authenticated score list/detail/summary readback;
- Admin-only score creation with audit event;
- pure-DOM Comparative Scorecards with per-dimension evidence drill-down;
- immutable same-subject regression comparison.

The profile covers the 11 canonical Phase 4 dimensions. Capability-position values are 0 for verified absence, 25 for partial, 50 for equivalent and 100 for benchmark-qualified BreachSignal superiority. Confidence is not multiplied into this position number; it remains a separate evidence-strength gate, preventing a capability score from becoming a disguised confidence score.

Critical dimensions are `EVIDENCE_OUTPUT`, `SAFETY_GOVERNANCE`, `STOP_CONDITION`, and `RETEST_BEHAVIOR`. UNKNOWN, non-current evidence, open material contradiction, insufficient confidence or unqualified superiority makes a dimension UNVERIFIED. If any critical dimension is unverified, the aggregate is withheld. Non-critical uncertainty remains visible via explicit coverage and `PARTIAL`.

Snapshots are immutable comparisons, not Phase 7 delta events. Phase 6 does not implement freshness scheduling, `cci_material_deltas`, saturation decisions, or roadmap candidates.

## 15. Phase 7 implementation addendum

Phase 7 activates only:

- `backend/cci/freshness.py`;
- shared frozen TTL helper in `source_policy.py`;
- `cci_material_deltas`;
- source health/read observation;
- local TTL/evidence confidence sweep;
- material mapping/score snapshot comparison and semantic dedupe;
- RuleRegistry-bound analysis-only revalidation metadata;
- three-pivot saturation review;
- delta summary/list APIs and pure-DOM Material Delta Timeline.

Truth boundaries:

```text
UNAVAILABLE != ABSENT
STALE != GAP
timestamp-only refresh != material delta
duplicate semantic transition != new delta
revalidation schedule != execution authorization
snapshot regression != roadmap commitment
saturation != unresolved stale debt
```

Phase 7 performs no network source retrieval and does not activate Phase 8 roadmap candidates.



## 16. Phase 8 implementation addendum

Phase 8 activates `backend/cci/roadmap.py`, strict candidate/decision contracts, SQLite v18 `cci_roadmap_candidates` + `cci_candidate_decisions`, authenticated candidate readback, Admin-only generation/decision mutations, audit events and the pure-DOM Roadmap Candidate Queue.

The candidate engine consumes only persisted CCI truth: active GAP/PARTIAL mappings, Phase 6 scores, evidence freshness/confidence/contradiction state, benchmark reproducibility and Phase 7 material-delta identity. Candidate natural keys are deterministic and replay-safe. Older active planning state for the same capability subject is closed explicitly when a new evidence/material identity supersedes it.

The existing adaptive planner remains authoritative for prioritization and policy. Phase 8 registers analysis-only `CCI_CREATE_ROADMAP_CANDIDATE` and `CCI_CLOSE_STALE_CANDIDATE`; `PolicyGate` permits proposal/closure metadata only and grants no engineering execution authority.

The persistence boundary makes that separation structural: both candidate and decision records enforce `implementation_authorized = 0`. `APPROVED_FOR_ROADMAP` therefore means human acceptance into a planning queue, never approval to alter code, execute a worker, probe an external system, or create an engineering commitment.


## 17. Phase 9 implementation addendum

Phase 9 integrates the Phase 1–8 read models into one CCI Intelligence Workspace without adding persistence or backend truth. Overview and Operator Attention are presentation projections only. Partial/error readback remains explicit, stale/unavailable/unverified/contradicted state is never normalized away, keyboard/mobile operation is acceptance-tested, and the browser never creates confidence, verdict, materiality, policy or implementation authority.

## 18. Phase 10 release architecture

Phase 10 adds no CCI runtime capability and keeps SQLite Schema v18. Its boundary is forensic release closure:

```text
v1.10.1 / Schema v10 preserved baseline
→ complete v10→v18 migration fixture
→ CCI table + OVP root + FK + SQLite integrity readback
→ backup / verify / restore equality
→ exact-head full CI
→ release-provenance workflow
→ v1.11.0 tag == CI-tested source SHA
→ GitHub Release target == CI-tested source SHA
→ SBOM + GHCR digest + provenance + checksum manifest
→ downloaded asset checksum/provenance readback
→ Google Drive canonical commit/readback
```

The release artifact is evidence of a tested build boundary, not evidence that experimental database rows are production observations. OVP 17/17 semantics remain frozen, and `implementation_authorized = 0` remains the structural roadmap invariant.
