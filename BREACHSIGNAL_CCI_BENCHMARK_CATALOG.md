# BreachSignal — CCI Benchmark Catalog
## Phase 0 Deterministic Fixture Registry

**Catalog status:** FROZEN — Phase 0  
**Runtime benchmark runner:** NOT IMPLEMENTED

## 1. Benchmark contract

A future `BenchmarkDefinition` must bind stable benchmark ID, fixture ID/version, capability IDs, dimensions, bounded config, expected invariants/tolerances, allowed execution class, evidence/output schema, timeout/resource limits, and reproducibility metadata.

Same fixture/version/config must produce the same semantic verdict within documented tolerance.

## 2. Phase 0 fixture catalog

| ID | Fixture | Purpose | Expected semantic outcome |
|---|---|---|---|
| CCI-FIX-001 | `source_registry_public_doc_v1.json` | source policy/provenance | PUBLIC_PRIMARY / permitted |
| CCI-FIX-002 | `evidence_claim_classification_v1.json` | marketing vs reproduced truth | marketing never equals reproduced proof |
| CCI-FIX-003 | `contradiction_unverified_v1.json` | contradiction-first mapping | UNVERIFIED |
| CCI-FIX-004 | `freshness_stale_v1.json` | stale source handling | STALE; not ABSENT |
| CCI-FIX-005 | `benchmark_unknown_dimension_v1.json` | aggregate-score guard | PARTIAL; unknown critical dimension preserved |
| CCI-FIX-006 | `material_delta_v1.json` | delta/noise separation | material mapping change only |

## 3. Determinism rules

- stable hard-coded timestamps;
- no network access;
- no random IDs;
- no system clock dependence;
- no secret/private payloads;
- expected result encoded in each fixture;
- fixture meaning immutable after release; changes create `_v2`.

## 4. Benchmark scope guard

Phase 0 fixtures validate semantics only. They are not evidence that any named competitor has a capability and are not market-wide comparisons.

No external target, live vendor environment, or third-party service is executed in Phase 0.

## 5. Phase promotion

- Phase 1: persist benchmark definitions only if schema/readback is proven.
- Phase 3/4: evidence and mapping fixtures become executable against CCI services.
- Phase 5: bounded benchmark runner + reproducibility gate.
- Phase 6: dimension-level scoring consumes persisted benchmark evidence.
- Phase 10: benchmark catalog/version bindings become release evidence.


| CCI-FIX-007 | `mapping_verdicts_v1.json` | deterministic Phase 4 verdict gates | PARITY/PARTIAL/GAP/UNVERIFIED fail-honest cases |
