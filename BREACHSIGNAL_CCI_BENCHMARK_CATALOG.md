# BreachSignal — CCI Benchmark Catalog
## Phase 0 Deterministic Fixture Registry

**Catalog status:** ACTIVE — Phase 5  
**Runtime benchmark runner:** IMPLEMENTED — LOCAL / DETERMINISTIC / BOUNDED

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

## 6. Phase 5 executable profile

```text
fixture_id + fixture_version
→ immutable fixture SHA-256
→ capability pair + dimension
→ arithmetic mean
→ direction + tolerance
→ expected-outcome check
→ semantic result SHA-256
→ distinct rerun
→ reproduced_against_run_id
```

Execution is local-data-only: no shell, subprocess, network, live vendor target, provider, randomness, or clock dependency enters semantic result calculation. A first run is evidence but not reproducibility proof; reusing the same idempotency key returns the original run. A distinct run with the same semantic result hash is `reproducible=true`. Expectation mismatch is persisted and cannot qualify `SUPERIOR`.

| ID | Fixture | Purpose | Expected semantic outcome |
|---|---|---|---|
| CCI-FIX-008 | `benchmark_reproducible_v1.json` | deterministic Phase 5 rerun | `BREACHSIGNAL_SUPERIOR` within synthetic fixture scope |

## 7. SUPERIOR gate

A benchmark qualifies only when it matches the mapping capability pair and material dimension, is `COMPLETED`, expectation-matching, reproduced, and yields `BREACHSIGNAL_SUPERIOR`. Mapping evidence must also be CURRENT, contradiction-free and >=0.85 confidence. This is fixture-scoped evidence, never a universal market-superiority claim.

