# BreachSignal — CCI Intelligence Operator Guide
## Phase 9 operator workflow and truth-preservation rules

**Scope:** CCI Intelligence UX only  
**Persistence:** SQLite Schema v18 (unchanged)  
**Data note:** current database content is experimental/test data; the UI does not create production provenance.

## 1. Purpose

The CCI workspace is an operator readback and governed-action surface over persisted CCI state. It does not create comparison truth in the browser.

Canonical flow:

```text
Source
→ Evidence
→ Capability / Mapping
→ Benchmark
→ Comparative Score
→ Material Delta
→ Roadmap Candidate
→ Human Decision
```

The browser may summarize or prioritize attention, but source identity, evidence classification, confidence, freshness, mapping verdicts, benchmark results, score state, materiality, policy state, and implementation authorization remain server-owned.

## 2. Truth boundary

```text
UNAVAILABLE != ABSENT
STALE != CURRENT
UNVERIFIED != GAP
PARTIAL != PARITY
CONTRADICTED != CONFIRMED
BENCHMARK RESULT != MARKET-WIDE SUPERIORITY
APPROVED_FOR_ROADMAP != IMPLEMENTATION AUTHORIZATION
```

The workspace uses explicit semantic state badges so uncertainty is visible rather than normalized away.

## 3. Integrated workspace

The internal navigation exposes:

1. Overview.
2. Source Registry.
3. Capability Ontology.
4. Evidence Inspector.
5. Capability Matrix.
6. Benchmark Console.
7. Comparative Scorecards.
8. Material Delta Timeline.
9. Roadmap Candidate Queue.

The Overview is derived from the same authenticated read APIs used by the detailed panels. It highlights unavailable/stale state, partial or unverified mappings, open contradictions, benchmark mismatches, critical score blockers, and policy-blocked candidates.

## 4. Readback states

- `loading`: readback is in progress.
- `ready`: all required read paths completed.
- `partial`: one or more read paths failed; successful persisted facts remain visible and missing state is not inferred.
- `error`: no trusted CCI read path is available.
- empty tables are represented explicitly and never interpreted as confirmed absence unless the corresponding backend truth says so.

Partial/error state is a UX condition only. It never mutates CCI evidence or planner state.

## 5. Admin actions

Admin-only actions remain unchanged:

- source registration;
- evidence import;
- benchmark definition/run;
- comparative score snapshot;
- freshness sweep;
- roadmap candidate generation;
- roadmap decision.

Each mutation retains the existing confirmation, authorization, audit, and policy controls. Phase 9 adds no autonomous action.

## 6. Sensitive-data handling

Raw evidence content must not be rendered. The Evidence Inspector displays only safe excerpts, hashes, provenance, classification, confidence, freshness, and contradiction state. Existing backend redaction remains authoritative.

## 7. Keyboard and mobile operation

Workspace links are native anchors and support normal Tab/Enter navigation. Arrow keys plus Home/End move focus among the internal CCI destinations. Destination panels are programmatically focusable for clear keyboard context.

The workspace is responsive at mobile/tablet/desktop widths; tables remain inside bounded horizontal wrappers and must not expand the CCI tab width.

## 8. Performance behavior

A full refresh executes independent authenticated CCI reads concurrently. Each request is isolated through fail-honest `readSafe` handling, and a load generation prevents older full-refresh results from overwriting newer state.

Ontology and Mapping filters use focused read paths rather than repeating the complete CCI refresh.

The Overview exposes the measured full-readback duration as operator telemetry only; timing does not affect truth or policy.

## 9. Operator sequence

For a normal review:

```text
Open CCI
→ verify workspace state is READY or understand PARTIAL reason
→ review Operator Attention
→ inspect stale/unavailable sources
→ inspect evidence confidence/freshness/contradiction
→ inspect mapping verdict and enrichment
→ inspect benchmark scope/reproducibility
→ inspect score blockers/coverage
→ inspect material deltas/revalidation
→ inspect roadmap policy state
→ make a human roadmap decision only when policy permits
→ reload and confirm persisted readback
```

If the workspace is partial or error, do not infer missing capability state from the UI.

## 10. Phase 9 non-goals

Phase 9 does not:

- change SQLite schema;
- create new CCI truth fields;
- change OVP 17/17 semantics;
- expand offensive execution scope;
- fetch competitor systems outside the existing bounded backend;
- authorize engineering implementation;
- publish comparative claims automatically.
