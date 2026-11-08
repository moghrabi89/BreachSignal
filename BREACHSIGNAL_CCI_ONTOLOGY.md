# BreachSignal — CCI Capability Ontology
## Phase 0 Frozen Vocabulary and OVP Alignment

**Status:** FROZEN — Phase 0  
**Rule:** CCI ontology is additive. Existing OVP 17/17 closure semantics are immutable.

## 1. Canonical capability identity

```text
canonical_capability_id
+ behavior_scope
+ reference_id
+ version_or_effective_date
```

Aliases normalize naming only. An alias must not merge different behavior, authority, preconditions, safety boundaries, or evidence outputs.

## 2. Closed OVP capability classes

| ID | Canonical capability class | OVP state |
|---|---|---|
| OVP-01 | Surface OSINT & Discovery | CLOSED |
| OVP-02 | DNS Hygiene & Defenses | CLOSED |
| OVP-03 | Certificate Transparency | CLOSED |
| OVP-04 | Credential Exposure & Stealer Ingestion | CLOSED |
| OVP-05 | Application Surface Mapping | CLOSED |
| OVP-06 | Authenticated App Mapping | CLOSED |
| OVP-07 | Authorization Matrix Analysis | CLOSED |
| OVP-08 | BOLA / IDOR Detection | CLOSED |
| OVP-09 | BFLA Detection | CLOSED |
| OVP-10 | Token & Session Telemetry | CLOSED |
| OVP-11 | Targeted DAST Validation | CLOSED |
| OVP-12 | Business Logic Sequencing | CLOSED |
| OVP-13 | Replay & Idempotency | CLOSED |
| OVP-14 | Limit & Boundary Enforcement | CLOSED |
| OVP-15 | Approval & Separation of Duties | CLOSED |
| OVP-16 | Controlled Exploitability Proof | CLOSED |
| OVP-17 | Continuous Retest & Closure | CLOSED |

CCI comparisons may map reference capabilities to one or more OVP classes, but CCI cannot reopen, rename, or dilute the closed class semantics.

## 3. Capability decomposition fields

Each reference capability is decomposed into trigger, inputs, state/memory, decision logic, execution mechanism, evidence output, safety/governance, stop condition, retest behavior, operator visibility, and performance/resource characteristics.

## 4. Claim vocabulary

Canonical claim classifications:
- `OBSERVED_FACT`
- `DOCUMENTATION_CLAIM`
- `MARKETING_CLAIM`
- `INFERRED_BEHAVIOR`
- `REPRODUCED_BEHAVIOR`
- `CONTRADICTED`
- `UNKNOWN_UNVERIFIED`

## 5. Comparison verdict vocabulary

- `PARITY`: material behavior/evidence outcome equivalent within defined scope/tolerance.
- `PARTIAL`: meaningful overlap but one or more material dimensions differ or remain incomplete.
- `GAP`: reference capability verified and BreachSignal absence/insufficiency verified.
- `SUPERIOR`: reproducible benchmark proves BreachSignal materially better within the fixture scope.
- `NOT_APPLICABLE`: outside governed comparison scope with explicit rationale.
- `UNVERIFIED`: evidence/confidence/freshness/contradiction gate is insufficient.

## 6. Alias rules

Allowed: product label → canonical behavior; version feature name → stable capability + version metadata; acronym → expanded canonical term.

Forbidden: merging because names are similar; mapping docs directly to reproduced behavior; collapsing missing/unknown to absent; converting a benchmark win into global superiority.

## 7. Mapping record minimum

Every mapping preserves reference capability ID, BreachSignal canonical capability ID(s), verdict, confidence, freshness, supporting and contradicting evidence IDs, benchmark IDs where applicable, dimension explanation, and superseded mapping ID when changed.
