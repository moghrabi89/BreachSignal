# Adaptive Intelligence — Evidence Foundation

This document describes the deterministic evidence and hypothesis foundation.
Phase 2 established normalized evidence; Phase 3 adds a database-backed
hypothesis lifecycle. No planner action or LLM is active in these phases.

## Observation lifecycle

```text
Existing CollectorOutcome
  -> preserve raw collector output
  -> normalize typed observations
  -> establish entity identity
  -> deduplicate within the run
  -> create evidence links
  -> create graph relationships only from observed values
  -> commit one adaptive evidence bundle
  -> read back committed state
  -> compare material state with the prior run
```

Collector failures remain observations of failure. They are never rewritten as
negative security findings. Skipped collectors remain skipped. Raw findings and
collector details remain available in `COLLECTOR_RAW` observations.

## Entity identity rules

Phase 2 uses a two-level identity model:

1. a stable `identity_key` derived from `entity_type + natural_key` for
   cross-run comparison;
2. a run-scoped entity ID derived from
   `run_id + entity_type + natural_key` for referential integrity.

Entities are created only from explicit evidence. Initial normalized entity
types are `DOMAIN`, `HOST`, `IP`, `ENDPOINT`, `TECHNOLOGY`,
`CERTIFICATE`, and `FINDING`.

Repeated equivalent evidence in one run resolves to the same entity,
observation, and relationship IDs.

## Relationship semantics

Relationships are evidence-derived and directional:

- `RESOLVES_TO`: Surface OSINT observed a domain resolving to an IP.
- `MAIL_EXCHANGER`: DNS MX evidence names a mail host.
- `CT_DISCLOSES`: Certificate Transparency explicitly names a subdomain.
- `EXPOSES_ENDPOINT`: Surface HTTP evidence returned an endpoint URL.
- `USES_TECHNOLOGY`: an observed server banner identifies technology.
- `PRESENTS_CERTIFICATE`: live TLS evidence presented a certificate.
- `URLSCAN_OBSERVED_IP`, `URLSCAN_PAGE`, `URLSCAN_SERVER`: values
  returned by the opt-in urlscan result.
- `HAS_FINDING`: an existing collector finding belongs to the target.
- `REFERENCES_ENDPOINT`: a sanitized manual stealer record references the
  observed service URL.

Absence of a relationship is not evidence of absence.

## DNS failure semantics

DNS states are preserved exactly. `TIMEOUT`, `QUERY_FAILED`, and
`MALFORMED_RESPONSE` are stored as `QUERY_FAILURE` evidence. They never
produce MX relationships or an "absent" conclusion.

Confirmed/explicit states such as `PRESENT`, `ABSENT_CONFIRMED`, and
`NOANSWER` remain distinct values in the observation payload.

## Provenance rules

Every normalized record retains:

- collector name and layer;
- collector status;
- `LIVE`, `MANUAL`, `SIMULATED`, or `NONE` origin;
- normalizer version;
- original sanitized details/findings in the raw observation.

`SIMULATED` stays `SIMULATED`. Manual stealer normalization consumes only
the parser's sanitized records; plaintext passwords and original upload text
are not copied into the adaptive graph.

## Material delta

Material delta compares the latest committed run with its explicit
`previous_run_id`. It compares entity natural identities, relationship
semantics, and normalized observation values. Volatile `COLLECTOR_RAW`
duration/timing payloads are excluded so runtime jitter does not create false
change.

## Hypothesis lifecycle

Phase 3 limits automatic hypothesis creation to evidence that current
collectors can actually produce:

- `NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW`;
- `TECHNOLOGY_EXPOSURE_REQUIRES_CONTEXT`;
- `DNS_HYGIENE_GAP`;
- `EXTERNAL_SCAN_SIGNAL_REQUIRES_CORRELATION`;
- `SURFACE_CHANGE_REQUIRES_RETEST`.

Rules create hypotheses as `OPEN` and attach explicit evidence to move them to
`SUPPORTED`. They never auto-confirm. `WEAKENED`, `CONTRADICTED`,
`CONFIRMED`, `REJECTED`, and `SATURATED` are validated database-backed
states. Rejected and saturated hypotheses remain closed unless a caller
explicitly identifies new material evidence.

Contradicting evidence is additive: later support cannot delete it. Confidence
is recalculated from all evidence relations and the rationale stores the
calculation terms so the score is explainable.

The scan response exposes only the compact read-only hypothesis summaries needed
by the existing scan-result UI. Dedicated Adaptive read APIs remain deferred to
Phase 6.

## Phase boundary

No new collector is introduced. No hypothesis triggers execution, no planner
decision is made, no adaptive public API family is added, and no LLM is used.
The compact hypothesis table is read-only.


## Phase 4 planner

The deterministic planner converts evidence state into candidate next actions;
it does not execute them. It uses three explicit components:

- `RuleRegistry`: emits only candidates justified by known evidence/rules;
- `PlannerScoring`: computes a bounded, inspectable priority;
- `PolicyGate`: enforces `LOCAL_SAFE` before selection.

Canonical decisions are `SELECTED`, `DEFERRED`, `SKIPPED`, and
`BLOCKED`. All candidates, decisions, policies, and traces are persisted.

A selected candidate remains non-executing in Phase 4. Phase 5 is the first
phase allowed to consume selected actions in an adaptive run loop.


## Phase 5 adaptive run loop

Phase 5 is the first phase that may consume a `SELECTED` planner decision.
It still does not add scanners. `AdaptiveRunService` can call only the current
`LOCAL_SAFE` collector allowlist and verifies that every candidate target is
the authorized root domain or one of its subdomains.

The persisted lifecycle is:

```text
initial collector evidence
  -> normalize / graph commit
  -> material delta
  -> hypothesis refresh
  -> deterministic plan
  -> LOCAL_SAFE selected action
  -> bounded collector execution
  -> normalize action evidence
  -> material-yield check
  -> hypothesis / planner recalculation
  -> duplicate/retry/no-yield saturation
  -> commit / FK readback / close
```

Each planner iteration receives its own deterministic candidate/decision
identity and trace sequence. Collector execution is recorded separately from
the planner decision, including whether the collector actually ran, its status,
whether it yielded material evidence, and a result reference.

### Safety bounds

The loop is bounded by maximum planner iterations, maximum collector executions
per run, maximum bounded retries per collector, a total run timeout, a
per-action timeout, duplicate-action suppression, cancellation checks,
root-domain scope enforcement, and the `LOCAL_SAFE` allowlist.

A policy-blocked planner decision is never converted into execution.

### Delta and action-scoped evidence

Focused adaptive rechecks can produce evidence that baseline collectors do not
necessarily recollect on the next scan. New action-only artifacts are tagged
`adaptive_action=true`. They remain available to the current run, hypotheses,
traces, and material-yield checks, but are excluded from cross-run removal
detection so an unexecuted focused recheck does not create a false removed
delta on the next unchanged run.

Existing records that are rechecked preserve baseline provenance and remain
part of cross-run comparison.

### Saturation and restart

A run becomes `SATURATED` when useful work is exhausted: unchanged material
state, duplicate suppression, retry exhaustion, repeated no-yield execution,
or no executable open branch. Hard execution/time bounds also stop the loop.

All evidence, hypotheses, decisions, policies, and execution traces are
persisted in SQLite. Final closure performs a foreign-key readback. A
subsequent run uses the persisted previous run as its explicit delta baseline;
no in-memory state is required.

The existing scan response adds a compact `adaptive_run` summary. Dedicated
adaptive read/control APIs remain Phase 6 work.


## Phase 7 — Adaptive Intelligence UX contract

The browser exposes one coherent **Adaptive Intelligence** workspace backed only
by the authenticated Phase 6 read APIs. It does not start collectors or mutate
planner state.

The workspace answers five operational questions in order:

1. **What changed?** — material delta versus the prior committed run.
2. **What evidence supports it?** — normalized observations with explicit
   `LIVE` / `SIMULATED` provenance; raw collector payloads remain hidden.
3. **What does BreachSignal suspect?** — evidence-backed hypotheses shown as
   hypotheses, never as confirmed findings.
4. **Why did it choose this action?** — selected, deferred, skipped, and
   policy-blocked planner decisions with concise rationale and policy profile.
5. **Why did it stop?** — human-readable saturation/stop reason plus bounded
   iteration and collector-execution counts.

The page also explains the distinction between **evidence**, **hypothesis**,
**planner decision**, and **confirmed finding**. Rendering uses DOM node
construction and `textContent` for API-derived values rather than injecting
untrusted HTML.

States implemented: loading, empty, error, and populated. The layout uses the
existing design system, table-local horizontal scrolling, and responsive
summary/concept grids for mobile viewports. The repository has no PWA manifest
or service worker, so there is no separate PWA shell to validate in Phase 7.

Browser acceptance covers desktop, a 390×844 mobile viewport, empty/error/loading
states, supported hypotheses, saturation, a policy-blocked action, explicit
LIVE/SIMULATED badges, XSS escaping, and a zero console warning/error gate.
