# Adaptive Intelligence — Evidence Foundation

This document describes the Phase 2 evidence layer. It is deliberately
deterministic and read-only from the planning perspective: no hypothesis engine
or planner action is active in this phase.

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

## Phase boundary

Phase 2 does not expose a new public adaptive API and does not add a graph
visualization. The query service is internal until the later API/UX phases.
No collector, hypothesis, policy, or planner behavior is activated here.
