# BreachSignal — CCI Source Policy
## Access, Provenance, Freshness, Contradiction, and Legal-Use Rules

**Policy status:** FROZEN — Phase 0  
**Default posture:** fail closed on authorization; fail honest on evidence uncertainty.

## 1. Source access classes

| ID | Allowed use | Hard boundary |
|---|---|---|
| `PUBLIC_PRIMARY` | public vendor/project docs, advisories, release notes | respect normal access/rate limits |
| `OPEN_SOURCE_LICENSED` | public code/artifacts with identifiable license | record license; obey terms/attribution |
| `PUBLIC_STANDARD_RESEARCH` | standards, papers, conference/research material | preserve publication/version provenance |
| `PUBLIC_SECONDARY` | journalism/blog/index as discovery/corroboration | cannot independently establish strong capability |
| `USER_SUPPLIED_LICENSED` | user-provided licensed/reference material | use only within supplied rights/scope |
| `AUTHORIZED_OBSERVED_ENV` | owned or explicitly authorized behavior | scope-bound, bounded, auditable |
| `RESTRICTED_PROHIBITED` | auth/paywall/control bypass, robots/rate-limit evasion, unauthorized private material | BLOCK |

## 2. Required provenance

Every persisted evidence object must carry stable evidence ID, source ID + canonical reference, capture time, publication/effective date when known, content hash/immutable reference, source access class, license/provenance, extraction method/actor, claim classification, confidence/freshness, support/contradiction links, sensitivity/redaction, and supersession.

Missing provenance prevents material verdict closure.

## 3. Claim classification

Canonical values: `OBSERVED_FACT`, `DOCUMENTATION_CLAIM`, `MARKETING_CLAIM`, `INFERRED_BEHAVIOR`, `REPRODUCED_BEHAVIOR`, `CONTRADICTED`, `UNKNOWN_UNVERIFIED`.

A stronger class may supersede a weaker class only through new evidence; history remains preserved.

## 4. Authority / echo rules

```text
reproduced/authorized observation
→ primary project/vendor/standard/repository evidence
→ independent research
→ credible secondary reporting
→ social/community signal
```

Authority is not independence. Multiple pages repeating one origin count as one origin family. Reverse-dedupe/source-echo suppression is mandatory.

## 5. Confidence bands and verdict gates

- LOW: 0.00–0.39
- MODERATE: 0.40–0.69
- HIGH: 0.70–0.84
- VERY_HIGH: 0.85–1.00

`PARITY`: >=0.75 on material dimensions + current evidence + no unresolved material contradiction.  
`SUPERIOR`: >=0.85 + reproducible benchmark evidence.  
`GAP`: verified reference capability + verified BreachSignal absence/insufficiency.  
Unknown state always yields `UNVERIFIED`, never a synthetic gap.

## 6. Freshness

Default TTL: release/advisory/product state 30d; product docs 60d; open-source release/repository 30d; authorized observed behavior 30d; standard/peer-reviewed research 365d unless superseded; user-supplied licensed material 30d or rights expiry; secondary source 30d.

Expired TTL => `STALE` + confidence downgrade + revalidation candidate.  
Unreachable => `UNAVAILABLE`, never `ABSENT`.

## 7. Contradiction-first rule

When a material contradiction exists: persist both sides; seek independent primary/reproduced evidence; run negative-space checks; keep the affected mapping `UNVERIFIED` or `PARTIAL`; record resolution evidence rather than deleting history.

## 8. ACRIP expansion / saturation

Shock and enrichment may expand high-value objects into versions, aliases, timelines, related capabilities, repositories, standards, and primary sources.

Controlled flooding means systematic fan-out across independent lawful public/authorized source families. It never means credential abuse, control bypass, rate-limit evasion, unauthorized scanning, or exploitation.

A branch may stop after three consecutive independent no-yield pivots unless a new high-value signal appears. Global saturation still requires unresolved material gaps to be reviewed.

## 9. Safe retrieval requirements for future adapters

Future adapters must use existing SSRF/private-IP/redirect protections, explicit scheme/host policy, bounded timeout/size/redirects, normal robots/access/rate-limit rules, no evidence credentials, untrusted-content handling, parser isolation, and secret/path redaction.

## 10. Clean-room rule

CCI learns WHAT capability exists, WHY it matters, and HOW behavior can be measured. It does not authorize copying proprietary implementation, confidential material, or protected code outside applicable license rights.

Roadmap candidate != implementation approval.


## 11. Phase 3 runtime enforcement

Phase 3 operationalizes this frozen policy without changing its semantics.

- Evidence intake is structured and bounded; no source network retrieval is performed by the import endpoint.
- Raw imported content is not persisted. The durable record stores a bounded redacted excerpt plus SHA-256 content/provenance identities.
- Source provenance copied into an evidence snapshot is redacted independently of the content payload.
- Private-key material and `RESTRICTED` sensitivity are rejected.
- Confidence and freshness are server-derived; callers cannot submit either value.
- Confidence uses conservative ceilings by claim class, source access class, extraction method and freshness. Evidence counts are not added together, preventing source-echo inflation.
- `DOCUMENTATION_CLAIM` is capped below HIGH confidence and cannot become reproduced proof by repetition.
- `REPRODUCED_BEHAVIOR` requires `AUTHORIZED_OBSERVED_ENV` plus an authorized observation/reproduced-fixture extraction method.
- Observed/reproduced evidence requires an effective timestamp.
- Stronger claim supersession is explicit and history-preserving; weaker/equal classes cannot overwrite stronger state.
- Contradictions are separate durable relationships. An open contradiction caps the affected claim at MODERATE confidence and is retained until CURRENT HIGH/VERY_HIGH evidence on the same capability explicitly resolves it.
- Phase 3 generates no `PARITY`, `PARTIAL`, `GAP`, `SUPERIOR`, or other comparative mapping verdict.

## 12. Phase 7 runtime enforcement

Phase 7 operationalizes the frozen freshness policy without changing its TTL values.

- Source health observation is metadata-only; the server owns observation timestamps and `fresh_until`.
- A successful read refreshes source freshness under the frozen TTL. `UNAVAILABLE` is persisted as access failure and is never translated to absence.
- Evidence freshness and confidence are recalculated from effective date, TTL and current source availability while retaining the original evidence provenance snapshot.
- Stale/unavailable transitions create material-delta evidence and analysis-only revalidation metadata.
- Timestamp-only source refreshes, duplicate semantic transitions and unchanged comparative state do not generate material churn.
- Saturation requires three independent no-yield pivots and no unresolved stale/unavailable revalidation state.
- No Phase 7 endpoint automatically retrieves a source or executes a revalidation worker.

