# Adaptive Planner Rules — Phase 4

All Phase 4 rules are deterministic, inspectable, and non-executing. A
`SELECTED` action is persisted for Phase 5; no collector is invoked by the
planner itself.

| Rule ID | Trigger | Required evidence | Candidate action | Policy requirement | Expected evidence | Stop condition |
|---|---|---|---|---|---|---|
| `CT_NEW_SUBDOMAIN` | New CT-disclosed subdomain | Supported `NEW_SUBDOMAIN_REQUIRES_SURFACE_REVIEW` hypothesis backed by LIVE CT evidence | `SURFACE_RECHECK` + `DNS_RECHECK` on that subdomain | `LOCAL_SAFE`; Surface/DNS collector allowlisted | DNS resolution, TLS/HTTP surface, DNS hygiene | Material evidence acquired, no delta/repetition penalty, or later saturation |
| `TECHNOLOGY_NEW` | Newly observed technology/server banner | Supported technology-context hypothesis from LIVE surface evidence | `SURFACE_RECHECK` | `LOCAL_SAFE`; Surface collector allowlisted | Whether exposure remains observable and contextual surface state | No material delta or sufficient context |
| `DNS_QUERY_FAILURE` | DNS state is `TIMEOUT`, `QUERY_FAILED`, or `MALFORMED_RESPONSE` | Explicit DNS failure observation | `BOUNDED_DNS_RETRY` | `LOCAL_SAFE`; DNS collector allowlisted | Successful DNS response or repeated failure | Retry loses priority on unchanged repeated state; failure never becomes absence |
| `DNS_HYGIENE_GAP` | Confirmed `ABSENT_CONFIRMED` / `NOANSWER` hygiene evidence | Supported `DNS_HYGIENE_GAP` hypothesis | `DNS_RECHECK` | `LOCAL_SAFE`; DNS collector allowlisted | Confirmed present/absent DNS state | Material state stable or later saturation |
| `EXTERNAL_SCAN_SIGNAL` | LIVE external scan signal needs correlation | Supported external-scan hypothesis | `EXTERNAL_SCAN_RECHECK` | External submission must be allowed; default `LOCAL_SAFE` blocks it | Additional external result | `BLOCKED` under default policy; no collector execution |
| `SURFACE_CHANGE` | Material surface delta from prior run | Supported surface-change hypothesis | `SURFACE_RECHECK` | `LOCAL_SAFE`; Surface collector allowlisted | Whether changed surface is persistent | Delta resolved or branch becomes repetitive |
| `REPEATED_NO_YIELD` | Same material state and a repeated candidate signature | Prior persisted candidate + no material delta | `SATURATION_REVIEW` (internal only) | Internal non-executing review | None; this is a branch-control signal | Always `DEFERRED` to Phase 5, which owns saturation |

## Scoring

```text
priority =
  evidence_strength
+ novelty
+ target_criticality
+ expected_information_gain
- execution_cost
- repetition_penalty
- policy_risk
```

Each component is bounded. The final score is clamped to `0..100`.

- `SELECTED`: score >= 50 and policy passes.
- `DEFERRED`: score >= 30 but below selection, or internal saturation review.
- `SKIPPED`: score < 30.
- `BLOCKED`: policy fails regardless of score.

No score can override a policy block.
