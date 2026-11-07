# BreachSignal Technical Documentation & Architecture Portal

Welcome to the central technical documentation portal for **BreachSignal** (Current Version: `v1.5.0`).

This directory contains the living engineering specifications, operational guides, and architectural models governing the platform.

---

## Documentation Index

### Core Architecture & Engineering
- **[`ARCHITECTURE.md`](ARCHITECTURE.md)** — Comprehensive platform architecture, single-instance sovereign design, SQLite Schema v8, Evidence Graph, Deterministic Planner, Mutation Guard, and DAST engine.
- **[`ADAPTIVE_INTELLIGENCE.md`](ADAPTIVE_INTELLIGENCE.md)** — Deep dive into the Adaptive Intelligence subsystem: normalization pipelines, hypothesis lifecycle, material delta tracking, and saturation convergence.
- **[`ADAPTIVE_PLANNER_RULES.md`](ADAPTIVE_PLANNER_RULES.md)** — Formal specification of planner rules, policy profiles (`LOCAL_SAFE`, `AUTHORIZED_VALIDATION`, `AUTHENTICATED_APP_VALIDATION`, `DAST_INJECTION_VALIDATION`), priority scoring, and repetition penalties.

### API & Protocol Integrations
- **[`API.md`](API.md)** — Exhaustive REST API reference covering authentication, scan jobs, adaptive queries, manual threat overrides, STIX 2.1 bundles, TAXII 2.1 collections, and Server-Sent Events (SSE).
- **[`SCALE_AND_TRUST.md`](SCALE_AND_TRUST.md)** — Transparent evaluation of trust boundaries, WORM audit logging, reverse proxy requirements, rate limiting, and single-instance vs. multi-node scaling constraints.

### Operations & Deployment
- **[`OPERATIONS.md`](OPERATIONS.md)** — Production operations runbook: installation, first-run setup, Argon2id credential hashing, online hot backups, SHA-256 manifest verification, database restore, and disaster recovery.
- **[`REMEDIATION_MAP.md`](REMEDIATION_MAP.md)** — Forensic accreditation map documenting the resolution of legacy findings, security controls, and design decisions.

### Historical Milestones & Audit Archive
- **[`archive/`](archive/README.md)** — Forensic archive of completed execution plans, prompt blueprints, quality audit sign-offs, and verification checklists spanning milestones `v0.1.0` through `v1.5.0`.

---

## System Governance Summary

| Governance Principle | Enforcement Mechanism | Reference Document |
|---|---|---|
| **Sovereignty** | `1 Company = 1 Instance = 1 Local Admin = 1 SQLite SSOT` | [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **Integrity** | Immutable SHA-256 chained audit log (`audit.jsonl`) | [`OPERATIONS.md`](OPERATIONS.md) |
| **Safety** | Strict Mutation Guard (safe methods only; zero auto-mutation) | [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **Bounded Probing** | Max 4 requests per input candidate, 10s timeout, stop-on-first-proof | [`ADAPTIVE_PLANNER_RULES.md`](ADAPTIVE_PLANNER_RULES.md) |
| **Deterministic Reasoning** | Evidence Graph $\to$ Hypotheses $\to$ PolicyGate $\to$ Findings | [`ADAPTIVE_INTELLIGENCE.md`](ADAPTIVE_INTELLIGENCE.md) |
| **DOM Security** | Pure DOM `document.createElement()` without `innerHTML` or `eval()` | [`ARCHITECTURE.md`](ARCHITECTURE.md) |

