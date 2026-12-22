# BreachSignal v1.12.0

> **Sovereign Cyber Threat Intelligence, Business Logic Intelligence, Controlled Exploitability & Continuous Retest Platform**

[![Python 3.11 | 3.12 | 3.13](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![Release v1.12.0](https://img.shields.io/badge/release-v1.12.0-green.svg)](https://github.com/moghrabi89/BreachSignal/releases/tag/v1.12.0)
[![CI Pipeline](https://img.shields.io/badge/CI%20Pipeline-required%20gates-brightgreen.svg)](https://github.com/moghrabi89/BreachSignal/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

> [!CAUTION]
> **Forensic closure status (2026-11-08):** the historical `17/17 CLOSED / PASS` claim is superseded. Current `main` contains remediation for the independently reproduced counterexamples, including true controlled RFI and real retest-to-browser evidence flow. Canonical 17/17 status remains **independent re-certification pending**; green CI is necessary but is not treated as sufficient proof by itself.

## Local/OSS Provider Architecture (v1.10.1)

BreachSignal is **local-first / OSS-first**. Paid/global services are optional enrichers rather than mandatory runtime dependencies.

```text
Capability
  -> Provider Router / Policy
  -> Local/OSS | External Free | Optional Global | Manual Evidence
  -> Coverage Contract
  -> Normalized Evidence
  -> Evidence Graph / SQLite
  -> API + UI readback
```

Coverage is intentionally conservative: `UNAVAILABLE`, `UNVERIFIED`, and `PARTIAL_COVERAGE` are never translated into a false `CLEAN` result.

- **Breach intelligence:** company-owned evidence + optional MISP/OpenCTI + optional HIBP. Pwned Passwords accepts **SHA-1 hashes only** through the k-anonymity range API; raw passwords are rejected.
- **Web intelligence:** local Playwright/httpx baseline plus opt-in Nuclei, OWASP ZAP baseline, and gowitness. urlscan.io remains an optional global/historical enrichment.
- **Repository intelligence:** owned local Git paths with optional Gitleaks, TruffleHog and Semgrep; GitHub API remains optional.
- **Audit anchoring:** local tamper-evident hash-chain snapshots by default; optional immudb, Rekor, or the legacy signed webhook notary.
- **Notifications:** ntfy, Gotify, Apprise, or generic webhook with retry and SQLite-backed idempotency.

Provider health and capability discovery are available through authenticated `GET /api/providers` and the Integrations UI. `CONFIGURED` means static connection inputs exist; only a successful operation may report `READY`. Missing binaries/services are reported as `UNAVAILABLE`, not silently ignored.

Docker Compose keeps the basic installation small:

```bash
docker compose up -d
docker compose --profile local-intelligence up -d
docker compose --profile full-oss up -d
```

The default command runs BreachSignal only. `local-intelligence` adds ntfy, while `full-oss` also adds immudb. The BreachSignal image includes the pinned `immuclient`; select `AUDIT_ANCHOR_PROVIDER=immudb` to require verified `safeset` + `safeget` persistence. Heavy web/repository binaries remain explicit operator opt-ins.


## Executive Overview

**BreachSignal** is a local-first, auditable Cyber Threat Intelligence (CTI), Business Logic Intelligence, Controlled Exploitability Proof, and Continuous Retest & Verified Closure platform built with FastAPI, SQLite WAL Schema v18, Pydantic, and pure vanilla DOM frontend architecture.

Designed for security operations centers, sovereign enterprises, and critical infrastructure, BreachSignal correlates live external attack surface intelligence (OSINT, DNS hygiene, CT logs, HIBP) with authenticated application mapping, business logic invariant validation, bounded non-destructive controlled exploitability proof with mandatory automatic rollback, and authoritative continuous retest with regression detection.

```text
 ┌─────────────────────────────────────────────────────────────────────────────┐
 │                         BREACHSIGNAL v1.12.0 PLATFORM                       │
 ├──────────────────────────────────────┬──────────────────────────────────────┤
 │  SOVEREIGN CTI & ATTACK SURFACE      │  CONTINUOUS RETEST & VERIFIED CLOSURE│
 │  • Surface OSINT (DNS/TLS/HTTP)      │  • Authoritative Targeted Retesting  │
 │  • DNS Hygiene (SPF/DMARC/MX/CAA)    │  • Fail-Closed Retest Evidence Semantics     │
 │  • Certificate Transparency (crt.sh) │  • Automated Regression Detection    │
 │  • HIBP Credential Breach Auditing   │  • Immutable Finding Audit History   │
 │  • STIX 2.1 & TAXII 2.1 Exports      │  • Saturation Bounded Freshness      │
 ├──────────────────────────────────────┴──────────────────────────────────────┤
 │                      DETERMINISTIC ADAPTIVE REASONING                       │
 │    Evidence Graph ──► Hypotheses ──► Planner ──► PolicyGate ──► Retest      │
 ├─────────────────────────────────────────────────────────────────────────────┤
 │                   SOVEREIGN & LOCAL-FIRST OPERATIONAL SSOT                  │
 │    Single-Instance • Single-Admin • SQLite WAL v18 • Zero External Cloud    │
 └─────────────────────────────────────────────────────────────────────────────┘
```

> [!IMPORTANT]
> **Strict Transparency Notice:** BreachSignal strictly labels all simulated intelligence. Layers labeled `SIMULATED` (Darknet, Telegram, Stealer logs, Initial Access Brokers) generate deterministic demo records marked `SIMULATED` and `[DEMO]`. BreachSignal **never** crawls illegal marketplaces, Tor hidden services, or private messaging channels. Live capabilities are strictly bounded to authenticated, authorized target assets.

---

## Core Architectural Invariants

1. **Local-First & Single-Instance SSOT:**  
   `1 Company = 1 BreachSignal Instance = 1 Local Admin = 1 SQLite SSOT`. No multi-tenancy, no shared cloud control planes, no public registration, and zero telemetry leakage.
2. **Strict Mutation Guard:**  
   All automated crawlers, mappers, and posture collectors are strictly constrained to non-mutating safe methods (`GET`, `HEAD`, `OPTIONS`). Unsafe HTTP methods (`POST`, `PUT`, `DELETE`, `PATCH`) are never triggered automatically without explicit human authorization.
3. **Forensic Evidence Separation:**  
   $$\text{Observation} \neq \text{Hypothesis} \neq \text{Vulnerability Finding}$$  
   Every analytical artifact is persisted in SQLite Schema v18 with explicit provenance, cryptographic run IDs, and reproducible traces. Security claims are backed by structured evidence rather than LLM hallucinations.
4. **Bounded Injection Validation & Stop-on-First-Proof:**  
   Probing is strictly throttled to a maximum budget of 4 candidate requests per targeted input parameter with strict 10-second per-request timeouts. Probing halts immediately upon positive cryptographic or signature verification.
5. **Deterministic Negative Controls:**  
   The DAST injection validators and the controlled exploitability prover compare against a negative control before confirming, to filter out unstable baselines and coincidental matches.
6. **Pure DOM Security Architecture:**  
   The frontend UI utilizes strict `document.createElement()` and `textContent` primitives. `innerHTML`, dynamic eval, and inline script handlers are entirely prohibited, ensuring zero client-side DOM-XSS vectors.

---

## Real vs. Simulated Capability Matrix

| Layer / Capability | Operational State | Execution Mechanism |
|---|:---:|---|
| **Surface OSINT (DNS/TLS/HTTP)** | **LIVE** | Authoritative DNS resolution, TLS certificate chain evaluation, SSRF-guarded HTTP inspections, and security header verification. |
| **Certificate Transparency** | **LIVE** | Direct `crt.sh` log querying for sub-domain enumeration with rate-limited connection pooling. |
| **DNS Hygiene & Mail Protection** | **LIVE** | Query-level DNS-over-HTTPS (DoH) inspection for SPF, DMARC, MX, and CAA records distinguishing confirmed absence from query failure. |
| **Have I Been Pwned (HIBP)** | **CONDITIONAL LIVE** | Live HIBP v3 domain breach and compromised account lookup when `HIBP_API_KEY` is configured; otherwise safely skipped. |
| **urlscan.io Submissions** | **CONDITIONAL LIVE** | External submission to urlscan.io triggered only upon explicit analyst activation (`urlscan_enabled=true`), defaulting to `unlisted`. |
| **Authenticated App Mapper** | **REAL (Local & Bounded)** | Session-aware crawler discovering forms, endpoints, and OpenAPI specs while enforcing same-origin and strict Mutation Guard. |
| **Security Posture Validator** | **REAL (Local & Bounded)** | Evaluates HTTP transport configurations, CSP directives, CORS origins, cookie flags, and debug method exposure via read-only requests. |
| **API Contract Validator** | **REAL (Local & Bounded)** | Parses OpenAPI 3.x / Swagger 2.0 specs to detect shadow endpoints, deprecated routes, and contract deviations without resolving remote `$ref`. |
| **Authorization & Boundary Engine** | **REAL (Local & Bounded)** | Verifies role privilege matrices, BOLA/BFLA boundaries, post-logout token invalidation, and SameSite CSRF barriers. |
| **DAST Injection Validators** | **REAL (Targeted & Bounded)** | Bounded probing for SQLi, XSS, SSTI, SSRF, LFI, and Command Injection with negative controls and strict safety classification. |
| **Threat Risk Engine** | **REAL** | Deterministic risk scoring derived from verified evidence fields with an auditable analyst override pipeline. |
| **STIX 2.1 & TAXII 2.1 Export** | **REAL** | Deterministic UUIDv5 generation, Canonical TLP validation, and standard read-only TAXII 2.1 API collections. |
| **Darknet / Tor Reconnaissance** | **SIMULATED** | Deterministic synthetic demo fixtures; no Tor proxy or `.onion` connectivity exists. |
| **Stealer Log Monitor** | **SIMULATED + REAL MANUAL** | Deterministic demo telemetry + secure manual file ingestion parser with automated credential redaction. |
| **Messaging Channel Intel (TELEINT)** | **SIMULATED** | Deterministic fixtures; no connection to Telegram, Discord, or chat APIs. |

---

## What's New in BreachSignal v1.5.0

### Targeted DAST & Injection Validation v1

BreachSignal v1.5.0 introduces an evidence-driven Dynamic Application Security Testing (DAST) engine engineered specifically to eliminate blind fuzzing and false positives:

```text
  Application Mapping & Input Surface Discovery
                     │
                     ▼
  Targeted Candidate Modeling (calculate_applicability)
                     │
                     ▼
  Deterministic Planner & DAST_INJECTION_VALIDATION Policy Gate
                     │
                     ▼
  Bounded Injection Validators (Max 4 probes, Stop-on-Proof)
  ┌───────────────┬───────────────┬───────────────┬───────────────┐
  │ SQL Injection │ Targeted XSS  │  SSTI & SSRF  │ LFI & Cmd Inj │
  └───────────────┴───────────────┴───────────────┴───────────────┘
                     │
                     ▼
  Negative Control Validation ──► Exploitability Verdict Confirmed
                     │
                     ▼
  Adaptive Lifecycle Convergence (Run A -> Run B -> Run C Retest)
```

#### 1. Payload Safety Governance (`backend/adaptive/dast_contracts.py`)
All validation candidates must declare an immutable `PayloadSafetyClass`. High-risk and destructive payloads are structurally rejected at the PolicyGate:

| Payload Safety Class | Description | PolicyGate Status |
|---|---|:---:|
| `OBSERVATIONAL` | Non-intrusive inspection probes (e.g., header analysis, schema introspection) | **PERMITTED** |
| `NON_MUTATING` | Harmless non-state-altering differential checks | **PERMITTED** |
| `LOW_IMPACT_PROBE` | Bounded boundary breakout markers, math calculations, local loopbacks | **PERMITTED** |
| `CONTROLLED_SIDE_EFFECT` | Probes modifying transient state requiring explicit authorization | **REQUIRES OPT-IN** |
| `HIGH_RISK` | Destructive operations, denial-of-service, shells, privilege escalation | **BLOCKED PERMANENTLY** |
| `DESTRUCTIVE` | Data alteration, table dropping, persistent compromise | **BLOCKED PERMANENTLY** |
| `UNKNOWN` | Unclassified payloads | **BLOCKED PERMANENTLY** |

#### 2. Evidence-Driven Input Surface Modeling (`backend/adaptive/input_surface.py`)
- Analyzes discovered parameters across query parameters, path variables, form bodies, JSON fields, and HTTP headers.
- Evaluates provenance, observed types, length constraints, and parameter names.
- Computes targeted applicability scores (`calculate_applicability(family)`) so that validators only test relevant inputs (e.g., parameters resembling file paths for LFI, or search/text fields for XSS).

#### 3. Bounded Injection Validators
- **SQL Injection (`sqli_validator.py`):** Bounded error signature detection across SQLite, PostgreSQL, MySQL, MSSQL, and Oracle, paired with non-destructive boolean differential testing.
- **Targeted XSS (`xss_validator.py`):** Context-aware validation differentiating raw reflection from executable DOM/HTML context (`Reflection != Vulnerability`). Enforces delimiter breakout verification and entity encoding checks.
- **SSTI, SSRF, LFI & controlled RFI (`ssti_ssrf_lfi_validators.py`):**
  - *SSTI:* Benign mathematical evaluation expressions (`{{7*7}} -> 49`) ensuring syntax reflection is not mistaken for template evaluation.
  - *SSRF:* Bounded local loopback callbacks avoiding external network traversal or cloud metadata endpoints.
  - *LFI:* Controlled directory traversal targeted strictly against known seeded test fixtures without accessing sensitive OS files.
  - *RFI:* A distinct `RfiValidator` that requires an operator-controlled remote canary URL plus exact marker, performs a negative control, requires a second origin, and persists only evidence produced through the bounded authorized validation path.
- **Command Injection & GraphQL (`command_api_validators.py`):** Deterministic token echo validation, 422 vs 500 error boundary mapping, and GraphQL argument type constraint validation.

#### 4. Frontend DAST Intelligence UI (`frontend/adaptive.js`)
- Dedicated `#adaptive-dast-intelligence-section` displaying discovered input surfaces, generated hypotheses, validation observations, and exploitability verdicts.
- Displays payload safety governance badges and execution metrics.
- Verified by Playwright Chromium end-to-end assertions in `e2e/browser.test.mjs`.

---

## Quick Start Guide

### Prerequisites
- **Python:** 3.11 or newer (Python 3.12 recommended).
- **Node.js & npm:** (Optional, required only for running Playwright Chromium browser tests).
- **Core Dependencies:** `fastapi`, `uvicorn`, `pydantic`, `argon2-cffi`, `stix2`, `PyYAML`. No external Redis, Celery, or PostgreSQL required.

### 1. Installation

**Linux & macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt   # use requirements-dev.txt to run tests
cp .env.example .env
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

### 2. First-Run Setup & Administrator Creation
BreachSignal enforces an immutable single-administrator pattern. On first startup:
1. Launch the server:
   ```bash
   python run_server.py
   ```
2. Navigate to `http://127.0.0.1:8000`.
   The web UI authenticates with an API key (`BREACHSIGNAL_API_KEY`, or the one
   generated and printed at startup in development).
3. Optionally create the sole local administrator for session-based API access
   (password hashed with Argon2id). There is no setup screen in the UI yet:
   ```bash
   curl -X POST http://127.0.0.1:8000/api/setup/admin \
     -H "Content-Type: application/json" \
     -H "X-API-Key: $BREACHSIGNAL_API_KEY" \
     -d '{"username":"admin","password":"<a-strong-password>"}'
   ```
   The API key header is mandatory in production.
4. Setup closes permanently once the administrator exists.

### 3. Production Deployment with Docker

The container runs as non-root user `10001:10001` on a read-only root filesystem with all Linux capabilities dropped:

```bash
docker compose build
docker compose up -d
```

Verify health status:
```bash
curl -f http://127.0.0.1:8000/api/health
```

---

## API Surface & Key Endpoints

| Endpoint | Method | Access Level | Description |
|---|:---:|:---:|---|
| `/api/health` | `GET` | Public | Liveness probe and configuration status. |
| `/api/health/ready` | `GET` | Admin / Session | Readiness probe running `PRAGMA integrity_check` on SQLite. |
| `/api/setup/admin` | `POST` | First run only (admin API key required in production) | Establishes the sole instance administrator. |
| `/api/auth/login` | `POST` | Public | Authenticates credentials and issues an HttpOnly/SameSite session cookie. |
| `/api/auth/logout` | `POST` | Session + CSRF | Invalidates the active session token and removes cookies. |
| `/api/auth/password/change` | `POST` | Session + CSRF | Changes the password and revokes all sessions. |
| `/api/scan` | `POST` | Analyst / Admin | Dispatches an attack surface scan and adaptive analysis cycle. |
| `/api/scans` | `POST` | Analyst / Admin | Queues a persistent scan job in SQLite. |
| `/api/scans/{job_id}` | `GET` | Analyst / Admin | Retrieves status and findings of a queued scan job. |
| `/api/adaptive/runs` | `GET` | Analyst / Admin | Lists adaptive runs, evidence graph nodes, and saturation status. |
| `/api/adaptive/runs/{run_id}` | `GET` | Analyst / Admin | Retrieves normalized observations, hypotheses, and DAST verdicts. |
| `/api/backup` | `POST` | Admin | Triggers an online hot backup of SQLite, audit log, and evidence manifests. |
| `/api/backup/verify` | `POST` | Admin | Validates backup SHA-256 checksums and SQLite foreign key integrity. |
| `/api/backup/restore` | `POST` | Admin | Safely restores database and audit logs from an authorized backup archive. |
| `/api/export/stix/{domain}` | `GET` | Analyst / Admin | Exports threat intelligence findings as STIX 2.1 JSON bundle. |
| `/taxii2/api1/collections/` | `GET` | Analyst / Admin | Read-only TAXII 2.1 collection discovery and object streaming. |
| `/api/stream/alerts` | `GET` | Analyst / Admin | Real-time Server-Sent Events (SSE) feed of security observations. |

Full interactive OpenAPI documentation is available in development mode at `http://127.0.0.1:8000/api/docs`.

---

## Security Model & Forensic Integrity

- **Cryptographic Password Hashing:** Powered by Argon2id (`argon2-cffi`) with tuned memory and parallelism factors.
- **Tamper-Evident Audit Ledger:** Every analyst action, system scan, and manual override is recorded in `audit.jsonl` with an incremental SHA-256 hash chain.
- **External Anchoring:** Optional outbound signed HMAC webhook synchronization for audit ledger receipts.
- **Target Safety Guard:** Prohibits scanning external targets without explicit authorization. By default, only RFC 2606 reserved domains (`example.com`, `example.net`, `.test`, `.invalid`) can be scanned unless `ALLOW_REAL_TARGETS_IN_DEMO=true` is set.
- **SSRF Protection:** All outbound HTTP requests run through `safe_request()` in `backend/security.py`, validating DNS resolutions against private, loopback, link-local, and cloud metadata IP ranges (e.g., `169.254.169.254`).

---

## Quality Gates & Verification

BreachSignal enforces zero-tolerance quality gates verified on every pull request and release:

```bash
# 1. Bytecode Compilation
python -m compileall -q backend tests e2e

# 2. Strict Linter (Ruff)
ruff check backend tests e2e

# 3. Static Type Analysis (MyPy)
mypy --ignore-missing-imports backend

# 4. Unit & Integration Test Suite with Coverage
coverage run -m unittest discover -s tests -v
coverage report --fail-under=80

# 5. Security SAST & Dependency Vulnerability Audits
bandit -r backend -q -ll
pip-audit -r requirements.txt

# 6. Playwright Chromium Browser Smoke Tests (E2E)
cd e2e && npm test
```

### CI gates
Every pull request must pass the tests on Python 3.11, 3.12 and 3.13 (coverage
of at least 80%), Ruff, MyPy, Bandit, pip-audit, the secret check, the browser
smoke test, the container build and the provider profile smoke test. Current
results are on the repository's Actions tab.

---

## Repository Structure

```text
BreachSignal/
├── backend/
│   ├── adaptive/              # Adaptive Intelligence, Evidence Graph, Planner & DAST
│   │   ├── dast_contracts.py  # DAST Pydantic contracts & payload safety models
│   │   ├── input_surface.py   # Targeted input candidate model & applicability scoring
│   │   ├── planner.py         # Deterministic Planner & DAST_INJECTION_VALIDATION policy
│   │   ├── normalizer.py      # Observation normalizer & hypothesis generator
│   │   ├── run_service.py     # Multi-run adaptive lifecycle orchestrator
│   │   └── workers/           # Specialized validation workers
│   │       ├── sqli_validator.py             # Bounded SQL injection validator
│   │       ├── xss_validator.py              # Targeted XSS validator
│   │       ├── ssti_ssrf_lfi_validators.py   # SSTI, SSRF & LFI validators
│   │       ├── command_api_validators.py     # Command injection & GraphQL validators
│   │       ├── auth_app_mapper.py            # Authenticated crawler with Mutation Guard
│   │       ├── auth_diff_validator.py        # Cross-persona differential validator
│   │       ├── bola_validator.py             # BOLA / IDOR validator
│   │       ├── bfla_validator.py             # BFLA privilege validator
│   │       └── boundary_validator.py         # Session & CSRF boundary validator
│   ├── auth.py                # Sessions, Argon2id, CSRF & single-admin logic
│   ├── config.py              # Environment settings, validation & production guards
│   ├── database.py            # SQLite WAL Schema v18, migrations & online backup
│   ├── main.py                # FastAPI application factory, routes & TAXII endpoints
│   ├── routes/                # Route modules (setup & session authentication)
│   ├── models.py              # Strict Pydantic domain models
│   ├── security.py            # SSRF protection, HMAC signing & security headers
│   └── collectors/            # Live, conditional & simulated intelligence collectors
├── frontend/                  # Pure DOM Arabic/English responsive UI
├── tests/                     # Unit, integration and acceptance tests
├── e2e/                       # Playwright Chromium E2E browser test suite
├── docs/                      # Architectural, API & operational specifications
│   ├── ARCHITECTURE.md        # System architecture & data flow diagrams
│   ├── API.md                 # API documentation & request/response payloads
│   ├── OPERATIONS.md          # Production operations, backup & disaster recovery
│   └── SCALE_AND_TRUST.md     # Single-instance scaling & trust boundaries
├── CHANGELOG.md               # Detailed changelog across all releases
└── SECURITY.md                # Vulnerability disclosure policy & threat model
```

---

## CCI Source Registry (Unreleased Phase 1)

CCI Phase 1 adds an admin-governed, metadata-only Reference and Source Registry with deterministic source identity, license/provenance classification, honest `UNKNOWN/CURRENT/STALE` freshness semantics, source health state, immutable initial revision, SQLite restart readback, authenticated API routes, and a pure-DOM Source Registry workspace. Registration does not fetch or verify the external source.

## CCI Capability Ontology (Unreleased Phase 2)

CCI Phase 2 adds a persisted taxonomy browser and deterministic ontology service over 17 immutable OVP roots. Child capabilities carry version, behavior scope, parent, inherited OVP class, and lexical aliases. Cross-OVP parent drift and alias/canonical collisions are blocked; ontology naming never changes the already-closed OVP 17/17 semantics.

## CCI Evidence Model (Unreleased Phase 3)

CCI Phase 3 adds bounded structured evidence intake, immutable classified claims, SHA-256 provenance, server-derived confidence/freshness, durable contradiction/supersession relationships, a safe evidence graph API, and a pure-DOM Evidence Inspector. Raw imported content is not persisted; credential-like values are redacted from excerpts and restricted/private-key material is rejected. This phase creates no comparative parity/gap/superiority verdicts.

## CCI Capability Mapping (Unreleased Phase 4)

CCI Phase 4 adds deterministic evidence-backed capability mapping and gap analysis, SQLite Schema v14 (`cci_mappings` only), immutable mapping supersession, contradiction-first analysis plans, authenticated mapping APIs, and a pure-DOM Capability Matrix. UNKNOWN/STALE/contradicted evidence cannot become false GAP/PARITY, and SUPERIOR is blocked until Phase 5 reproducible benchmarks exist.

## CCI Benchmark Registry (Unreleased Phase 5)

CCI Phase 5 adds SQLite Schema v15 with a deterministic local benchmark registry and fixture runner. Definitions bind immutable fixture ID/version/hash, capabilities, dimension, direction, tolerance, expected outcome and scope. Runs are idempotent and persist a semantic result hash; a distinct second run with the same fixture/config/result proves reproducibility. No benchmark invokes a network target or shell command. `SUPERIOR` requires current, contradiction-free strong evidence plus a reproduced expectation-matching benchmark and remains fixture-scoped.

## CCI Comparative Scoring (v1.11.0 · Phase 6)

CCI Phase 6 advances SQLite to Schema v16 with `cci_scores` and `cci_snapshots` only. The server-owned `CCI_SCORE_V1` profile preserves all 11 comparison dimensions, confidence, freshness, contradiction state, evidence IDs and qualifying benchmark IDs. Unknown/stale/contradicted or under-confidence dimensions are never coerced to zero. If any governed critical dimension is unverified, the aggregate is withheld (`null`) and the score is `BLOCKED_UNVERIFIED`; non-critical missing dimensions remain visible through `PARTIAL` plus explicit coverage. Immutable snapshots compare successive mappings for the same capability pair and expose baseline/unchanged/improved/regressed/mixed state without creating Phase 7 material-delta records.

## CCI Market Delta & Freshness Tracking (v1.11.0 · Phase 7)

CCI Phase 7 advances SQLite to Schema v17 with `cci_material_deltas` only. The local freshness engine applies the frozen source TTL policy, records explicit source-health observations, downgrades stale/unavailable evidence and confidence without inferring capability absence, deduplicates material deltas, schedules analysis-only revalidation rules, compares persisted mapping/score snapshots, and emits a saturation marker only after three independent no-yield pivots with no unresolved stale/unavailable state. The pure-DOM Material Delta Timeline exposes materiality, revalidation and saturation readback. No source fetch, external revalidation execution, or Phase 8 roadmap candidate is created automatically.

## CCI Roadmap Candidate Generation (v1.11.0 · Phase 8)

CCI Phase 8 advances SQLite to Schema v18 with `cci_roadmap_candidates` and `cci_candidate_decisions`. It converts only evidence-backed active GAP/PARTIAL comparisons into deterministic planning candidates, preserving score blockers, freshness, contradiction, reproducibility, material-delta identity, impact, cost and risk. Existing PlannerScoring + PolicyGate govern proposal/closure metadata. Human Admin decisions are audited and restart-persistent. The database structurally enforces `implementation_authorized = 0`; even `APPROVED_FOR_ROADMAP` is planning acceptance only and cannot launch engineering or external execution. A pure-DOM Roadmap Candidate Queue exposes the workflow.

## CCI Intelligence UX (v1.11.0 · Phase 9)

CCI Phase 9 keeps SQLite at Schema v18 and adds no backend truth fields. The existing CCI surfaces are integrated into one operator workspace with overview/attention readback, internal navigation, explicit semantic treatment of STALE/PARTIAL/UNVERIFIED/CONTRADICTED and policy-blocked state, fail-honest partial/error loading, focused ontology/mapping filter reads, keyboard navigation, mobile containment, and measured readback telemetry. The UI remains pure DOM and never converts `APPROVED_FOR_ROADMAP` into implementation authority.

## Version Release History

- **v1.12.0 — Security & Quality Remediation (Current):** Enforced CSRF and login lockout, evidence-based exploitability proof behind the SSRF-safe client, DOM-only frontend rendering, fail-closed retest semantics and pinned developer tooling. Schema unchanged (v18).
- **v1.11.0 — Competitive Capability Intelligence (CCI) v1 Canonical Closure:** Evidence-backed source registry, capability ontology, provenance-preserving evidence intake, deterministic mapping, reproducible local benchmarks, explainable comparative scoring, freshness/material-delta tracking, policy-gated roadmap candidates, integrated Intelligence UX, and immutable release provenance over SQLite Schema v18. Unknown/stale/contradicted state remains fail-honest, and roadmap approval never grants implementation authority.
- **v1.8.0 — Continuous Retest historical milestone:** Introduced targeted retesting, lifecycle transitions and regression detection. The historical 17/17 closure claim attached to this lineage was later superseded by the 2026-11-08 independent forensic audit; current `main` contains the resulting remediation, while canonical 17/17 re-certification remains pending.
- **v1.7.0 — Controlled Exploitability Proof v1:** Bounded, non-destructive, state-preserving exploitability proof plans (`EXPLOITABILITY_PROOF_PLAN`), mandatory automated rollback and cleanup guarantees, multi-stage attack path correlation, and `CONTROLLED_EXPLOITABILITY` policy profile.
- **v1.6.0 — Business Logic Intelligence & Validation v1:** Evidence-driven workflow and business-rule validation, invariant extraction from application states and input surfaces, bounded sequence & prerequisite validator, replay & idempotency validator, limit & quantity boundary validator, role/state/approval-chain dual-control validator, `BUSINESS_LOGIC_VALIDATION` policy profile, and dedicated Chromium E2E assertions.
- **v1.5.0 — DAST & Injection Validation v1:** Evidence-driven targeted DAST engine, payload safety governance (`OBSERVATIONAL`, `NON_MUTATING`, `LOW_IMPACT_PROBE`), bounded SQLi, XSS, SSTI, SSRF, LFI, and Command Injection validators with negative control verification, `DAST_INJECTION_VALIDATION` policy profile, and Chromium E2E assertions.
- **v1.4.0 — Authenticated Application Understanding & Workflow Validation v1:** Authenticated crawling with Mutation Guard (`AuthenticatedApplicationMapper`), workflow state machine modeling (`Workflow`, `WorkflowTransition`), cross-role privilege differential validator (`AuthenticatedDifferentialValidator`), and session boundary analysis (`BoundaryValidator`).
- **v1.3.0 — API & Authorization Validation v1:** Authenticated security contexts (`AuthContext`), authorization matrices (`AuthorizationMatrix`), bounded BOLA/BFLA validators, token observer (`TokenObserver`), and `AUTHORIZED_VALIDATION` policy profile.
- **v1.2.0 — Authorized Validation Workers v1:** Local application topology mapping (`ApplicationMapper`), security posture validation (`SecurityPostureValidator`), and OpenAPI specification contract validation (`ApiContractValidator`).
- **v1.1.1 — HIBP Evidence Integrity:** Explicit separation between query failures and zero-breach verifications (`QUERY_FAILED != NO_BREACHES`), safe collector integration with deterministic planner.
- **v1.0.1 — Sovereign Single-Instance Architecture:** Transition from multi-tenant to sovereign single-instance architecture, Argon2id authentication, persistent SQLite scan jobs, and STIX 2.1 compliance.

---

## License

BreachSignal is open-source software licensed under the [MIT License](LICENSE).

