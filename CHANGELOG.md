# Changelog

All notable changes to BreachSignal are documented here.

## [1.12.0] — 2026-12-22

Security and quality release. SQLite schema stays at v18; no migration is needed.
Read "Changed" below before upgrading a running deployment.

### Fixed
- The server no longer crashes on first start without `BREACHSIGNAL_API_KEY`.
- Login lockout now applies even when the submitted password is correct.
- CSRF protection for session requests is enforced (the previous middleware never ran).
- Password change works; idle sessions expire after 8 hours.
- Finished scan jobs no longer fill the queue; `result_id` holds the real scan id.
- The exploitability prover no longer confirms findings without evidence, and its
  default traffic goes through the SSRF-safe client.

### Changed (may affect existing deployments)
- The placeholder API key from `.env.example` is rejected in production and ignored elsewhere.
- Production first-run setup requires the admin `X-API-Key` header.
- Session clients must send `X-CSRF-Token` on every state-changing request, including logout.
- Backup, verify and restore paths must stay inside the data directory.
- The frontend builds the DOM without `innerHTML`.
- Developer tooling is pinned in `requirements-dev.txt`; governance records moved to `docs/governance/`.

### Forensic executable-truth remediation (merged 2026-11-08, first released in 1.12.0)

#### Remediated audit counterexamples
- Continuous Retest now fails closed: transport failure, HTTP 5xx, unsupported generic status probes, or missing finding-specific endpoint context cannot become `VERIFIED_FIXED` / `CLOSED_VERIFIED`.
- Retest dispatch preserves the finding-specific endpoint and emits typed `RETEST_VERDICT_OBSERVED` / regression evidence through Normalizer → SQLite.
- Lifecycle reconstruction preserves persisted state rather than recreating closed records as `OPEN`.
- Controlled exploitability cleanup now requires post-cleanup **state equivalence**; matching HTTP status alone cannot certify rollback.
- Replay/idempotency now requires resource/effect identity evidence; duplicate successful status codes are insufficient.
- Boundary validation preserves observed status codes and distinguishes explicit validation rejection from transport/server failure.
- Approval/role/state validation distinguishes policy rejection from `0/5xx/202` ambiguity.
- Sequence/prerequisite validation uses an explicit prerequisite plus positive control; `404` and asynchronous `202` are not proof.
- Targeted retest blocks cross-origin redirects so evidence cannot silently leave the authorized origin.
- Authorized runtime credentials and RFI canary material are accepted as memory-only `runtime_context`; Pydantic serialization excludes the secret-bearing structure.
- Added independent `RfiValidator` with an operator-controlled second-origin canary, negative control, exact marker proof, policy/context gating, typed persistence, and Browser E2E readback.
- Browser E2E no longer seeds the closure verdict: a real `TargetedRetestExecutor` result must persist as typed evidence before the UI assertion can pass.
- Removed coverage source omissions so the coverage report now measures the complete `backend` package rather than silently excluding selected collectors.

#### Verification posture
- Remediation implementation baseline: `e58d979211b48182c30a1f5656e3765ac544c2e2`.
- CI `42510283291`: **8/8 PASS**, including Python 3.11/3.12/3.13, security, SBOM, container, provider profiles and Chromium.
- Python suite at the remediation baseline: **534 tests**.
- The historical `17/17 CLOSED / PASS` claim remains **superseded**. Remediation completion is not equivalent to independent 17/17 re-certification.

## [1.11.0] — 2026-11-08

### Phase 10 — Hardening, Release, and Canonical Closure
- Added a final v10→v18 migration acceptance fixture proving the original v10 marker, all 16 CCI tables, exactly 17 immutable OVP roots, zero FK issues and SQLite integrity.
- Added end-to-end backup → verify → restore equality over the complete CCI persistence boundary.
- Hardened release provenance to bind version, tag, exact CI-tested source SHA, CI run, SQLite Schema v18, SBOM SHA-256 and GHCR container digest.
- Added release-asset checksum manifest plus remote tag, GitHub Release target, downloaded-asset and provenance readback verification.
- Added failure cleanup so a failed post-create release binding cannot leave an unusable immutable tag behind.
- Phase 10 hardening verification HEAD `9cc19875fd254dce6589691cde49d3e4f1d3a41a`: CI `42500664499` **8/8 PASS**, **519/519 tests PASS**, **85%** coverage (14,840 statements / 2,211 missed); Security, SBOM, Chromium, Container and Provider profiles PASS.
- Phase 10 changes no CCI schema or execution scope; SQLite remains v18, current database content remains experimental/test data, OVP 17/17 remains closed, and roadmap approval remains non-executing.
- The final v1.11.0 release is created only by the release-provenance workflow after exact-head CI and is considered canonically closed only after GitHub release readback plus Google Drive synchronization/readback.

### Phase 9 — CCI Intelligence UX
- Integrated the Phase 1–8 CCI surfaces into one navigable operator workspace without changing SQLite Schema v18 or backend truth ownership.
- Added Overview and Operator Attention readback for source/evidence/mapping/benchmark/score/delta/candidate state.
- Added explicit semantic presentation for STALE, PARTIAL, UNVERIFIED, CONTRADICTED, policy-blocked and unavailable state.
- Added fail-honest partial/error loading so one unavailable read path cannot erase successfully verified CCI state.
- Added focused ontology/mapping filter reads, load-generation protection, measured readback telemetry, keyboard navigation and responsive mobile containment.
- Added Phase 9 Chromium acceptance for integrated navigation, semantic states, partial/error recovery, persisted roadmap readback and mobile/tablet/desktop no-overflow behavior.
- Added `docs/CCI_OPERATOR_GUIDE.md` with the source → evidence → mapping → benchmark → delta → candidate operator sequence and truth boundaries.
- Phase 9 implementation verification: CI `42498026434` **8/8 PASS**; **516/516 tests PASS**; **85%** coverage (14,840 statements / 2,211 missed); release provenance `42498320902` SUCCESS; SQLite remains v18 with no Phase 9 migration.

### Phase 8 — Roadmap Candidate Generation
- Added SQLite Schema v18 with `cci_roadmap_candidates` and `cci_candidate_decisions` only.
- Added deterministic evidence/score/benchmark/material-delta candidate identity and idempotent replay.
- Added existing PlannerScoring + PolicyGate integration for analysis-only create/close roadmap actions.
- Added impact, confidence, reproducibility, cost, risk and priority readback without caller-controlled truth fields.
- Added human Admin decisions with immutable audit history and stale-state fail-closed approval.
- Structurally enforced `implementation_authorized = 0` for every candidate and decision; roadmap approval is not engineering authorization.
- Added authenticated candidate APIs, pure-DOM Roadmap Candidate Queue, `CCI-FIX-011`, migration/RBAC/restart and Chromium workflow regressions.
- Phase 8 implementation verification: CI `42495237629` 8/8 PASS; **515/515 tests PASS**; **85%** coverage (14,840 statements / 2,211 missed); release provenance `42495486455` SUCCESS.

### Phase 7 — Market Delta and Freshness Tracking
- Added SQLite Schema v17 with `cci_material_deltas` only; Phase 8 roadmap tables remain deferred.
- Added frozen TTL policy reuse, server-timestamped source health observations and immutable source revision readback.
- Added local freshness sweep that downgrades stale/unavailable evidence confidence without creating false absence or GAP.
- Added semantic material-delta detection/deduplication for source/evidence freshness, mapping changes and score snapshot changes.
- Added RuleRegistry-bound analysis-only revalidation scheduling (`CCI_REFRESH_SOURCE`, `CCI_RECALCULATE_SCORE`, existing stale-evidence rule) with no automatic external execution.
- Added three-independent-no-yield saturation marker guarded by unresolved stale/unavailable state.
- Added authenticated delta APIs, Admin-only freshness mutations, audit events and a pure-DOM Material Delta Timeline.
- Added deterministic `CCI-FIX-010`, migration/TTL/false-absence/dedup/saturation/backup/RBAC tests and Chromium persistence assertions.
- Implementation verification: CI `42486075313` 8/8 PASS; **510/510 tests PASS**; **85%** coverage; release provenance `42486307015` SUCCESS.


### Phase 6 — Comparative Scoring
- Added SQLite Schema v16 with `cci_scores` and `cci_snapshots` only; Phase 7+ delta/candidate tables remain deferred.
- Added server-owned `CCI_SCORE_V1` dimension weights and evidence-preserving per-dimension scorecards.
- UNKNOWN, stale/non-current, material contradiction, under-confidence and unqualified superiority states remain unverified with no fabricated numeric value.
- Critical unverified dimensions withhold the aggregate as `BLOCKED_UNVERIFIED`; non-critical uncertainty yields explicit `PARTIAL` coverage.
- Added immutable same-subject score snapshots with baseline/unchanged/improved/regressed/mixed/incomparable regression comparison.
- Added authenticated score read APIs, Admin-only score creation, audit events, pure-DOM scorecards/evidence drill-down, migration/backup/API and Chromium regressions.
- Phase 6 verification: CI `42482456046` 8/8 PASS; 503/503 tests PASS; 85% coverage; release provenance `42482665635` SUCCESS.


### Phase 5 — Benchmark Registry and Reproducible Fixtures
- Added SQLite Schema v15 with benchmark definitions, runs and results only.
- Added immutable fixture/version hashing, bounded deterministic local execution, idempotency and semantic result hashing.
- Added independent rerun reproducibility links and explicit expectation-mismatch state.
- Added authenticated benchmark read APIs, Admin-only mutations, audit events and a pure-DOM Benchmark Console.
- `SUPERIOR` is permitted only with current strong evidence plus a reproduced expectation-matching fixture benchmark; the claim remains fixture-scoped.
- Phase 6+ scoring/delta/candidate tables remain deferred.


### Phase 4 — Capability Mapping and Gap Analysis
- Added SQLite Schema v14 with `cci_mappings` only; Phase 5+ tables remain deferred.
- Added deterministic dimension mapping with server-derived PARITY/PARTIAL/GAP/UNVERIFIED/NOT_APPLICABLE gates.
- UNKNOWN/STALE never becomes GAP; contradictions force UNVERIFIED and contradiction-first analysis.
- SUPERIOR remains benchmark-gated until Phase 5.
- Added RuleRegistry-bound ANALYSIS_ONLY enrichment, immutable supersession, mapping API/summary, Capability Matrix, migration/backup/RBAC/browser regressions.

### Phase 3 — Evidence Extraction and Confidence Model
- Added SQLite Schema v13 with `cci_claims`, `cci_evidence`, and `cci_contradictions` only; Phase 4+ mapping/benchmark/scoring/delta/candidate tables remain deferred.
- Added bounded TEXT/JSON evidence intake with 32 KiB limits, parser isolation, private-key rejection, credential redaction, safe excerpts, SHA-256 content identity, and provenance hashing.
- Raw imported evidence content is never persisted or returned by CCI APIs/DOM; source provenance snapshots are redacted before evidence persistence.
- Added immutable claim classification across OBSERVED/DOCUMENTATION/MARKETING/INFERRED/REPRODUCED/CONTRADICTED/UNKNOWN states; different classes cannot collapse into one claim identity.
- Added server-derived confidence from classification + source authority + extraction method + freshness, with documentation/marketing ceilings and no caller-provided confidence/freshness fields.
- Added TTL-driven CURRENT/STALE/UNKNOWN evidence state and conservative confidence downgrade; stale evidence never implies capability absence.
- Added explicit stronger-only claim supersession with history preservation.
- Added durable contradiction edges, open-contradiction confidence cap, and evidence-backed resolution requiring CURRENT HIGH/VERY_HIGH evidence on the same capability.
- Added authenticated safe evidence/claim/graph read APIs, admin-only evidence import and contradiction resolution, audit events, and pure-DOM Evidence Inspector.
- Added deterministic classification/freshness/contradiction regression coverage, secret-redaction tests, duplicate suppression, restart/backup-restore tests, RBAC/API tests, graph traceability tests, and Chromium import/reload assertions.
- Hardened Phase 3 package exports, per-ID contradiction input bounds, graph edge/node closure, and explicit regression that callers cannot provide confidence/freshness truth fields.

### Phase 2 — Capability Ontology
- Added SQLite Schema v12 with `cci_capabilities` and `cci_capability_aliases` only; no Phase 3+ evidence/mapping tables are created early.
- Seeded and transactionally verified exactly 17 immutable OVP roots using the Phase 0 frozen canonical names.
- Added versioned child capability contracts with behavior scope, parent relation, inherited OVP class, aliases, and strict Pydantic validation.
- Added deterministic lexical normalization/resolution and hard collision gates: alias↔alias and alias↔canonical conflicts cannot silently merge distinct behaviors.
- Added cross-OVP parent protection so child taxonomy cannot drift from its parent OVP class or reopen OVP 17/17 semantics.
- Added authenticated taxonomy list/detail/resolve APIs plus admin-only child/alias creation and audit-chain mutation events.
- Added pure-DOM taxonomy browser, OVP filtering, deterministic mapping/collision fixtures, restart and backup/restore regression coverage, and Chromium root readback assertions.
- Phase 2 does not create evidence claims, comparative verdicts, gap decisions, benchmarks, scores, or roadmap candidates.
- Alias inputs are bounded consistently whether supplied at capability creation or added later; oversized alias values fail validation before persistence.

### Phase 1 — Reference and Source Registry
- Added strict CCI source contracts for source type, access class, policy decision, health, freshness, provenance, and licensing/rights metadata.
- Added deterministic canonical-reference normalization and policy enforcement: restricted sources are blocked; credentials/credential-like URL parameters, localhost/non-global IP literals, fragments, and non-HTTPS external references are rejected.
- Added SQLite Schema v11 with transactional additive migration for `cci_sources` and immutable `cci_source_revisions`; no future-phase CCI tables were created early.
- Added admin-only `POST /api/cci/sources`, authenticated list/detail/summary read APIs, duplicate-conflict handling, and audit-chain mutation records.
- Added a pure-DOM CCI Source Registry workspace with loading/empty/error states, admin registration confirmation, and SQLite readback.
- Added deterministic migration, persistence/restart, RBAC/API, static frontend, and Chromium E2E coverage for create → persist → reload/readback.
- Source registration remains metadata-only: it never implies source health, freshness, capability truth, or successful retrieval.
- Registration input cannot assert health/freshness or observation timestamps; all new sources begin `UNKNOWN/UNKNOWN` until a later evidence-backed observation path exists.
- Canonical source identity suppresses tracking parameters and query-order noise while rejecting credential-like query keys to reduce duplicate/secret-bearing registry entries.

### Phase 0 — Governance Freeze — CLOSED / PASS

#### Governance / SSOT Package
- Bound CCI v1 to the canonical v1.10.1 executable baseline and the existing Evidence Graph, Deterministic Planner, PolicyGate, Provider Registry, SQLite SSOT, audit chain, and readback model.
- Added the approved End-to-End CCI execution plan plus Phase 0 checklist, architecture, source policy, ontology, and deterministic benchmark catalog.
- Froze source-access classes, claim/verdict vocabulary, confidence/freshness rules, contradiction-first handling, ACRIP three-independent-no-yield saturation rule, initial reference set, migration/rollback policy, and threat model.
- Added deterministic Phase 0 source/evidence/benchmark fixtures and governance regression tests; no CCI runtime behavior, database schema, API, or UI was activated.
- Corrected current documentation drift for version/schema references while preserving historical version-specific sections.
- Connector-compatible closure evidence passed: Git/Drive plan equivalence, fixture parsing/identity, exact 17-class ontology preservation, source-policy truth invariants, and Python governance-test syntax. Push-triggered Actions enumeration is unavailable through the current connector and is recorded as NOT_OBSERVABLE rather than failed under the authorized phase rule.

## [1.10.1] — 2026-11-08

### Provider End-to-End Operational Closure
- Distinguished `CONFIGURED` from `READY` so credentials or URLs alone never claim live reachability; Pwned Passwords, HIBP, MISP, OpenCTI, urlscan, GitHub, ntfy, Gotify and webhook discovery now report static configuration honestly.
- Added a live CI query against the Pwned Passwords k-anonymity API using a SHA-1 hash only; the default endpoint is exercised without a mocked transport.
- Added the pinned `immuclient` binary to the BreachSignal container and documented every immudb connection input in `.env.example`.
- Upgraded immudb anchoring to base64-safe `safeset` followed by `safeget` readback. Passwords are supplied only through the child-process environment and never through argv or receipts.
- Added a Compose profile smoke gate proving live Pwned Passwords, ntfy delivery plus SQLite readback, and immudb anchor write plus verified readback.

## [1.10.0] — 2026-11-08

### Local/OSS Provider Architecture
- Added typed Provider Core contracts: ProviderStatus, CoverageState, EvidenceOrigin, health/capability discovery, conservative coverage aggregation, bounded command execution, and explicitly allowlisted self-hosted HTTP transport.
- Replaced the mandatory shape of direct HIBP/urlscan/GitHub scan integrations with provider-routed breach, web, and repository intelligence while preserving optional global enrichers and adaptive compatibility.
- Added Pwned Passwords SHA-1 k-anonymity checks; raw passwords are rejected by contract.
- Added MISP and OpenCTI self-hosted adapters; no-result community/self-hosted intelligence is PARTIAL_COVERAGE rather than CLEAN.
- Added local web adapters for Playwright, httpx, bounded Nuclei templates, OWASP ZAP baseline/passive scanning, and gowitness. Missing binaries are UNAVAILABLE.
- Added owned-repository adapters for Git grep, Gitleaks, TruffleHog and Semgrep with secret-redacted persisted evidence.
- Added provider-driven audit anchoring with honest local hash-chain snapshots plus optional immudb, Rekor, and legacy webhook providers.
- Added ntfy, Gotify, Apprise and generic notification providers with retry, SQLite idempotency/deduplication, and delivery readback.
- Added SQLite Schema v10 provider_deliveries persistence, authenticated provider-health/readback APIs, and Provider Status UI.
- Added Docker Compose profiles: default minimal, local-intelligence (ntfy), and full-oss (ntfy + immudb).
- Added adversarial regression tests proving partial/unavailable coverage never becomes clean, provider hosts require explicit allowlisting, provider secrets are not exposed, raw passwords are rejected, and duplicate notifications are not redelivered.

## [1.9.2] — 2026-11-08

### Configuration Parity Hardening
- Eliminated stale runtime version drift: the default APP_VERSION now resolves from canonical pyproject.toml metadata in a source checkout and falls back to installed package metadata when packaged.
- Expanded .env.example from 32 documented variables to the complete 48-variable configuration surface, including adaptive-engine bounds, scan queue/concurrency, runtime identity, DEMO_TARGET_ALLOWLIST, FRONTEND_DIR, and RATE_LIMIT_BACKEND.
- Added regression coverage that fails if backend/config.py gains a supported environment variable that .env.example does not document.
- Added a version-regression assertion binding Settings().version to the canonical project version.
- Canonical validation: 420/420 tests PASS, 88% coverage, Ruff PASS, MyPy 70/0, Security/SBOM/Browser/Container PASS on CI 42454761081 before the release-version bump.

## [1.9.1] — 2026-11-08

### Connected Advanced Production-Chain Acceptance
- Added a canonical connected-chain regression for capabilities 12–17 that starts from persisted evidence and open hypotheses, executes the real DeterministicPlanner and PolicyGate, persists planner traces, flows through AdaptiveRunService and the real registry, executes concrete workers, normalizes results, and proves SQLite readback.
- Outbound HTTP is replaced only at the lowest transport boundary; no mock collector runner is used.
- The test verifies exact worker method/mutation semantics and authoritative execution-grant identity from persisted planner input state.
- Business Logic, Controlled Exploitability, and Continuous Retest prerequisites are evidence-backed; no worker fallback objects are accepted as closure evidence.

## [1.9.0] — 2026-11-08

### Forensic Closure Hardening — Policy Truth, Execution Grants & Release Provenance
- Capabilities 12–17 declare the complete HTTP method set their workers can execute; PolicyGate and registry dispatch both enforce the contract.
- Mutation-capable advanced actions require an admin-created, target/profile-bound, expiring, single-use execution grant.
- SQLite Schema v9 persists execution grants and policy authorization/mutation readback.
- Advanced workers no longer fabricate invariants, exploitability hypotheses, or lifecycle records when prerequisites are absent.
- Runtime profile selection is server-authoritative and cannot be escalated by persisted evidence or request-derived material delta.
- Canonical tests prove mutation-disabled policy blocks capabilities 12–17 and analyst callers cannot start advanced scans.
- Post-CI release provenance binds source SHA, CycloneDX SBOM, and GHCR container digest to v1.9.0.

## [1.8.0] — 2026-11-07

### BreachSignal v1.8.0 — Continuous Retest & Verified Closure v1
- **Finding Lifecycle State Machine & Retest Contracts (`backend/adaptive/retest_contracts.py`)**:
  - `FindingLifecycleState` (OPEN, CONFIRMED, REMEDIATION_REPORTED, RETEST_PENDING, RETEST_IN_PROGRESS, REMEDIATED, CLOSED_VERIFIED, REGRESSED, REOPENED, DEFERRED, ACCEPTED_RISK, POLICY_BLOCKED, STALE).
  - `RetestVerdict` (VERIFIED_FIXED, STILL_VULNERABLE, INCONCLUSIVE_RETRY, REGRESSED).
  - First-class contracts: `RemediationClaim`, `LifecycleTransition`, `RetestEvidence`, `RegressionEvent`, and immutable `FindingLifecycleRecord` with complete forensic transition history.
- **Targeted Retest Executor & Verified Closure Engine (`backend/adaptive/workers/retest_executor.py`)**:
  - Authoritative retesting with specialized collector dispatch (`sqli_validator`, `xss_validator`, `ssti_validator`, `boundary_validator`, etc.).
  - Zero False Closure Guarantee: findings are *never* closed based on user click, code commit, deployment, timeout, or missing finding in an unrelated scan.
  - Automatic regression detection: when a closed finding reproduces upon subsequent scans or surface changes, it immediately transitions `CLOSED_VERIFIED -> REGRESSED -> REOPENED`.
- **Policy Gate, Planner & Normalizer Integration (`backend/adaptive/planner.py`, `backend/adaptive/normalizer.py`, `backend/collectors/registry.py`)**:
  - Added `CONTINUOUS_RETEST` policy profile and registered `targeted_retest_executor` collector.
  - Deterministic candidate generation for `RETEST_TARGETED_FINDING` with saturation suppression on unchanged states.
  - Normalization of retest verdicts and regression alerts into durable evidence graph records.
- **Pure DOM UI & Playwright Chromium E2E (`frontend/adaptive.js`, `e2e/browser.test.mjs`, `e2e/seed_adaptive_fixture.py`)**:
  - Dedicated `#adaptive-retest-section` with finding lifecycle badges, verification verdicts, and Zero False Closure Governance notes.
  - Dedicated Playwright E2E browser smoke assertions for retest verdicts and verified closure.

## [1.7.0] — 2026-11-07

### BreachSignal v1.7.0 — Controlled Exploitability Proof v1
- **Exploitability Taxonomies & Contracts (`backend/adaptive/exploitability_contracts.py`)**:
  - `ProofClass` (NO_ACTIVE_PROOF, READ_ONLY_PROOF, CONTROLLED_MARKER_PROOF, CONTROLLED_CALLBACK_PROOF, CONTROLLED_STATE_CHANGE_PROOF, CONTROLLED_EXECUTION_BOUNDARY_PROOF).
  - `ImpactClass` (CONFIDENTIALITY, INTEGRITY, AUTHORIZATION, WORKFLOW_CONTROL, SERVER_SIDE_EXECUTION_BOUNDARY, OUTBOUND_REQUEST_CAPABILITY, FILE_ACCESS_BOUNDARY, CLIENT_SIDE_EXECUTION).
  - `ExploitabilityVerdict` (CONFIRMED_EXPLOITABLE, UNEXPLOITABLE_MITIGATED, INCONCLUSIVE_BOUNDED, POLICY_RESTRICTED).
  - Models for `ProofBoundary`, `CleanupRequirement`, `CleanupResult`, `ExploitabilityHypothesis`, `ProofObservation`, `AttackPathNode`, and `AttackPathCorrelation`.
- **Controlled Exploitability Prover (`backend/adaptive/workers/exploitability_prover.py`)**:
  - Read-Only & Marker Proof framework (benign mathematical markers `{{7*7}}=49`, canary tags, benign file reads).
  - Controlled Side-Effect Framework with pre-state capture, single-mutation budget, automatic rollback execution, and post-state verification.
  - Impact Correlation engine preventing artificial severity inflation.
  - Multi-layer Attack-Path Correlation engine tracing Asset -> Application -> Endpoint -> Auth Context -> Weakness -> Proof -> Impact.
- **High-Assurance Policy Profile & Planner Integration (`backend/adaptive/planner.py`)**:
  - `CONTROLLED_EXPLOITABILITY` profile in `PolicyGate` enforcing authorized targets, strict budgets, and rollback requirements.
  - Deterministic candidate generation for `EXPLOITABILITY_SUSPECTED` and `ATTACK_PATH_EXPLOITABLE` hypotheses.
- **Multi-Run Lifecycle Verification (`tests/test_exploitability_loop_integration.py`)**:
  - Run A (initial proof) -> Run B (saturation with 0 redundant executions) -> Run C (targeted retest on material delta).
- **Pure DOM UI & Playwright Chromium E2E (`frontend/adaptive.js`, `e2e/browser.test.mjs`)**:
  - Dedicated `#adaptive-exploitability-section` with Exploitability Verdict table, impact classification, and Rollback Governance notes.
  - Dedicated Playwright E2E browser smoke assertions.

## [1.6.0] — 2026-11-07

### BreachSignal v1.6.0 — Business Logic Intelligence & Validation v1
- **Business Logic Contracts & Taxonomy (`backend/adaptive/business_logic_contracts.py`)**:
  - `BusinessRuleType` (SEQUENCE, PREREQUISITE, ROLE, STATE, LIMIT, SINGLE_USE, IDEMPOTENCY, APPROVAL, VALUE_BOUNDARY, OBJECT_DEPENDENCY).
  - `InvariantStatus` (OBSERVED, DECLARED, INFERRED, UNVERIFIED) and `BusinessLogicVerdict` (CONFIRMED_VIOLATION, ENFORCED, INCONCLUSIVE, ERROR).
  - First-class contracts: `BusinessObject`, `BusinessOperation`, `WorkflowInvariant`, `BusinessLogicHypothesis`, `BusinessLogicObservation`, `BusinessLogicEvidence`.
- **Workflow Invariant Extractor (`backend/adaptive/invariant_extractor.py`)**:
  - Automatic extraction of candidate invariants from mapped workflows, transitions, input surfaces, and explicit declarations.
- **Sequence & Prerequisite Bounded Validator (`backend/adaptive/workers/sequence_prereq_validator.py`)**:
  - Validates sequence ordering and mandatory prior steps via forced skip probing.
  - Stop-on-first-proof guarantee and negative control verification.
- **Replay, Single-Use & Idempotency Validator (`backend/adaptive/workers/replay_idempotency_validator.py`)**:
  - Duplicate submission testing for coupons, vouchers, tokens, and non-idempotent operations.
- **Limit, Value & Quantity Boundary Validator (`backend/adaptive/workers/limit_boundary_validator.py`)**:
  - Verifies numeric bounds, negative quantities, zero quantities, and excessive parameter values.
- **Role, State & Approval-Chain Validator (`backend/adaptive/workers/approval_state_validator.py`)**:
  - Separation of duties / dual-control validation preventing self-approval and state tampering on finalized entities.
- **Planner & Policy Gate Integration (`backend/adaptive/planner.py`, `backend/adaptive/contracts.py`)**:
  - Added `BUSINESS_LOGIC_VALIDATION` policy profile and registered all 4 business logic collectors.
  - 9 deterministic action rules with saturation suppression.
- **Multi-Run Lifecycle Verification (`tests/test_business_logic_loop_integration.py`)**:
  - Run A (initial) -> Run B (saturation with 0 redundant executions) -> Run C (targeted retest on material delta).
- **Frontend Business Logic UX & Playwright Chromium E2E (`frontend/adaptive.js`, `e2e/browser.test.mjs`)**:
  - Dedicated `#adaptive-business-logic-section` in Pure DOM with Exploitability Verdicts and Dual-Control Governance.
  - Dedicated Chromium Playwright assertions for business logic UI.

## [1.5.0] — 2026-11-07

### BreachSignal v1.5.0 — DAST & Injection Validation v1
- **DAST Contracts & Payload Safety Model (`backend/adaptive/dast_contracts.py`)**:
  - Typed enums: `InjectionFamily` (SQLI, XSS, SSTI, SSRF, LFI_RFI, COMMAND_INJECTION, API_SCHEMA, GRAPHQL), `InputLocation`, `PayloadSafetyClass`, `ExploitabilityVerdict`, `DastObservationType`.
  - Strict payload safety classes (`OBSERVATIONAL`, `NON_MUTATING`, `LOW_IMPACT_PROBE`, `CONTROLLED_SIDE_EFFECT`, `HIGH_RISK`, `DESTRUCTIVE`, `UNKNOWN`).
  - First-class contracts: `PayloadCandidate`, `ValidationRequest`, `ValidationObservation`, `InjectionEvidence`.
  - Negative control definitions and stop-on-first-proof guarantees.
- **Targeted Input Surface Model (`backend/adaptive/input_surface.py`)**:
  - `InputSurface`, `InputParameter`, `InputProvenance`, `InputConstraint`, `InputType`, `InputEncoding`.
  - Evidence-backed typed parameter prioritization via `calculate_applicability(family)` scoring.
- **Bounded SQL Injection Validator (`backend/adaptive/workers/sqli_validator.py`)**:
  - Non-destructive error signals across SQLite, PostgreSQL, MySQL, MSSQL, Oracle.
  - Controlled boolean differential verification with strict request budgets (max 4 per input).
- **Targeted XSS Validator (`backend/adaptive/workers/xss_validator.py`)**:
  - Context-aware validation (HTML body, attributes, JavaScript) distinguishing mere reflection from exploitable context (`Reflection != Vulnerability`).
  - Safe non-malicious delimiter breakout probes and negative control HTML entity verification.
- **SSTI, SSRF, and LFI/RFI Bounded Validators (`backend/adaptive/workers/ssti_ssrf_lfi_validators.py`)**:
  - SSTI: harmless mathematical evaluation probes (`{{7*7}} -> 49`) distinguishing literal reflection from template execution.
  - SSRF: bounded controlled local loopback and callback verification without attacking cloud metadata.
  - LFI/RFI: harmless path traversal verification against seeded fixture files without OS file leaks.
- **Command Injection, API & GraphQL Validators (`backend/adaptive/workers/command_api_validators.py`)**:
  - Command Injection: harmless deterministic token echo markers, strictly non-destructive.
  - API Schema Validation: type/bound/enum constraint enforcement verification.
  - GraphQL Validator: bounded argument and query validation when GraphQL is positively identified.
- **Planner & Policy Gate Integration (`backend/adaptive/planner.py`, `backend/adaptive/contracts.py`)**:
  - New policy profile `DAST_INJECTION_VALIDATION` with `DAST_COLLECTORS` allowlist.
  - Planner actions: `VALIDATE_SQL_INJECTION`, `VALIDATE_XSS`, `VALIDATE_SSTI`, `VALIDATE_SSRF`, `VALIDATE_FILE_INCLUSION`, `VALIDATE_COMMAND_INJECTION`, `VALIDATE_API_INPUT`, `VALIDATE_GRAPHQL_INPUT`, `RETEST_INJECTION_FINDING`.
  - Injected hypothesis types in `backend/adaptive/contracts.py`.
- **Collector Registry & Normalizer Integration (`backend/collectors/registry.py`, `backend/adaptive/normalizer.py`, `backend/adaptive/run_service.py`)**:
  - Registered all DAST collectors in `ADAPTIVE_SAFE_COLLECTORS`.
  - Added `_normalize_dast_validation` in `ObservationNormalizer`.
  - Supported `DAST_INJECTION_VALIDATION` in `AdaptiveRunService`.
- **Multi-Run Lifecycle Verification (`tests/test_dast_loop_integration.py`)**:
  - Run A (initial validation) -> Run B (saturation with zero redundant executions) -> Run C (targeted retest on material delta).
- **Frontend DAST Intelligence UX & Playwright E2E (`frontend/adaptive.js`, `e2e/seed_adaptive_fixture.py`, `e2e/browser.test.mjs`)**:
  - `#adaptive-dast-intelligence-section` with Exploitability Verdicts table and Payload Safety Governance notes.
  - Pure DOM implementation, zero innerHTML, zero raw secrets, RTL-safe.
  - Dedicated Chromium E2E assertions for DAST intelligence rendering.

## [1.4.0] — 2026-11-07

### BreachSignal v1.4.0 — Authenticated Application Understanding & Workflow Validation v1
- **Authenticated Navigation & Session Contracts (`backend/adaptive/auth_nav.py`)**:
  - `AuthenticatedNavigationContext` wrapping `AuthContext` with same-origin scope enforcement, secret redaction, and bounded redirect validation.
  - `RequestClass` enum (`READ_ONLY`, `SAFE_NAVIGATION`, `STATE_OBSERVATION`, `MUTATION_CAPABLE`, `DESTRUCTIVE`, `UNKNOWN`).
  - `SessionState` enum (`ACTIVE`, `EXPIRED`, `REVOKED`, `INVALID`, `UNAUTHENTICATED`).
  - `SessionBoundary`, `NavigationRequest`, `NavigationResult`, `AuthenticatedPageState`, `NavigationEvidence`.
- **Authenticated Application Mapper (`backend/adaptive/workers/auth_app_mapper.py`)**:
  - Bounded authenticated crawling (max pages 20, max depth 2) extracting authenticated routes, role elements, session-bound resources, and forms.
  - Strict Mutation Guard: forms classified as `MUTATION_CAPABLE` with `policy_requirement="ACTION_REQUIRES_POLICY"` (never auto-submitted).
- **Workflow & State-Transition Model (`backend/adaptive/workflow.py`)**:
  - First-class workflow contracts: `ApplicationState`, `WorkflowNode`, `WorkflowTransition`, `TransitionTrigger`, `TransitionExpectation`, `TransitionObservation`, `Workflow`.
  - Native SQLite Schema v8 persistence and serialization.
- **Evidence Graph & Hypothesis Integration (`backend/adaptive/auth_app_evidence.py`, `backend/adaptive/contracts.py`, `backend/adaptive/hypotheses.py`)**:
  - Added hypothesis types: `ROLE_VISIBILITY_REQUIRES_VALIDATION`, `SESSION_BOUNDARY_REQUIRES_VALIDATION`, `WORKFLOW_TRANSITION_REQUIRES_VALIDATION`, `CSRF_BOUNDARY_REQUIRES_VALIDATION`, `STATE_DEPENDENT_AUTHORIZATION_REQUIRES_VALIDATION`, `AUTHENTICATED_SURFACE_CHANGED`.
  - Typed observations and builders: `build_authenticated_route_observation`, `build_workflow_state_observation`, `build_workflow_transition_observation`, `build_mutation_action_observation`, `build_session_boundary_observation`, `build_csrf_control_observation`, `build_authenticated_differential_observation`.
- **Planner & Policy Gate Integration (`backend/adaptive/planner.py`)**:
  - Registered workers: `AuthenticatedApplicationMapper`, `AuthenticatedDifferentialValidator`, `BoundaryValidator`.
  - Added rule candidates: `MAP_AUTHENTICATED_SURFACE`, `COMPARE_ROLE_VISIBILITY`, `VALIDATE_SESSION_BOUNDARY`, `VALIDATE_STATE_TRANSITION`, `VALIDATE_CSRF_BOUNDARY`, `RETEST_AUTHENTICATED_DELTA`.
  - Extended Policy Gate with profile `AUTHENTICATED_APP_VALIDATION` and mutation guard.
- **Role-Aware Authenticated Differential Validator (`backend/adaptive/workers/auth_diff_validator.py`)**:
  - Comparative probing between authorized personas across privileged/standard routes.
  - Stop-on-first-proof guarantee; differential verdict generation (`DifferentialVerdict`).
- **Session, CSRF & Workflow Boundary Validator (`backend/adaptive/workers/boundary_validator.py`)**:
  - Post-logout / expiry invalidation verification without relying solely on UI disappearance.
  - Anti-CSRF defense assessment (token presence + SameSite cookie classification).
  - Workflow transition verification enforcing expected `ALLOW` vs `DENY`.
- **Multi-Run Lifecycle & Targeted Retest (`backend/adaptive/run_service.py`, `tests/test_auth_app_loop_integration.py`)**:
  - Run A (initial authenticated discovery) -> Run B (authoritative saturation with 0 redundant executions) -> Run C (targeted retest on material delta).
- **Frontend Authenticated Application Intelligence UX (`frontend/adaptive.js`, `e2e/browser.test.mjs`)**:
  - Pure DOM interactive panel (`#adaptive-auth-app-intelligence-section`): Authenticated Surface, Mapped Forms with Mutation Guard, Workflow States & Transitions, Role Differentials.
  - Dedicated Browser Chromium E2E acceptance assertions passing.

## [1.3.0] — 2026-11-07

### BreachSignal v1.3.0 — API & Authorization Validation v1
- **Authenticated Execution Contexts (`backend/adaptive/auth_context.py`)**:
  - Implemented multi-persona context model (`PersonaRole`: ADMIN, OPERATOR, ANALYST, AUDITOR, STANDARD_USER, RESTRICTED_USER, SERVICE_ACCOUNT, ANONYMOUS, CUSTOM).
  - Strict credential secrecy invariant: secret values are wrapped in hashed references (`AuthCredentialReference`) and SHA-256 fingerprints; raw secrets are strictly redacted and never persisted into Evidence Graph or logs.
  - Domain isolation: contexts reject injection of headers/cookies into off-domain targets.
  - Normalized observation `AUTH_CONTEXT_OBSERVED` and entity `AUTH_CONTEXT`.
- **Authorization Matrix & Object Identity (`backend/adaptive/auth_matrix.py`)**:
  - Trivalent expectation model: `ALLOW`, `DENY`, and `CONDITIONAL` permissions tracked per `(role, resource_type, action)`.
  - Structured `ObjectIdentity` pairs object IDs with domain and owning context.
  - Integration with SQLite Schema v8: persistent storage in `observations.value_json` and `entities.attributes_json` without schema DDL migration.
- **Authorization Hypotheses & Evidence Graph Integration (`backend/adaptive/auth_evidence.py`, `backend/adaptive/hypotheses.py`)**:
  - Added specialized hypothesis types: `BOLA_CANDIDATE`, `BFLA_CANDIDATE`, `TOKEN_HYGIENE_DEFECT`, `GRAPHQL_INTROSPECTION_EXPOSED`.
  - Added observation normalizations: `BOLA_VALIDATION_RESULT`, `BFLA_VALIDATION_RESULT`, `TOKEN_HYGIENE_OBSERVATION`, `GRAPHQL_INTROSPECTION_RESULT`.
- **Adaptive Planner & PolicyGate Profile (`backend/adaptive/planner.py`)**:
  - Extended Policy Gate with profile `AUTHORIZED_VALIDATION`.
  - Added strict mutation guard: blocks write/destructive methods (POST, PUT, PATCH, DELETE) unless explicitly authorized and bounded.
  - Added planner rules: `VALIDATE_BOLA`, `VALIDATE_BFLA`, `OBSERVE_TOKEN_HYGIENE`.
  - Novelty scoring and repetition penalties prevent redundant validation executions.
- **Bounded Authorization Workers**:
  - **`BolaValidator` (`backend/adaptive/workers/bola_validator.py`)**:
    - Executes cross-context object ID substitution (e.g. User A accessing User B's resources, Anonymous accessing private objects).
    - Strict bounded execution: maximum 5 probes per endpoint, bounded timeout, and stop-on-first-proof guarantee.
  - **`BflaValidator` (`backend/adaptive/workers/bfla_validator.py`)**:
    - Probes administrative/privileged functions from unprivileged personas.
    - Default safe mode: strictly read-only execution; mutation methods rejected.
  - **`TokenObserver` (`backend/adaptive/workers/token_observer.py`)**:
    - Inspects JWT structures, expiration timeframes, weak algorithms (`none`, symmetric HMAC on asymmetric claims).
    - Checks cookie security flags (`HttpOnly`, `Secure`, `SameSite`).
    - Performs bounded GraphQL introspection tests (`__schema` / `__type`) on detected GraphQL endpoints.
- **Adaptive Multi-Iteration Convergence & Retest Semantics (`backend/adaptive/run_service.py`)**:
  - End-to-end multi-run convergence (Run A topology discovery -> Run B authorization validation -> Run C full saturation with 0 redundant executions).
  - Material delta reactivation triggers retests only on changed endpoints or refreshed credentials.
- **Frontend Authorization Intelligence UX (`frontend/adaptive.js`, `frontend/index.html`)**:
  - Dedicated "Authorization Intelligence" section in the Adaptive tab.
  - Interactive persona selector, matrix inspector, and findings timeline.
  - Security invariant: 100% pure DOM node creation, zero `innerHTML`, and absolute prohibition of false "SAFE" claims.
- **Quality & Verification Gates**:
  - 279 / 279 tests passing (100% pass rate).
  - 87% overall test coverage across backend code.
  - 0 Ruff linter issues, 0 MyPy static typing errors, 0 Bandit SAST vulnerabilities, 0 pip-audit CVEs.
  - Chromium E2E browser tests passing with 0 console errors.
- **Application Mapping Subsystem (`ApplicationMapper`)**:
  - Implemented passive, bounded HTML/JS crawler (`backend/adaptive/workers/app_mapper.py`) with strict limits (`max_pages=20`, `max_depth=2`, `timeout=15s`, `concurrency=4`).
  - Extracted comprehensive web topology: pages, endpoints, forms, scripts, OpenAPI documents, and auth surfaces.
  - Safe HTML/JS parser with SSRF boundary guards (`allowed_host` restriction, loopback/private IP blocking).
- **Safe Validation Workers**:
  - **`SecurityPostureValidator`**: Context-aware non-destructive HTTP/TLS checks (HSTS header missing/weak, plaintext downgrade, CSP missing/unsafe, clickjacking defense, MIME sniffing, referrer policy, cookie Secure/HttpOnly flags, CORS credentials wildcard, debug HTTP methods TRACE/TRACK, status page disclosure).
  - **`ApiContractValidator`**: OpenAPI 3.x and Swagger 2.0 schema parser (JSON/YAML), operation extraction, path-template correlation (`/users/{id}` vs observed `/users/42`), shadow/undocumented API detection (`UNDOCUMENTED_API_ENDPOINT` with INFO hypothesis semantics), deprecated operations exposed, weak authentication schemes, and external `$ref` blocking (`SCHEMA_EXTERNAL_REF_BLOCKED`). Declared `PyYAML` runtime dependency in `requirements.txt` and `pyproject.toml`.
  - Strictly read-only probing (GET/HEAD/OPTIONS only; mutation methods POST/PUT/PATCH/DELETE strictly blocked).
- **Evidence Graph & Adaptive Intelligence Integration**:
  - Extended SQLite Schema v8 graph models with `APPLICATION`, `PAGE`, `ENDPOINT`, `FORM`, `SCRIPT`, `AUTH_SURFACE`, `OPENAPI_DOCUMENT`, and `API_ENDPOINT` entity types.
  - Normalized observations: `APPLICATION_TOPOLOGY`, `SECURITY_POSTURE_ASSESSMENT`, `POSTURE_FINDING`, `API_CONTRACT_ASSESSMENT`, `API_CONTRACT_FINDING`, `UNDOCUMENTED_API_ENDPOINT`.
  - Added hypothesis rules (`APPLICATION_SURFACE_UNKNOWN`, `APPLICATION_MAPPING_STALE`, `UNDOCUMENTED_API_SURFACE_REQUIRES_REVIEW`, `API_CONTRACT_UNVERIFIED`).
  - Added planner rules (`MAP_APPLICATION`, `VALIDATE_POSTURE`, `VALIDATE_API_CONTRACT`) governed by `LOCAL_SAFE` Policy Gate.
  - Saturated/idempotent cross-run optimization: zero redundant executions on unchanged state.
  - Material delta reactivation: targeted re-execution upon new API routes or topology changes.
- **Frontend Application Intelligence UX**:
  - Dedicated UI panel in Adaptive tab (`APP_INTELLIGENCE`) with 4 sub-sections:
    1. Mapping Summary (metric cards for pages, endpoints, APIs, forms, scripts, OpenAPI docs, auth surfaces, and completeness badge).
    2. Material Changes (categorized delta cards for new/removed endpoints, forms, APIs, scripts, auth surfaces).
    3. Authorized Worker Activity (structured audit table with selection rationale, Policy Gate result, execution status, findings count, duration).
    4. Validation Results (status badges: PASS, OBSERVED, CONFIRMED_ABSENT, NOT_APPLICABLE, QUERY_FAILED, BLOCKED, SKIPPED).
  - Strict security guarantee: zero unsafe `innerHTML` (pure DOM APIs), and absolute prohibition of misleading claims ("SAFE", "SECURE", "NO VULNERABILITIES").
- **Verification & Quality Gates**:
  - 226 comprehensive tests with 100% pass rate.
  - 86% overall code coverage across `backend/`.
  - Zero warnings or errors on Ruff, MyPy, and Bandit SAST.

## [1.1.1] — 2026-11-05

### BreachSignal v1.1.1 — HIBP Evidence Integrity & Adaptive Integration
- **Evidence Integrity in HIBP**:
  - Fixed domain search and breaches query semantics to strictly distinguish between `NO_RESULTS`, `UNVERIFIED`, `FORBIDDEN`, `RATE_LIMITED`, `QUERY_FAILED`, `SERVICE_UNAVAILABLE`, and `SUCCESS`.
  - Enforced the invariant: `QUERY_FAILED != NO_BREACHES`, `403 != CLEAN`, `429 != CLEAN`, `5xx != CLEAN`.
  - Authoritative clean results ("no breaches found") are only reported when verified absence is confirmed.
  - Persisted structured status details (`breaches_status`, `breaches_authoritative`, `domain_search_status`, `domain_search_authoritative`) in collector details.
- **Decoupled HIBP from Stealer Log**:
  - Added dedicated `hibp_enabled: bool = True` capability on `ScanRequest`, freeing HIBP from sole dependency on `deep_scan_stealers`.
- **Adaptive Intelligence Governance**:
  - Registered `Have I Been Pwned (live)` in `ADAPTIVE_SAFE_COLLECTORS` as a governed `LOCAL_SAFE` collector.
  - Added `BREACH_INTELLIGENCE` candidate rule in `RuleRegistry` with novelty scoring and repetition penalties to eliminate redundant repetitive executions during adaptive iterations.
  - Enforced Policy Gate allowlist checks.
- **MITRE ATT&CK Precision**:
  - Restored evidence-based semantics: Email exposure mapped to `T1589.002` (Gather Victim Identity Information: Email Addresses), reserving `T1589.001` (Credentials) strictly for cases with verifiable password/hash data classes. Replaced inappropriate `T1552.001`.
- **STIX 2.1 Semantics**:
  - Updated indicator types: Email-only findings export as `compromised` with labels `["email-exposure", "data-breach"]`, avoiding false claims of compromised credentials.
- **Quality & Coverage**:
  - Removed `hibp.py` from coverage omission; achieved 98% direct unit test coverage on HIBP collector.
  - Expanded behavioral test suites with 14 deterministic tests covering all error codes, MITRE mappings, planner candidate selection, repetition skipping, and policy gate blocks.

## [1.1.0] — 2026-11-05

### Added
- **Have I Been Pwned (HIBP) API v3 Integration**:
  - Live collector [`backend/collectors/hibp.py`](backend/collectors/hibp.py) supporting public domain breaches (`/api/v3/breaches?domain={domain}`) and corporate account breaches via Domain Search (`/api/v3/breacheddomain/{domain}`).
  - Added `ThreatSource.DATA_BREACH` ("Data Breach (Have I Been Pwned)") to models and risk engine with source weight `0.90`.
  - Added STIX 2.1 mapping to `compromised-credentials` indicator types.
  - Added sensitive header stripping for `hibp-api-key` in `safe_request` outbound security primitives.
  - Added source filter `Data Breach (HIBP)` to Arabic web UI.
  - Added 6 behavioral unit tests covering unconfigured key skipping, rate limits, invalid keys, domain breaches, and corporate alias detection. All 125 tests passing.

## [1.0.1] — 2026-11-05

### Adaptive Intelligence v1

- Added SQLite schema v8 adaptive state: runs, entities, relationships,
  observations, evidence links, hypotheses, policies, planner candidates,
  decisions and traces.
- Added deterministic normalization, material delta, evidence-backed hypothesis
  lifecycle, rule-based scoring and the default `LOCAL_SAFE` policy gate.
- Added a bounded adaptive run loop over the existing safe collectors with
  iteration/execution/retry/time limits, cancellation, duplicate suppression
  and saturation.
- Added authenticated read-only Adaptive Intelligence APIs and an explainable
  browser workspace for changes, evidence, hypotheses, decisions and stop reason.
- Hardened release boundaries with adaptive backup/restore verification,
  transactional rollback coverage, bounded metric labels, planner-trace
  secret isolation, mobile/XSS checks and existing-tab browser regression tests.
- Adaptive Intelligence v1 remains deterministic and does not add an LLM,
  offensive scanner family, multi-tenant runtime, broker, or external execution
  beyond the existing explicitly configured collectors.

### Release closure and hardening

- Repaired GitHub Actions SHA pins and validated the release workflow on `main`.
- Replaced unavailable private-repository CodeQL with portable `Bandit` SAST.
- Made `pip-audit` blocking and upgraded FastAPI to `0.162.0`, removing the
  vulnerable legacy Starlette dependency chain.
- CI validates Python 3.11/3.12/3.13, SBOM, Bandit, dependency audit,
  Chromium E2E and hardened container build.
- Added runtime hardening tests for authentication, CSRF, durable scan jobs,
  crash recovery, sessions, login throttling, SQLite integrity and
  backup/verify/restore. The suite now contains 75 tests with an 80% coverage gate.
- Fixed SQLite write-context single-yield semantics and WAL checkpoint locking
  during online backup.
- Removed the unused multi-tenant runtime module. API-key creation no longer
  accepts caller-selected `tenant_id`, and the obsolete tenant inventory
  endpoint was removed.
- Aligned runtime/package version and current documentation with the
  Single-Instance / Single-Company / Single-Admin contract.

## [0.1.0] — 2026-11-04

### Real collectors (live by default)

- Added `backend/collectors/dns_hygiene.py` (layer 1): live DNS-over-HTTPS
  queries for MX, SPF, DMARC and CAA records via Cloudflare's public resolver.
  Produces informational hygiene findings marked `data_origin=LIVE`; no API key
  required.
- Added `backend/collectors/urlscan.py` (layer 3): optional live urlscan.io
  passive scan. Requires `URLSCAN_API_KEY`; reported as `skipped` when unset so
  no results are fabricated.
- `backend/collectors/registry.py` now runs live collectors by default. Demo
  collectors run only when `demo_mode=true` AND `include_simulated=true`;
  otherwise the layer is reported as skipped.
- Surface OSINT / DNS hygiene details are keyed per collector so adding a new
  layer-1 collector never overwrites the surface probe payload.

### Honesty and data origin

- `include_simulated` defaults to `false`; simulated rows are excluded from the
  real aggregate risk score and are never treated as evidence.
- `DataOrigin.MANUAL` added for manual stealer/IAB imports; the stealer ingest
  parser marks records `MANUAL`.
- Normalized version line to `0.1.0`.
- `example.com`, `keeperxtech.site` and subdomains are the authorized test
  targets; real third-party organizations are never scanned.

### Security and reliability

- Atomic scan persistence: asset upsert, threat/stealer/IAB inserts and stats
  recomputation now commit or roll back in a single SQLite transaction
  (`Database.persist_scan_atomic`).
- Webhook deliveries accept only HTTP 2xx as success; failures go to the DLQ.
- Webhook signatures bind `timestamp.nonce.body`; the receiver requires
  `X-BreachSignal-Timestamp` and `X-BreachSignal-Nonce` and rejects replay.
- DLQ/audit detail access is gated by role; signature headers are redacted in
  DLQ storage.
- Bootstrap key is one-time/revocable; it is never forced to `admin` on every
  boot. API keys support `expires_in_days` and rotation.
- Target ownership verification via DNS TXT (`_breachsignal.<domain>`), with an
  explicit `ALLOW_UNVERIFIED_TARGETS` override.
- Redirect credential stripping and CSP restricted to self-hosted fonts and
  docs (external Google Fonts removed from the frontend).

### Frontend and tests

- Removed external Google Fonts from `frontend/index.html`; system/self-hosted
  font stack used instead.
- Full standard-library suite: 51 tests passing (Python 3.11/3.12 on CI, 3.15
  locally). Tests updated for `include_simulated` opt-in, timestamp/nonce
  webhook signatures, role restrictions, `MANUAL` origin, target verification,
  bootstrap revocation, migrations, audit chain, exact domain matching and TAXII.

## [0.0.1] — 2026-11-02

### Security and authorization

- Added multiple API keys stored as SHA-256 hashes, with plaintext returned only
  at creation time.
- Added `admin`, `analyst` and `viewer` roles with route-level enforcement.
- Added database-per-tenant isolation through `backend/tenancy.py`; the tenant
  is resolved from the authenticated key, never from request input.
- Added `/api/me`, `/api/admin/keys`, `/api/admin/tenants` and key revocation.
- Moved rate limiting to a SQLite-backed counter shared by processes on one
  node, with a per-process fallback.
- Added a bounded body drain before `413` responses to avoid TCP resets from
  ordinary clients.

### Audit and remediation

- Added optional external audit anchoring with HMAC-SHA256 signing, receipt
  storage in `audit_anchors`, and DLQ fallback.
- Added a generic SOAR remediation webhook with `action`, `target_url` and
  `dry_run`; delivery is SSRF/allowlist controlled, optionally signed, and the
  finding is marked remediated only after success.
- Kept record-only remediation as the default and retained explicit
  `external_action_executed` reporting.
- Added audit entries for remediation success/failure and key lifecycle events.

### Events and TAXII

- Replaced the in-process SSE bus with a tenant-scoped SQLite event log shared
  across same-node processes and restarts.
- Expanded TAXII under `/taxii2/api1/`: discovery, API root, collection
  metadata, objects, single object, versions, manifest, pagination and match
  filters. Legacy aliases remain.

### Frontend and tests

- Added an identity/role/tenant badge populated from `/api/me`.
- Added a Playwright/Chromium smoke test for login, identity, SSE and asset
  creation, plus a CI job.
- Expanded the standard-library suite to 51 tests covering RBAC, tenant
  isolation, audit anchors, remediation webhook and TAXII filters.
- Added `e2e/node_modules` and test artefacts to `.gitignore`/`.dockerignore`.

### Documentation

- Updated README, SECURITY, ARCHITECTURE, API, OPERATIONS, REMEDIATION_MAP and
  `.env.example` for RBAC, tenants, shared rate limits/SSE, audit anchoring,
  remediation webhook, TAXII paths and browser tests.
- Added `docs/SCALE_AND_TRUST.md` to document HA, WORM, real-feed and
  vendor-remediation decisions as external infrastructure rather than
  implemented features.

### Known limitations

- API-key RBAC only; no OIDC/SAML/MFA inside the application.
- SQLite remains single-node; no automatic failover.
- Audit anchoring is external notarisation, not WORM storage.
- No Tor/Telegram/stealer-market/IAB crawling.
- The generic webhook is not an EDR/IAM connector.
- The Docker image is built in CI but has not been run locally in this
  environment.
- The Playwright suite covers Chromium only.

## [3.0.0] — 2026-11-01

### Security

- Removed the hard-coded API key from the frontend and replaced it with a
  `sessionStorage` key prompt.
- Authentication now accepts only `X-API-Key` or `Authorization: Bearer`;
  query-string keys are ignored.
- Added constant-time API-key and webhook-signature comparison.
- Added explicit CORS origins; wildcard origins are rejected with API-key auth.
- Added strict CSP, anti-framing, `nosniff`, referrer, permissions, COOP/CORP,
  and production HSTS headers.
- Added SSRF protection with public-IP validation, IP pinning, TLS SNI
  preservation, redirect revalidation, and scheme restrictions.
- Added request body limits and per-IP rate limiting with `Retry-After`.
- Added webhook HTTPS enforcement, host allowlist, no-redirect delivery, and
  HMAC-SHA256 verification.
- The webhook receiver now rejects non-object JSON payloads with `400` instead
  of failing with a server error.
- Hardened the Docker image: non-root UID/GID `10001`, read-only root
  filesystem, `cap_drop: ALL`, `no-new-privileges`, localhost-only port binding.

### Data integrity

- Replaced ad-hoc SQLite access with WAL, `BEGIN IMMEDIATE`, busy timeout,
  retries, and additive migrations.
- Added stable asset IDs, unique domain constraints, and upserts that preserve
  analyst overrides.
- Added a JSONL SHA-256 audit hash chain and `/api/audit/verify`.
- Added pagination to threats, stealers, IAB, assets, DLQ, and audit lists.
- Added a dead-letter queue for failed webhook deliveries.
- Added `/api/health/ready` for SQLite readiness and a `/health` alias for
  load balancers and preview proxies.
- Re-scanning an existing asset now preserves its criticality unless the caller
  explicitly sends a new value.

### Honesty and collectors

- Reclassified demo collectors as `SIMULATED`; every title is prefixed
  `[DEMO]`; simulated rows are disabled automatically in production.
- Removed the Celery/Redis/Elasticsearch/Tor/Telegram stack from the default
  deployment and configuration.
- Removed unused legacy collectors and dependencies.
- Added live Surface OSINT (DNS/TLS/HTTP), Certificate Transparency (crt.sh),
  and optional GitHub code search.
- Added manual stealer-log ingestion with password masking and deduplication.
- Replaced real-company seed data with fictional `.example` / `.test` assets.
- Added a demo target allowlist and HTTP 403 before outbound requests.
- Removed pre-baked risk scores; all scores come from the risk engine.
- Added deterministic STIX 2.1 UUIDv5 exports and a read-only TAXII subset.

### Frontend

- Rewrote `index.html`, `app.js`, and the new component styles.
- Removed inline `onclick` handlers and unsafe `innerHTML` injection.
- Added escaped rendering, event delegation, API-key modal, 401 handling, SSE
  status, scan layer reporting, pagination, STIX/webhook/asset actions, and
  honest demo/data-quality labels.
- Added responsive sidebar, accessible labels, focus handling, and
  `prefers-reduced-motion` support.
- Removed real-company names and hard-coded keys.

### Operations and documentation

- Replaced the requirements with only `fastapi`, `uvicorn`, and `pydantic`.
- Added `.env.example`, `.gitignore`, `.dockerignore`, `pyproject.toml`, CI, and
  a hardened Docker Compose file.
- Added README, SECURITY, ARCHITECTURE, API, OPERATIONS, REMEDIATION_MAP,
  CHANGELOG, and MIT LICENSE.
- Archived the legacy database and plain-text audit log under `legacy/`.

### Tests

- Added 41 standard-library `unittest` tests with an in-process uvicorn server.
- Tests cover auth, headers, CORS, demo policy, scans, asset-criticality
  preservation, overrides, audit tampering, STIX, TAXII, NLP, risk scoring,
  stealer masking, rate limits, body limits, webhook HMAC/JSON validation/DLQ,
  config guards, frontend hygiene, and seed policy.
- No test contacts a real organisation; scans use reserved domains and disable
  live network collectors.

### Known limitations

- Single API key, no RBAC or tenant isolation.
- In-memory rate limiter and SSE bus per process.
- SQLite single-node; no HA.
- Local audit chain without external WORM anchoring.
- No real Tor, Telegram, stealer-market, or IAB crawling.
- Remediation endpoints record state only; no EDR/IAM/SOAR enforcement.
- TAXII is a read-only subset, not full conformance.
- No automated browser E2E test.

