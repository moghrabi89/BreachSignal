/**
 * Browser E2E smoke test.
 *
 * The test starts the real server on an isolated port and a temporary SQLite
 * database, then exercises the UI with Chromium:
 *  - API key is stored in sessionStorage, never localStorage;
 *  - the identity/role badge is populated from /api/me;
 *  - SSE reaches the connected state;
 *  - a write action (asset creation) succeeds and is visible in the API.
 *
 * It uses only the reserved example.com domain and never scans a real
 * organisation. Run with:
 *   cd e2e && npm install && npm run install-browser && npm test
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { chromium } from "playwright";

const ROOT = resolve(import.meta.dirname, "..");
const PORT = 8765;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const API_KEY = "e2e-key-0123456789abcdef";
const VENV_PYTHON = process.platform === "win32"
  ? join(ROOT, ".venv", "Scripts", "python.exe")
  : join(ROOT, ".venv", "bin", "python");
const PYTHON = process.env.PYTHON || (existsSync(VENV_PYTHON) ? VENV_PYTHON : "python");

async function waitForHealth(timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${BASE_URL}/health`);
      if (response.ok) return;
    } catch {
      // Server is still starting.
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error("Server did not become healthy");
}

async function waitForExit(server, timeoutMs) {
  if (!server || server.exitCode !== null) return true;
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      server.off("exit", onExit);
      resolve(value);
    };
    const onExit = () => finish(true);
    const timer = setTimeout(() => finish(false), timeoutMs);
    server.once("exit", onExit);
  });
}

async function runFixture(dbPath, auditPath) {
  await new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(
      PYTHON,
      ["e2e/seed_adaptive_fixture.py", dbPath, auditPath],
      { cwd: ROOT, stdio: ["ignore", "pipe", "pipe"] }
    );
    let stderr = "";
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });
    child.on("error", rejectPromise);
    child.on("exit", (code) => {
      if (code === 0) resolvePromise();
      else rejectPromise(new Error("adaptive fixture failed: " + stderr));
    });
  });
}

async function stopServer(server) {
  if (!server || server.exitCode !== null) return;
  if (process.platform === "win32") {
    await new Promise((resolve) => {
      const killer = spawn("taskkill", ["/pid", String(server.pid), "/T", "/F"], {
        stdio: "ignore",
      });
      killer.on("exit", resolve);
      killer.on("error", resolve);
    });
    await waitForExit(server, 5_000);
    return;
  }

  server.kill("SIGTERM");
  if (await waitForExit(server, 5_000)) return;

  if (server.exitCode === null) {
    server.kill("SIGKILL");
    await waitForExit(server, 5_000);
  }
}

test("browser smoke: auth, identity, SSE and asset write", async (t) => {
  const temp = await mkdtemp(join(tmpdir(), "breachsignal-e2e-"));
  const dbPath = join(temp, "e2e.db");
  const auditPath = join(temp, "audit.jsonl");
  const server = spawn(PYTHON, ["run_server.py"], {
    cwd: ROOT,
    env: {
      ...process.env,
      HOST: "127.0.0.1",
      PORT: String(PORT),
      ENVIRONMENT: "development",
      DEMO_MODE: "true",
      SEED_DEMO_DATA: "false",
      REQUIRE_API_KEY: "true",
      BREACHSIGNAL_API_KEY: API_KEY,
      BREACHSIGNAL_DB_PATH: dbPath,
      AUDIT_LOG_PATH: auditPath,
      ALLOWED_HOSTS: "127.0.0.1,localhost",
      ALLOWED_ORIGINS: BASE_URL,
      RATE_LIMIT_PER_MINUTE: "1000",
      LOG_LEVEL: "CRITICAL",
    },
    stdio: "ignore",
  });

  let browser;
  t.after(async () => {
    if (browser) await browser.close();
    await stopServer(server);
    await rm(temp, { recursive: true, force: true });
  });

  await waitForHealth();
  browser = await chromium.launch();
  const context = await browser.newContext();
  const page = await context.newPage();
  const consoleIssues = [];
  page.on("console", (message) => {
    if (message.type() === "error" || message.type() === "warning") {
      consoleIssues.push(message.type() + ": " + message.text());
    }
  });
  page.on("pageerror", (error) => consoleIssues.push("pageerror: " + String(error)));

  await page.goto(BASE_URL, { waitUntil: "domcontentloaded" });
  await page.waitForSelector("#auth-modal:not([hidden])");
  await page.fill("#api-key-input", API_KEY);
  await page.click("#auth-form button[type=submit]");

  await page.waitForSelector("#identity-box:not([hidden])", { timeout: 15_000 });
  assert.match(await page.textContent("#identity-val"), /admin/);
  assert.match(await page.textContent("#identity-val"), /default/);

  const sessionKey = await page.evaluate(() =>
    window.sessionStorage.getItem("breachsignal_api_key")
  );
  const localKey = await page.evaluate(() =>
    window.localStorage.getItem("breachsignal_api_key")
  );
  assert.equal(sessionKey, API_KEY);
  assert.equal(localKey, null);

  await page.waitForFunction(
    () => document.querySelector("#feed-status-badge")?.textContent === "متصل",
    null,
    { timeout: 15_000 }
  );

  // --- Header & Sidebar Interactive Controls ---
  await page.click("#btn-audio-toggle");
  await page.waitForSelector(".toast.success", { timeout: 5_000 });

  await page.click("#btn-open-key");
  await page.waitForSelector("#auth-modal:not([hidden])", { timeout: 5_000 });
  await page.click('[data-action="close-key"]');
  await page.waitForSelector("#auth-modal", { state: "hidden", timeout: 5_000 });

  // --- Radar Controls ---
  await page.click('[data-target="tab-radar"]');
  await page.click("#btn-recalibrate-radar");
  await page.waitForSelector(".toast.success", { timeout: 5_000 });

  // --- Alerts Controls & Filters ---
  await page.click('[data-target="tab-alerts"]');
  await page.click("#btn-refresh-alerts");
  await page.selectOption("#filter-severity", "CRITICAL");
  await page.selectOption("#filter-severity", "ALL");
  await page.selectOption("#filter-source", "Certificate Transparency");
  await page.selectOption("#filter-source", "ALL");
  await page.selectOption("#filter-origin", "LIVE");
  await page.selectOption("#filter-origin", "ALL");
  await page.fill("#search-alerts", "test");
  await page.fill("#search-alerts", "");

  // --- Stealers Vault Controls ---
  await page.click('[data-target="tab-stealers"]');
  await page.click("#btn-force-all-revocation");

  // --- Integrations Controls ---
  await page.click('[data-target="tab-integrations"]');
  await page.waitForFunction(
    () => document.querySelectorAll("#provider-status-body tr").length > 5,
    null,
    { timeout: 10_000 }
  );
  assert.match(
    await page.textContent("#provider-architecture-panel"),
    /provider-v1/
  );
  assert.match(
    await page.textContent("#provider-architecture-panel"),
    /local-evidence/
  );
  await page.click('[data-action="test-webhook"][data-integration="SIEM"]');
  await page.waitForSelector(".toast.critical", { timeout: 5_000 });
  await page.click('[data-action="test-webhook"][data-integration="Slack"]');
  await page.waitForSelector(".toast.critical", { timeout: 5_000 });

  // --- CCI Phase 1 Source Registry: create -> UI readback -> reload readback ---
  await page.click('[data-target="tab-cci"]');
  await page.waitForSelector('#cci-workspace-state[data-state="ready"]', {
    timeout: 10_000,
  });
  assert.match(
    await page.textContent("#cci-section-overview"),
    /Source.*Evidence.*Mapping.*Benchmark.*Delta.*Candidate/s
  );
  assert.notEqual(await page.textContent("#cci-last-refresh"), "—");
  assert.equal(
    await page.locator("#cci-workspace-nav a").count(),
    9,
    "Phase 9 workspace navigation must expose the integrated CCI views"
  );
  await page.locator("#cci-nav-overview").focus();
  await page.keyboard.press("End");
  assert.equal(
    await page.evaluate(() => document.activeElement?.id),
    "cci-nav-roadmap",
    "End key must move keyboard focus to the last CCI workspace destination"
  );
  await page.keyboard.press("Enter");
  await page.waitForFunction(
    () => document.activeElement?.id === "cci-section-roadmap",
    null,
    { timeout: 5_000 }
  );
  await page.locator("#cci-nav-sources").click();
  await page.waitForSelector("#cci-source-form:not([hidden])", { timeout: 10_000 });
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-capability-body tr").length === 17,
    null,
    { timeout: 10_000 }
  );
  assert.equal(
    await page.locator("#cci-capability-body tr").count(),
    17,
    "CCI ontology must expose all 17 frozen OVP roots"
  );
  assert.match(
    await page.textContent("#cci-capability-body"),
    /Continuous Retest & Closure/
  );
  await page.fill("#cci-source-name", "E2E Public Reference");
  await page.fill("#cci-source-reference", "https://example.com/cci-e2e");
  await page.fill("#cci-provenance", "Deterministic browser Phase 1 fixture");
  page.once("dialog", async (dialog) => {
    await dialog.accept();
  });
  await page.click('#cci-source-form button[type="submit"]');
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-source-body tr").length === 1,
    null,
    { timeout: 10_000 }
  );
  assert.match(await page.textContent("#cci-source-body"), /E2E Public Reference/);
  assert.match(await page.textContent("#cci-source-body"), /UNKNOWN/);

  // --- CCI Phase 3 Evidence Inspector: safe import -> persisted readback ---
  await page.waitForSelector("#cci-evidence-form:not([hidden])", { timeout: 10_000 });
  await page.selectOption("#cci-evidence-source", {
    label: "E2E Public Reference · PUBLIC_PRIMARY",
  });
  await page.selectOption("#cci-evidence-capability", {
    label: "OVP-05 · Application Surface Mapping",
  });
  await page.selectOption("#cci-evidence-classification", "MARKETING_CLAIM");
  await page.fill("#cci-evidence-statement", "E2E marketing capability claim");
  await page.fill(
    "#cci-evidence-content",
    "api_key=e2e-phase3-secret public marketing statement"
  );
  page.once("dialog", async (dialog) => {
    await dialog.accept();
  });
  await page.click('#cci-evidence-form button[type="submit"]');
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-evidence-body tr").length === 1,
    null,
    { timeout: 10_000 }
  );
  const evidenceText = await page.textContent("#cci-evidence-body");
  assert.match(evidenceText, /MARKETING_CLAIM/);
  assert.match(evidenceText, /\[REDACTED\]/);
  assert.doesNotMatch(evidenceText, /e2e-phase3-secret/);

  await page.reload({ waitUntil: "domcontentloaded" });
  await page.waitForSelector("#identity-box:not([hidden])", { timeout: 15_000 });
  await page.click('[data-target="tab-cci"]');
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-capability-body tr").length === 17,
    null,
    { timeout: 10_000 }
  );
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-source-body tr").length === 1,
    null,
    { timeout: 10_000 }
  );
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-evidence-body tr").length === 1,
    null,
    { timeout: 10_000 }
  );
  assert.match(await page.textContent("#cci-source-body"), /E2E Public Reference/);
  const persistedEvidenceText = await page.textContent("#cci-evidence-body");
  assert.match(persistedEvidenceText, /MARKETING_CLAIM/);
  assert.doesNotMatch(persistedEvidenceText, /e2e-phase3-secret/);

  // --- CCI Phase 4 Capability Matrix: evidence-backed mapping -> UI -> reload ---
  const phase4 = await page.evaluate(async () => {
    const token = window.sessionStorage.getItem("breachsignal_api_key") || "";
    async function call(path, body) {
      const response = await fetch(path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": token,
        },
        body: JSON.stringify(body),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(JSON.stringify(payload));
      return payload;
    }

    const referenceCapability = await call("/api/cci/capabilities", {
      canonical_name: "E2E Reference App Mapping",
      version: "1.0",
      behavior_scope: "Deterministic E2E reference application mapping behavior.",
      parent_id: "OVP-05",
      ovp_class_id: "OVP-05",
      aliases: ["E2E Ref Mapping"],
      description: "Phase 4 browser fixture",
    });
    const referenceSource = await call("/api/cci/sources", {
      name: "E2E Authorized Reference",
      source_type: "AUTHORIZED_ENVIRONMENT",
      access_class: "AUTHORIZED_OBSERVED_ENV",
      canonical_reference: "urn:breachsignal:e2e:phase4-reference",
      provenance: "Authorized E2E Phase 4 reference fixture",
    });
    const breachsignalSource = await call("/api/cci/sources", {
      name: "E2E Authorized BreachSignal",
      source_type: "AUTHORIZED_ENVIRONMENT",
      access_class: "AUTHORIZED_OBSERVED_ENV",
      canonical_reference: "urn:breachsignal:e2e:phase4-breachsignal",
      provenance: "Authorized E2E Phase 4 BreachSignal fixture",
    });
    const observedAt = new Date().toISOString();
    const referenceEvidence = await call("/api/cci/evidence", {
      source_id: referenceSource.id,
      capability_id: referenceCapability.id,
      statement: "E2E reference behavior reproduced",
      classification: "REPRODUCED_BEHAVIOR",
      content: "reference behavior reproduced deterministically",
      content_format: "TEXT",
      extraction_method: "REPRODUCED_FIXTURE",
      effective_at: observedAt,
      contradicts_claim_ids: [],
      contradiction_rationale: "",
      sensitivity: "PUBLIC",
    });
    const breachsignalEvidence = await call("/api/cci/evidence", {
      source_id: breachsignalSource.id,
      capability_id: "OVP-05",
      statement: "E2E BreachSignal behavior reproduced",
      classification: "REPRODUCED_BEHAVIOR",
      content: "BreachSignal behavior reproduced deterministically",
      content_format: "TEXT",
      extraction_method: "REPRODUCED_FIXTURE",
      effective_at: observedAt,
      contradicts_claim_ids: [],
      contradiction_rationale: "",
      sensitivity: "PUBLIC",
    });
    const mapping = await call("/api/cci/mappings", {
      reference_capability_id: referenceCapability.id,
      breachsignal_capability_ids: ["OVP-05"],
      dimensions: [{
        dimension: "EXECUTION_MECHANISM",
        state: "EQUIVALENT",
        material: true,
        reference_evidence_ids: [referenceEvidence.evidence.id],
        breachsignal_evidence_ids: [breachsignalEvidence.evidence.id],
        contradicting_evidence_ids: [],
        explanation: "Deterministic E2E equivalent execution behavior.",
      }],
    });
    const score = await call("/api/cci/scores", {
      mapping_id: mapping.id,
    });

    const gapCapability = await call("/api/cci/capabilities", {
      canonical_name: "E2E Reference Roadmap Gap",
      version: "1.0",
      behavior_scope: "Deterministic Phase 8 roadmap gap behavior.",
      parent_id: "OVP-05",
      ovp_class_id: "OVP-05",
      aliases: ["E2E Roadmap Gap"],
      description: "Phase 8 browser fixture",
    });
    const gapSource = await call("/api/cci/sources", {
      name: "E2E Authorized Roadmap Gap",
      source_type: "AUTHORIZED_ENVIRONMENT",
      access_class: "AUTHORIZED_OBSERVED_ENV",
      canonical_reference: "urn:breachsignal:e2e:phase8-gap",
      provenance: "Authorized E2E Phase 8 roadmap fixture",
    });
    const gapEvidence = await call("/api/cci/evidence", {
      source_id: gapSource.id,
      capability_id: gapCapability.id,
      statement: "E2E roadmap gap behavior reproduced",
      classification: "REPRODUCED_BEHAVIOR",
      content: "reference capability exceeds the bounded BreachSignal fixture",
      content_format: "TEXT",
      extraction_method: "REPRODUCED_FIXTURE",
      effective_at: observedAt,
      contradicts_claim_ids: [],
      contradiction_rationale: "",
      sensitivity: "PUBLIC",
    });
    const gapMapping = await call("/api/cci/mappings", {
      reference_capability_id: gapCapability.id,
      breachsignal_capability_ids: ["OVP-05"],
      dimensions: [{
        dimension: "SAFETY_GOVERNANCE",
        state: "ABSENT_VERIFIED",
        material: true,
        reference_evidence_ids: [gapEvidence.evidence.id],
        breachsignal_evidence_ids: [breachsignalEvidence.evidence.id],
        contradicting_evidence_ids: [],
        explanation: "Authorized reproduced fixture verifies a material roadmap gap.",
      }],
    });
    const gapScore = await call("/api/cci/scores", {
      mapping_id: gapMapping.id,
    });

    const sourceObservation = await call(
      "/api/cci/freshness/sources/" + encodeURIComponent(referenceSource.id) + "/observe",
      { health_state: "UNAVAILABLE", successful_read: false }
    );
    const freshnessSweep = await call("/api/cci/freshness/sweep", {});
    return {
      mapping,
      score,
      gapMapping,
      gapScore,
      sourceObservation,
      freshnessSweep,
    };
  });
  assert.equal(phase4.mapping.verdict, "PARITY");
  assert.equal(phase4.gapMapping.verdict, "GAP");
  assert.equal(phase4.score.score_state, "BLOCKED_UNVERIFIED");
  assert.equal(phase4.gapScore.score_state, "BLOCKED_UNVERIFIED");
  assert.equal(phase4.score.aggregate_score, null);
  assert.equal(phase4.sourceObservation.source.health_state, "UNAVAILABLE");
  assert.equal(phase4.sourceObservation.source.freshness_state, "STALE");
  assert.ok(phase4.freshnessSweep.evidence_updates >= 1);

  await page.click("#btn-refresh-cci");
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-mapping-body tr").length >= 2,
    null,
    { timeout: 10_000 }
  );
  assert.match(await page.textContent("#cci-mapping-body"), /PARITY/);
  assert.match(await page.textContent("#cci-mapping-body"), /E2E Reference App Mapping/);
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-score-body tr").length >= 2,
    null,
    { timeout: 10_000 }
  );
  assert.match(await page.textContent("#cci-score-body"), /BLOCKED_UNVERIFIED/);
  assert.match(await page.textContent("#cci-score-body"), /WITHHELD/);
  assert.match(await page.textContent("#cci-score-dimension-body"), /SAFETY_GOVERNANCE/);
  assert.match(await page.textContent("#cci-score-dimension-body"), /UNVERIFIED/);
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-delta-body tr").length >= 2,
    null,
    { timeout: 10_000 }
  );
  const deltaText = await page.textContent("#cci-delta-body");
  assert.match(deltaText, /SOURCE_HEALTH/);
  assert.match(deltaText, /EVIDENCE_FRESHNESS/);
  assert.match(
    deltaText,
    /CCI_REFRESH_SOURCE|CCI_REVALIDATE_STALE_OR_UNKNOWN/
  );
  assert.doesNotMatch(deltaText, /GAP/);

  // --- CCI Phase 8 Roadmap Candidate Queue: policy-gated human decision ---
  await page.waitForSelector("#cci-roadmap-generate-form:not([hidden])", {
    timeout: 10_000,
  });
  page.once("dialog", async (dialog) => {
    await dialog.accept();
  });
  await page.click('#cci-roadmap-generate-form button[type="submit"]');
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-roadmap-body tr").length >= 1,
    null,
    { timeout: 10_000 }
  );
  const roadmapText = await page.textContent("#cci-roadmap-body");
  assert.match(roadmapText, /GAP/);
  assert.match(roadmapText, /POLICY_BLOCKED/);
  assert.match(roadmapText, /REPRODUCED_EVIDENCE/);
  assert.match(roadmapText, /NO/);
  assert.equal(await page.textContent("#cci-roadmap-execution-count"), "0");

  // The API regression suite proves that policy-blocked approval fails closed.
  // Browser E2E exercises the valid human review path without intentionally
  // generating an HTTP 422 console error, because the global browser gate
  // requires zero console/page errors.
  await page.selectOption("#cci-roadmap-decision", "REJECT");
  await page.fill(
    "#cci-roadmap-rationale",
    "Human review rejects this planning candidate; no engineering execution is authorized."
  );
  page.once("dialog", async (dialog) => {
    await dialog.accept();
  });
  await page.click('#cci-roadmap-decision-form button[type="submit"]');
  await page.waitForFunction(
    () => document.querySelector("#cci-roadmap-body")?.textContent.includes("REJECTED"),
    null,
    { timeout: 10_000 }
  );
  assert.equal(await page.textContent("#cci-roadmap-execution-count"), "0");

  await page.reload({ waitUntil: "domcontentloaded" });
  await page.waitForSelector("#identity-box:not([hidden])", { timeout: 15_000 });
  await page.click('[data-target="tab-cci"]');
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-mapping-body tr").length >= 2,
    null,
    { timeout: 10_000 }
  );
  assert.match(await page.textContent("#cci-mapping-body"), /PARITY/);
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-score-body tr").length >= 2,
    null,
    { timeout: 10_000 }
  );
  assert.match(await page.textContent("#cci-score-body"), /BLOCKED_UNVERIFIED/);
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-delta-body tr").length >= 2,
    null,
    { timeout: 10_000 }
  );
  assert.match(await page.textContent("#cci-delta-body"), /SOURCE_HEALTH/);
  await page.waitForFunction(
    () => document.querySelectorAll("#cci-roadmap-body tr").length >= 1,
    null,
    { timeout: 10_000 }
  );
  assert.match(await page.textContent("#cci-roadmap-body"), /REJECTED/);
  assert.equal(await page.textContent("#cci-roadmap-execution-count"), "0");

  // --- CCI Phase 9 Intelligence UX: semantic states + partial/error hardening ---
  assert.ok(
    (await page.locator('#cci-source-body .badge[data-state="STALE"]').count()) >= 1,
    "STALE source state must be visually explicit"
  );
  assert.ok(
    (await page.locator('#cci-source-body .badge[data-state="UNAVAILABLE"]').count()) >= 1,
    "UNAVAILABLE source state must be visually explicit"
  );
  assert.ok(
    (await page.locator('#cci-score-body .badge[data-state="BLOCKED_UNVERIFIED"]').count()) >= 1,
    "critical score blockers must remain explicit"
  );
  assert.match(
    await page.textContent("#cci-attention-list"),
    /Unavailable sources|Stale evidence|Critical score blockers/
  );
  assert.equal(
    await page.textContent("#cci-roadmap-execution-count"),
    "0",
    "integrated UX must preserve the no-implementation invariant"
  );

  await page.evaluate(() => {
    const nativeFetch = window.fetch;
    window.__cciNativeFetch = nativeFetch;
    window.fetch = function(input, init) {
      if (String(input).includes("/api/cci/benchmarks/summary")) {
        return Promise.reject(new Error("E2E_PARTIAL_READBACK"));
      }
      return nativeFetch.call(window, input, init);
    };
  });
  await page.click("#btn-refresh-cci");
  await page.waitForSelector('#cci-workspace-state[data-state="partial"]', {
    timeout: 10_000,
  });
  assert.match(await page.textContent("#cci-workspace-state"), /Readback جزئي/);
  assert.match(await page.textContent("#cci-attention-list"), /Partial readback/);

  await page.evaluate(() => {
    const nativeFetch = window.__cciNativeFetch;
    window.fetch = function(input, init) {
      const path = String(input);
      if (path.includes("/api/cci/") || path.endsWith("/api/me")) {
        return Promise.reject(new Error("E2E_TOTAL_READBACK_FAILURE"));
      }
      return nativeFetch.call(window, input, init);
    };
  });
  await page.click("#btn-refresh-cci");
  await page.waitForSelector('#cci-workspace-state[data-state="error"]', {
    timeout: 10_000,
  });
  assert.match(
    await page.textContent("#cci-workspace-state"),
    /لا توجد قراءة موثوقة متاحة/
  );

  await page.evaluate(() => {
    window.fetch = window.__cciNativeFetch;
    delete window.__cciNativeFetch;
  });
  await page.click("#btn-refresh-cci");
  await page.waitForSelector('#cci-workspace-state[data-state="ready"]', {
    timeout: 10_000,
  });
  assert.equal(await page.textContent("#cci-roadmap-execution-count"), "0");

  // --- Reports Controls ---
  await page.click('[data-target="tab-reports"]');
  await page.evaluate(() => {
    window.print = () => { window.__printed = true; };
  });
  await page.click('[data-action="print-report"]');
  assert.equal(await page.evaluate(() => window.__printed), true);

  const regressionTabs = [
    "tab-radar",
    "tab-scanner",
    "tab-alerts",
    "tab-stealers",
    "tab-iab",
    "tab-assets",
    "tab-cci",
    "tab-integrations",
    "tab-reports",
  ];
  for (const target of regressionTabs) {
    await page.click(`[data-target="${target}"]`);
    await page.waitForFunction(
      (expected) => document.querySelector(".tab-pane.active")?.id === expected,
      target
    );
    const paneSize = await page.locator("#" + target).evaluate((element) => ({
      scrollWidth: element.scrollWidth,
      clientWidth: element.clientWidth,
    }));
    assert.ok(
      paneSize.scrollWidth <= paneSize.clientWidth + 1,
      target + " must not regress desktop layout width"
    );
  }

  await page.click('[data-target="tab-adaptive"]');
  await page.waitForSelector(".adaptive-state.empty", { timeout: 10_000 });
  assert.match(
    await page.textContent("#adaptive-intelligence-content"),
    /لا توجد دورة تكيفية/
  );

  let delayed = false;
  const runsPattern = "**/api/adaptive/runs?limit=50&offset=0";
  await page.route(runsPattern, async (route) => {
    if (!delayed) {
      delayed = true;
      await new Promise((resolvePromise) => setTimeout(resolvePromise, 350));
    }
    await route.continue();
  });
  const delayedResponse = page.waitForResponse(
    (response) =>
      response.url().includes("/api/adaptive/runs?limit=50&offset=0") &&
      response.status() === 200
  );
  await page.click("#btn-refresh-adaptive");
  await page.waitForSelector(".adaptive-state.loading");
  await delayedResponse;
  await page.waitForSelector(".adaptive-state.empty");
  await page.unroute(runsPattern);

  await page.route(runsPattern, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: "{invalid-json",
    });
  });
  await page.click("#btn-refresh-adaptive");
  await page.waitForSelector(".adaptive-state.error");
  assert.match(
    await page.textContent("#adaptive-intelligence-content"),
    /تعذر تحميل الذكاء التكيفي/
  );
  await page.unroute(runsPattern);

  await runFixture(dbPath, auditPath);
  await page.click("#btn-refresh-adaptive");
  await page.waitForSelector(".adaptive-summary-grid", { timeout: 10_000 });
  assert.match(
    await page.textContent("#adaptive-hypotheses-section"),
    /نطاق فرعي جديد يحتاج مراجعة السطح/
  );
  assert.match(
    await page.textContent("#adaptive-decisions-section"),
    /محجوب بالسياسة/
  );
  assert.match(
    await page.textContent("#adaptive-stop-section"),
    /تكررت إجراءات دون إنتاج دليل جديد/
  );
  assert.ok(
    (await page.locator("#adaptive-evidence-section .badge-live").count()) > 0
  );
  assert.ok(
    (await page.locator("#adaptive-evidence-section .badge-demo").count()) > 0
  );
  assert.equal(
    await page.locator("#adaptive-intelligence-content img").count(),
    0
  );
  assert.match(
    await page.textContent("#adaptive-hypotheses-section"),
    /<img src=x onerror=console\.error/
  );

  // --- Dedicated Authorization Intelligence E2E Assertions (v1.3.0) ---
  await page.waitForSelector("#adaptive-auth-intelligence-section", { timeout: 5_000 });
  const authIntelContent = await page.textContent("#adaptive-auth-intelligence-section");
  assert.match(authIntelContent, /شخصيات الاختبار وسياقات المصادقة/);
  assert.match(authIntelContent, /Admin Test Persona/);
  assert.match(authIntelContent, /Standard User Persona/);
  assert.match(authIntelContent, /فحوصات التفويض التفاضلية/);
  assert.match(authIntelContent, /403 Forbidden enforced correctly across persona/);
  assert.match(authIntelContent, /سلامة الرموز والجلسات وGraphQL/);
  assert.match(authIntelContent, /JWT contains verified expiration timestamp/);
  assert.match(authIntelContent, /حدود التفويض الآمن/);

  // --- Dedicated Authenticated Application Intelligence E2E Assertions (v1.4.0) ---
  await page.waitForSelector("#adaptive-auth-app-intelligence-section", { timeout: 5_000 });
  const authAppIntelContent = await page.textContent("#adaptive-auth-app-intelligence-section");
  assert.match(authAppIntelContent, /السطح المصادق عليه وحدود التعديل/);
  assert.match(authAppIntelContent, /\/portal\/dashboard/);
  assert.match(authAppIntelContent, /\/portal\/transfer/);
  assert.match(authAppIntelContent, /عملية قابلة للتعديل/);
  assert.match(authAppIntelContent, /حجب التنفيذ بالسياسة/);
  assert.match(authAppIntelContent, /حالات سير العمل والانتقالات المصرحة/);
  assert.match(authAppIntelContent, /الفروقات التفاضلية بين الأدوار وحدود الجلسات/);
  assert.match(authAppIntelContent, /\/portal\/admin/);
  assert.match(authAppIntelContent, /Admin portal restricted \(403 for Standard User\)/);
  assert.match(authAppIntelContent, /مبدأ الحوكمة الآمنة لسير العمل/);

  // === DAST & Injection Validation UI Assertions (Phase 9) ===
  await page.waitForSelector("#adaptive-dast-intelligence-section", { timeout: 5_000 });
  const dastIntelContent = await page.textContent("#adaptive-dast-intelligence-section");
  assert.match(dastIntelContent, /استخبارات التحقق الديناميكي والحقن/);
  assert.match(dastIntelContent, /نتائج الفحص وإثباتات القابلية للاستغلال/);
  assert.match(dastIntelContent, /SQL Injection Signal in parameter 'item_id'/);
  assert.match(dastIntelContent, /item_id/);
  assert.match(dastIntelContent, /CONFIRMED/);
  assert.match(dastIntelContent, /Controlled boolean differential confirmed on item_id/);
  assert.match(dastIntelContent, /RFI in parameter 'file'/);
  assert.match(dastIntelContent, /Remote File Inclusion confirmed/);
  assert.match(dastIntelContent, /حوكمة سلامة الحمولات والحدود الوقائية/);

  // === Business Logic Intelligence UI Assertions (Phase A9) ===
  await page.waitForSelector("#adaptive-business-logic-section", { timeout: 5_000 });
  const blIntelContent = await page.textContent("#adaptive-business-logic-section");
  assert.match(blIntelContent, /استخبارات منطق الأعمال والقواعد الحتمية/);
  assert.match(blIntelContent, /قواعد العمل والقيود المفحوصة/);
  assert.match(blIntelContent, /Business Logic Sequence Flaw: \/checkout\/confirm/);
  assert.match(blIntelContent, /CONFIRMED_VIOLATION/);
  assert.match(blIntelContent, /حوكمة التحقق من منطق الأعمال/);

  // === Controlled Exploitability Proof UI Assertions (Phase B9) ===
  await page.waitForSelector("#adaptive-exploitability-section", { timeout: 5_000 });
  const expIntelContent = await page.textContent("#adaptive-exploitability-section");
  assert.match(expIntelContent, /إثبات الاستغلالية المنضبطة/);
  assert.match(expIntelContent, /SERVER_SIDE_EXECUTION_BOUNDARY/);
  assert.match(expIntelContent, /CONFIRMED_EXPLOITABLE/);
  assert.match(expIntelContent, /حوكمة إثبات الاستغلالية المنضبطة/);

  // === Continuous Retest & Verified Closure UI Assertions (Phase C9) ===
  await page.waitForSelector("#adaptive-retest-section", { timeout: 5_000 });
  const retestIntelContent = await page.textContent("#adaptive-retest-section");
  assert.match(retestIntelContent, /إعادة الاختبار المستمر والإغلاق المؤكد/);
  assert.match(retestIntelContent, /سجل إعادة الاختبار ودورة حياة الثغرات/);
  assert.match(retestIntelContent, /find-e2e-sqli-closed/);
  assert.match(retestIntelContent, /CLOSED_VERIFIED/);
  assert.match(retestIntelContent, /حوكمة الإغلاق المؤكد ومنع الإغلاق الزائف/);

  const auditViewports = [
    { name: "mobile", width: 375, height: 667 },
    { name: "tablet", width: 768, height: 1024 },
    { name: "desktop", width: 1280, height: 800 },
  ];
  const allTabs = [
    "tab-radar",
    "tab-scanner",
    "tab-adaptive",
    "tab-alerts",
    "tab-stealers",
    "tab-iab",
    "tab-assets",
    "tab-cci",
    "tab-integrations",
    "tab-reports",
  ];
  for (const vp of auditViewports) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    for (const target of allTabs) {
      await page.evaluate((t) => {
        document.querySelector(`[data-target="${t}"]`)?.click();
      }, target);
      await page.waitForFunction(
        (expected) => document.querySelector(".tab-pane.active")?.id === expected,
        target
      );
      const size = await page.locator("#" + target).evaluate((element) => ({
        scrollWidth: element.scrollWidth,
        clientWidth: element.clientWidth,
      }));
      assert.ok(
        size.scrollWidth <= size.clientWidth + 1,
        `${target} must not overflow in ${vp.name} viewport (${vp.width}x${vp.height})`
      );
    }
    if (vp.name === "mobile") {
      await page.click("#btn-sidebar-toggle");
      assert.equal(
        await page.locator("#main-sidebar").evaluate((el) => el.classList.contains("mobile-open")),
        true
      );
      await page.click("#btn-sidebar-toggle");
      assert.equal(
        await page.locator("#main-sidebar").evaluate((el) => el.classList.contains("mobile-open")),
        false
      );
    }
  }
  await page.setViewportSize({ width: 1280, height: 900 });

  await page.click('[data-target="tab-assets"]');
  await page.fill("#new-asset-domain", "example.com");
  await page.fill("#new-asset-name", "E2E Example Org");
  await page.selectOption("#new-asset-industry", "Commercial Enterprise");
  await page.selectOption("#new-asset-crit", "HIGH");
  await page.fill("#new-asset-keywords", "example, e2e");
  await page.click("#add-asset-form button[type=submit]");
  await page.waitForSelector(".toast.success", { timeout: 10_000 });

  const assets = await page.evaluate(async (key) => {
    const response = await fetch("/api/assets", { headers: { "X-API-Key": key } });
    return response.json();
  }, API_KEY);
  assert.equal(assets.length, 1);
  assert.equal(assets[0].domain, "example.com");
  assert.equal(assets[0].organization_name, "E2E Example Org");
  // The assets table is rendered from DOM nodes with its action attributes.
  await page.waitForSelector(
    '#assets-table-body button[data-action="delete-asset"][data-domain="example.com"]',
    { timeout: 10_000 }
  );
  assert.match(await page.textContent("#assets-table-body"), /E2E Example Org/);

  assert.deepEqual(consoleIssues, []);
});
