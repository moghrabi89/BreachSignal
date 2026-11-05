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
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { chromium } from "playwright";

const ROOT = resolve(import.meta.dirname, "..");
const PORT = 8765;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const API_KEY = "e2e-key-0123456789abcdef";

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
  const server = spawn("python", ["run_server.py"], {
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
      BREACHSIGNAL_DB_PATH: join(temp, "e2e.db"),
      AUDIT_LOG_PATH: join(temp, "audit.jsonl"),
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
  const consoleErrors = [];
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(message.text());
  });
  page.on("pageerror", (error) => consoleErrors.push(String(error)));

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

  assert.deepEqual(consoleErrors, []);
});
