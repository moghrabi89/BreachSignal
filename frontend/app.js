/**
 * BreachSignal browser client.
 *
 * Security rules enforced here:
 *  - the API key is read from sessionStorage, never from source code or a URL;
 *  - every server value rendered into HTML is escaped;
 *  - event handlers are bound with addEventListener / data-action, not inline
 *    onclick attributes, so the strict CSP can stay enabled;
 *  - simulated rows are always labelled SIMULATED.
 */
"use strict";

(() => {
  const API_KEY_STORAGE = "breachsignal_api_key";
  const PAGE_LIMIT = 200;

  const state = {
    config: null,
    stats: null,
    threats: [],
    stealers: [],
    iab: [],
    assets: [],
    providers: null,
    radar: null,
    me: null,
    streamAbort: null,
    streamTimer: null,
    pollTimer: null,
    searchTimer: null,
    audio: null,
  };

  const $ = (id) => document.getElementById(id);

  const ESCAPE_MAP = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  };

  function esc(value) {
    return String(value === null || value === undefined ? "" : value).replace(
      /[&<>"']/g,
      (character) => ESCAPE_MAP[character]
    );
  }

  function asNumber(value, fallback = 0) {
    const number = Number(value);
    return Number.isFinite(number) ? number : fallback;
  }

  function fmtNumber(value) {
    return new Intl.NumberFormat("en-US").format(asNumber(value));
  }

  function fmtScore(value) {
    return asNumber(value).toFixed(1);
  }

  function severityClass(severity) {
    const allowed = ["critical", "high", "medium", "low", "info"];
    const lowered = String(severity || "").toLowerCase();
    return allowed.includes(lowered) ? lowered : "info";
  }

  function originBadge(origin) {
    const value = String(origin || "NONE").toUpperCase();
    if (value === "LIVE") {
      return '<span class="badge badge-live">LIVE</span>';
    }
    if (value === "SIMULATED") {
      return '<span class="badge badge-demo">SIMULATED</span>';
    }
    return '<span class="badge">N/A</span>';
  }

  function mitreLink(technique) {
    const value = String(technique || "").trim();
    const match = value.match(/^(T\d{4}(?:\.\d{3})?)\b/);
    if (!match) {
      return esc(value || "—");
    }
    return `<a class="mitre-link" href="https://attack.mitre.org/techniques/${match[1]}/" target="_blank" rel="noopener noreferrer">${esc(value)}</a>`;
  }

  function setText(id, value) {
    const element = $(id);
    if (element) {
      element.textContent = String(value);
    }
  }

  function showToast(message, type = "info") {
    const tray = $("toast-tray");
    if (!tray) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type === "critical" ? "critical" : type === "success" ? "success" : ""}`.trim();
    const icon = document.createElement("span");
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = type === "critical" ? "⛔" : type === "success" ? "✅" : "ℹ️";
    const text = document.createElement("span");
    text.textContent = String(message);
    toast.append(icon, text);
    tray.append(toast);
    window.setTimeout(() => toast.remove(), 6500);
  }

  function getApiKey() {
    try {
      return window.sessionStorage.getItem(API_KEY_STORAGE) || "";
    } catch (error) {
      return "";
    }
  }

  function setApiKey(value) {
    try {
      window.sessionStorage.setItem(API_KEY_STORAGE, value);
    } catch (error) {
      /* sessionStorage can be disabled; the key then lives in memory only */
    }
  }

  function clearApiKey() {
    try {
      window.sessionStorage.removeItem(API_KEY_STORAGE);
    } catch (error) {
      /* ignore */
    }
  }

  function openKeyModal(message) {
    const modal = $("auth-modal");
    if (!modal) return;
    modal.hidden = false;
    const error = $("auth-error");
    if (error) error.textContent = message || "";
    const input = $("api-key-input");
    if (input) {
      input.value = "";
      window.setTimeout(() => input.focus(), 40);
    }
  }

  function closeKeyModal() {
    const modal = $("auth-modal");
    if (modal) modal.hidden = true;
  }

  async function readError(response) {
    try {
      const data = await response.json();
      if (data && typeof data.detail === "string") return data.detail;
      if (data && Array.isArray(data.errors) && data.errors.length) {
        const first = data.errors[0];
        return first.msg || "طلب غير صالح";
      }
      return JSON.stringify(data);
    } catch (error) {
      return `HTTP ${response.status}`;
    }
  }

  async function apiFetch(path, options = {}) {
    const headers = new Headers(options.headers || {});
    const key = getApiKey();
    if (key) headers.set("X-API-Key", key);
    const response = await fetch(path, { ...options, headers });
    if (response.status === 401) {
      clearApiKey();
      openKeyModal("المفتاح غير صالح أو انتهت الجلسة. أدخل مفتاح API مرة أخرى.");
      throw new Error("AUTH_REQUIRED");
    }
    return response;
  }

  function errorText(error) {
    if (!error) return "خطأ غير معروف";
    if (error.message === "AUTH_REQUIRED") return "يلزم إدخال مفتاح API";
    return String(error.message || error);
  }

  // ------------------------------------------------------------------
  // Navigation
  // ------------------------------------------------------------------
  function activateTab(target, title) {
    document.querySelectorAll(".tab-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.id === target);
    });
    document.querySelectorAll(".nav-item-btn").forEach((button) => {
      button.classList.toggle("active", button.dataset.target === target);
    });
    if (title) setText("header-active-tab-title", title);
    const sidebar = $("main-sidebar");
    if (sidebar) sidebar.classList.remove("mobile-open");
    if (target === "tab-alerts") void loadThreats();
    if (target === "tab-stealers") void loadStealers();
    if (target === "tab-iab") void loadIAB();
    if (target === "tab-assets") void loadAssets();
  }

  // ------------------------------------------------------------------
  // Stats and data loading
  // ------------------------------------------------------------------
  function renderStats(payload) {
    state.stats = payload;
    const summary = payload.platform_summary || {};
    const shock = payload.shock_metrics || {};
    setText("shock-stat-creds", fmtNumber(shock.stealer_credentials_tracked));
    setText("shock-stat-sessions", fmtNumber(shock.active_sessions));
    setText("shock-stat-iab", fmtNumber(shock.iab_listings));
    setText("shock-stat-assets", fmtNumber(shock.monitored_assets));
    setText(
      "alert-counter-badge",
      fmtNumber(asNumber(summary.unresolved_critical_alerts) + asNumber(summary.high_alerts))
    );
    setText("report-risk", `${fmtScore(shock.max_risk_score)} / 100`);
    setText("report-critical", fmtNumber(summary.unresolved_critical_alerts));
    setText("report-accounts", fmtNumber(summary.total_stealer_identities));
    const demo = Boolean(payload.demo_mode);
    setText("data-mode-label", demo ? "DEMO (محاكاة)" : "LIVE");
    const banner = $("demo-mode-banner");
    if (banner) banner.hidden = !demo;
    setText("asset-policy-badge", demo ? "نطاقات اختبار فقط" : "نطاقات عامة");
    const classification = $("report-classification");
    if (classification) {
      classification.textContent = `TLP:CLEAR · ${demo ? "DEMO" : "PRODUCTION"} · بيانات من قاعدة البيانات`;
    }
  }

  function canRequest() {
    return !(state.config && state.config.auth_required && !getApiKey());
  }

  async function loadStats() {
    if (!canRequest()) return;
    const response = await apiFetch("/api/stats");
    if (!response.ok) throw new Error(await readError(response));
    renderStats(await response.json());
  }

  async function loadIdentity() {
    if (!canRequest()) return;
    const response = await apiFetch("/api/me");
    if (!response.ok) throw new Error(await readError(response));
    const identity = await response.json();
    state.me = identity;
    const box = $("identity-box");
    if (box) box.hidden = false;
    setText("identity-val", `${identity.role} · ${identity.tenant_id}`);
  }

  function threatQuery() {
    const params = new URLSearchParams({ limit: String(PAGE_LIMIT), offset: "0" });
    const severity = $("filter-severity")?.value || "ALL";
    const source = $("filter-source")?.value || "ALL";
    const origin = $("filter-origin")?.value || "ALL";
    if (severity !== "ALL") params.set("severity", severity);
    if (source !== "ALL") params.set("source", source);
    if (origin !== "ALL") params.set("origin", origin);
    return params;
  }

  async function loadThreats() {
    if (!canRequest()) return;
    const response = await apiFetch(`/api/threats?${threatQuery().toString()}`);
    if (!response.ok) throw new Error(await readError(response));
    const data = await response.json();
    state.threats = Array.isArray(data.items) ? data.items : [];
    renderThreats(state.threats);
  }

  async function loadStealers() {
    if (!canRequest()) return;
    const response = await apiFetch(`/api/stealers?limit=${PAGE_LIMIT}`);
    if (!response.ok) throw new Error(await readError(response));
    const data = await response.json();
    state.stealers = Array.isArray(data.items) ? data.items : [];
    renderStealers(state.stealers);
  }

  async function loadIAB() {
    if (!canRequest()) return;
    const response = await apiFetch(`/api/iab?limit=${PAGE_LIMIT}`);
    if (!response.ok) throw new Error(await readError(response));
    const data = await response.json();
    state.iab = Array.isArray(data.items) ? data.items : [];
    renderIAB(state.iab);
  }

  async function loadAssets() {
    if (!canRequest()) return;
    const response = await apiFetch(`/api/assets?limit=${PAGE_LIMIT}`);
    if (!response.ok) throw new Error(await readError(response));
    const data = await response.json();
    state.assets = Array.isArray(data) ? data : Array.isArray(data.items) ? data.items : [];
    renderAssets(state.assets);
  }

  async function loadProviders() {
    const response = await apiFetch("/api/providers");
    if (!response.ok) throw new Error(await readError(response));
    state.providers = await response.json();
    renderProviders(state.providers);
  }

  function renderProviders(payload) {
    const body = $("provider-status-body");
    if (!body || !payload) return;
    body.replaceChildren();
    const items = Array.isArray(payload.items) ? payload.items : [];
    const sorted = [...items].sort((a, b) => {
      const selectedDiff = Number(Boolean(b.selected)) - Number(Boolean(a.selected));
      if (selectedDiff) return selectedDiff;
      return String(a.kind || "").localeCompare(String(b.kind || ""));
    });
    for (const item of sorted) {
      const row = document.createElement("tr");
      for (const value of [
        item.provider || "—",
        item.kind || "—",
        item.status || "—",
        item.origin || "—",
        item.selected ? "SELECTED" : "AVAILABLE",
        (item.capabilities || []).join(", ") || "—",
      ]) {
        const cell = document.createElement("td");
        cell.textContent = String(value);
        row.append(cell);
      }
      body.append(row);
    }
    setText("provider-ready-count", payload.summary?.ready ?? 0);
    setText("provider-configured-count", payload.summary?.configured ?? 0);
    setText("provider-unavailable-count", payload.summary?.unavailable ?? 0);
    setText("provider-disabled-count", payload.summary?.disabled ?? 0);
    setText(
      "provider-architecture-label",
      payload.architecture || "provider-v1"
    );
  }

  async function loadAll() {
    if (state.config && state.config.auth_required && !getApiKey()) {
      return;
    }
    const tasks = [
      loadIdentity(),
      loadStats(),
      loadThreats(),
      loadStealers(),
      loadIAB(),
      loadAssets(),
      loadProviders(),
    ];
    const results = await Promise.allSettled(tasks);
    for (const result of results) {
      if (result.status === "rejected" && result.reason?.message !== "AUTH_REQUIRED") {
        showToast(errorText(result.reason), "critical");
      }
    }
  }

  // ------------------------------------------------------------------
  // Rendering
  // ------------------------------------------------------------------
  function renderThreats(items) {
    const wrapper = $("alerts-list-wrapper");
    if (!wrapper) return;
    const search = ($("search-alerts")?.value || "").trim().toLowerCase();
    const filtered = items.filter((item) => {
      if (!search) return true;
      const haystack = [
        item.title,
        item.target_domain,
        item.source,
        item.summary,
        item.mitre_attack_technique,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(search);
    });

    if (!filtered.length) {
      wrapper.innerHTML = '<div class="empty-state cyber-panel">لا توجد إنذارات مطابقة للفلاتر الحالية.</div>';
      return;
    }

    wrapper.innerHTML = filtered
      .map((threat) => {
        const severity = severityClass(threat.severity);
        const remediated = String(threat.status || "").startsWith("REMEDIATED");
        const override = threat.analyst_override
          ? `<span class="badge badge-warn">تعديل محلل: ${esc(threat.analyst_override_by || "—")}</span>`
          : "";
        return `
          <article class="alert-card cyber-panel severity-${severity}">
            <div class="alert-card-top">
              <div class="alert-badges">
                <span class="badge badge-${severity === "critical" ? "crimson" : severity === "high" ? "amber" : "cyan"}">${esc(threat.severity)}</span>
                ${originBadge(threat.data_origin)}
                <span class="badge">${esc(threat.source)}</span>
                ${override}
                ${remediated ? '<span class="badge badge-emerald">REMEDIATED</span>' : ""}
              </div>
              <div class="alert-score">
                <span class="score-value">${fmtScore(threat.risk_score)}</span>
                <span class="score-label">/ 100</span>
              </div>
            </div>
            <h3 class="alert-title">${esc(threat.title)}</h3>
            <p class="alert-summary">${esc(threat.summary)}</p>
            <div class="alert-meta-grid">
              <span><strong>النطاق:</strong> ${esc(threat.target_domain)}</span>
              <span><strong>القناة:</strong> ${esc(threat.source_channel)}</span>
              <span><strong>MITRE:</strong> ${mitreLink(threat.mitre_attack_technique)}</span>
              <span><strong>الثقة:</strong> ${Math.round(asNumber(threat.confidence) * 100)}%</span>
              <span><strong>الاكتشاف:</strong> ${esc(threat.timestamp)}</span>
            </div>
            <pre class="raw-snippet-box" aria-label="مقتطف خام">${esc(threat.raw_payload_snippet)}</pre>
            <div class="alert-remediation">
              <strong>الإجراء المقترح:</strong> ${esc(threat.remediation_action)}
            </div>
            <div class="alert-actions">
              <button type="button" class="btn-cyber-outline" data-action="override" data-id="${esc(threat.id)}" data-score="${fmtScore(threat.risk_score)}">تعديل درجة المخاطر</button>
              ${
                remediated
                  ? ""
                  : `<button type="button" class="btn-cyber-primary" data-action="remediate" data-id="${esc(threat.id)}">تسجيل المعالجة</button>`
              }
            </div>
          </article>`;
      })
      .join("");
  }

  function renderStealers(items) {
    const wrapper = $("stealers-grid-container");
    if (!wrapper) return;
    if (!items.length) {
      wrapper.innerHTML = '<div class="empty-state cyber-panel">لا توجد سجلات Stealer مخزنة.</div>';
      return;
    }
    wrapper.innerHTML = items
      .map((record) => {
        const active = Boolean(record.has_active_session);
        return `
          <article class="stealer-card cyber-panel ${active ? "active-session" : ""}">
            <div class="stealer-card-header">
              <div>
                <h3>${esc(record.username)}</h3>
                <p class="stealer-domain">${esc(record.target_domain)}</p>
              </div>
              ${originBadge(record.data_origin)}
            </div>
            <div class="stealer-details">
              <span><strong>كلمة المرور:</strong> <code>${esc(record.password_masked)}</code></span>
              <span><strong>العائلة:</strong> ${esc(record.stealer_malware_family)}</span>
              <span><strong>الجهاز:</strong> ${esc(record.infected_machine_os)}</span>
              <span><strong>الدولة:</strong> ${esc(record.infected_machine_country)}</span>
              <span><strong>مكافح الفيروسات:</strong> ${esc(record.antivirus_installed)}</span>
              <span><strong>Cookies:</strong> ${fmtNumber(record.cookies_count)} · <strong>Autofill:</strong> ${fmtNumber(record.autofill_count)}</span>
            </div>
            <div class="stealer-status-row">
              <span class="badge ${active ? "badge-crimson" : "badge-emerald"}">${active ? "جلسة نشطة" : "جلسة ملغاة"}</span>
              <span class="badge">${esc(record.remediation_status)}</span>
            </div>
            ${
              active
                ? `<button type="button" class="btn-cyber-primary" data-action="revoke-stealer" data-id="${esc(record.id)}">وسم الجلسة كملغاة</button>`
                : ""
            }
          </article>`;
      })
      .join("");
  }

  function renderIAB(items) {
    const wrapper = $("iab-cards-container");
    if (!wrapper) return;
    if (!items.length) {
      wrapper.innerHTML = '<div class="empty-state cyber-panel">لا توجد إعلانات IAB مخزنة.</div>';
      setText("iab-average-price", "—");
      return;
    }
    const average = items.reduce((sum, item) => sum + asNumber(item.asking_price_usd), 0) / items.length;
    setText("iab-average-price", `$${fmtNumber(Math.round(average))}`);
    wrapper.innerHTML = items
      .map((listing) => {
        const severity = severityClass(listing.severity || "HIGH");
        return `
          <article class="iab-card cyber-panel severity-${severity}">
            <div class="iab-card-header">
              <div>
                <span class="badge badge-amber">${esc(listing.target_industry)}</span>
                <h3>${esc(listing.broker_handle)}</h3>
              </div>
              ${originBadge(listing.data_origin)}
            </div>
            <div class="iab-price">
              <span class="price-usd">$${fmtNumber(listing.asking_price_usd)}</span>
              <span class="price-crypto">${esc(listing.asking_price_crypto)}</span>
            </div>
            <div class="iab-details">
              <span><strong>الدولة:</strong> ${esc(listing.target_country)}</span>
              <span><strong>نوع الوصول:</strong> ${esc(listing.access_type)}</span>
              <span><strong>الصلاحية:</strong> ${esc(listing.privilege_level)}</span>
              <span><strong>المنتدى:</strong> ${esc(listing.forum_origin)}</span>
              <span><strong>الضمان:</strong> ${listing.escrow_verified ? "مُعلن من الوسيط — غير متحقق" : "غير متحقق"}</span>
              <span><strong>المرحلة:</strong> ${esc(listing.mitre_kill_chain_stage)}</span>
            </div>
            <p class="iab-mitigation">${esc(listing.recommended_mitigation)}</p>
            <button type="button" class="btn-cyber-outline" data-action="contain-iab" data-id="${esc(listing.id)}">تسجيل مراجعة احتواء</button>
          </article>`;
      })
      .join("");
  }

  function renderAssets(items) {
    const body = $("assets-table-body");
    if (!body) return;
    if (!items.length) {
      body.innerHTML = '<tr><td colspan="7" class="empty-cell">لا توجد أصول مسجلة.</td></tr>';
      return;
    }
    body.innerHTML = items
      .map((asset) => `
        <tr>
          <td>${esc(asset.organization_name)}</td>
          <td><code>${esc(asset.domain)}</code></td>
          <td>${esc(asset.industry)}</td>
          <td><span class="badge badge-${severityClass(asset.criticality) === "critical" ? "crimson" : "amber"}">${esc(asset.criticality)}</span></td>
          <td>${fmtNumber(asset.total_threats_detected)}</td>
          <td>${fmtScore(asset.average_risk_score)}</td>
          <td class="table-actions">
            <button type="button" class="btn-xs btn-outline" data-action="scan-asset" data-domain="${esc(asset.domain)}">فحص</button>
            <button type="button" class="btn-xs btn-outline" data-action="delete-asset" data-domain="${esc(asset.domain)}">حذف</button>
          </td>
        </tr>`)
      .join("");
  }

  function setLayerState(layer, status, label) {
    const step = $(`layer-step-${layer}`);
    if (!step) return;
    step.classList.remove("active-scan", "completed", "failed");
    if (status === "running") step.classList.add("active-scan");
    if (status === "done") step.classList.add("completed");
    if (status === "error") step.classList.add("failed");
    const statusElement = step.querySelector(".step-status");
    if (statusElement) {
      statusElement.className = `step-status status-${status}`;
      statusElement.textContent = label;
    }
  }

  function resetLayers() {
    for (let layer = 1; layer <= 7; layer += 1) {
      setLayerState(layer, "waiting", "في الانتظار");
    }
  }

  function applyLayerResults(layers) {
    const grouped = new Map();
    for (const layer of layers || []) {
      const number = Number(layer.layer);
      if (!grouped.has(number)) grouped.set(number, []);
      grouped.get(number).push(layer);
    }
    for (let number = 1; number <= 7; number += 1) {
      const outcomes = grouped.get(number) || [];
      if (!outcomes.length) {
        setLayerState(number, "waiting", "لم يُشغّل");
        continue;
      }
      const simulated = outcomes.some((item) => item.status === "simulated" || item.data_origin === "SIMULATED");
      const errors = outcomes.some((item) => item.status === "error");
      const skipped = outcomes.every((item) => item.status === "skipped");
      const findings = outcomes.reduce((sum, item) => sum + asNumber(item.findings_count), 0);
      if (errors) {
        setLayerState(number, "error", "خطأ");
      } else if (simulated) {
        setLayerState(number, "done", `محاكاة · ${findings}`);
      } else if (skipped) {
        setLayerState(number, "skipped", "متخطى");
      } else {
        setLayerState(number, "done", `تم · ${findings}`);
      }
    }
  }

  function renderScanResults(result) {
    const container = $("scan-results-container");
    if (!container) return;
    const quality = result.data_quality || {};
    const breakdown = result.findings_breakdown || {};
    const surface = result.surface_osint || {};
    const dns = surface.dns || {};
    const tls = surface.ssl_tls || {};
    const http = surface.http_security || {};
    const demo = Boolean(quality.simulated);
    const errors = Array.isArray(result.errors) ? result.errors : [];
    const layerRows = (result.layers || [])
      .map((layer) => {
        let statusBadgeClass = "badge";
        const st = String(layer.status || "").toLowerCase();
        if (st === "error" || st === "failed") statusBadgeClass = "badge badge-crimson";
        else if (st === "skipped") statusBadgeClass = "badge badge-amber";
        else if (st === "simulated") statusBadgeClass = "badge badge-cyan";
        else if (st === "live" || st === "success") statusBadgeClass = "badge badge-emerald";

        const domainStatus = layer.details && layer.details.domain_search_status
          ? ` <span class="badge ${layer.details.domain_search_status === 'CLEAN' ? 'badge-emerald' : layer.details.domain_search_status === 'UNVERIFIED' || layer.details.domain_search_status === 'RATE_LIMITED' ? 'badge-amber' : 'badge-crimson'}">${esc(layer.details.domain_search_status)}</span>`
          : "";

        return `
        <tr>
          <td>${fmtNumber(layer.layer)}</td>
          <td>${esc(layer.name)}</td>
          <td><span class="${statusBadgeClass}">${esc(layer.status)}</span>${domainStatus}</td>
          <td>${originBadge(layer.data_origin)}</td>
          <td>${fmtNumber(layer.findings_count)}</td>
          <td>${esc(layer.notes || "")}</td>
        </tr>`;
      })
      .join("");

    const hypotheses = Array.isArray(result.adaptive_hypotheses)
      ? result.adaptive_hypotheses
      : [];
    const hypothesisRows = hypotheses
      .map((hypothesis) => `
        <tr>
          <td><span class="badge hypothesis-state">${esc(hypothesis.state || "OPEN")}</span></td>
          <td>${esc(hypothesis.type || "—")}</td>
          <td>${esc(hypothesis.target || result.target_domain)}<br><small>${esc(hypothesis.entity || "—")}</small></td>
          <td>${Math.round(asNumber(hypothesis.confidence) * 100)}%</td>
          <td>${fmtNumber(hypothesis.supporting_evidence_count)}</td>
          <td>${fmtNumber(hypothesis.contradicting_evidence_count)}</td>
          <td>${esc(hypothesis.last_update || "—")}</td>
        </tr>`)
      .join("");

    const adaptiveRun = result.adaptive_run && typeof result.adaptive_run === "object"
      ? result.adaptive_run
      : {};
    const plannerDecisions = Array.isArray(result.planner_decisions)
      ? result.planner_decisions
      : [];
    const plannerRows = plannerDecisions
      .map((decision) => `
        <tr>
          <td><span class="badge planner-decision planner-${esc(String(decision.decision || "").toLowerCase())}">${esc(decision.decision || "—")}</span></td>
          <td>${esc(decision.action || "—")}<br><small>${esc(decision.collector || "—")}</small></td>
          <td>${fmtNumber(decision.priority)}</td>
          <td>${esc(decision.rule_id || "—")}<br><small>${esc(decision.trigger || "—")}</small></td>
          <td>${esc(decision.reason || "—")}</td>
          <td>${esc(decision.policy_result || "—")}</td>
          <td>${esc(decision.status || "—")}</td>
        </tr>`)
      .join("");

    const surfaceRows = [
      ["DNS", dns.status || "—"],
      ["IP", dns.ip || "—"],
      ["TLS", tls.status || "—"],
      ["TLS issuer", tls.issuer || "—"],
      ["HTTP", http.http_status || "—"],
      ["Server", http.server || "—"],
    ]
      .map(([label, value]) => `<span><strong>${esc(label)}:</strong> ${esc(value)}</span>`)
      .join("");

    container.innerHTML = `
      <div class="cyber-panel scan-result-panel glow-border">
        <div class="panel-header">
          <div>
            <span class="panel-tag">SCAN_RESULT</span>
            <h3>نتيجة فحص ${esc(result.target_domain)}</h3>
          </div>
          <div class="scan-result-actions">
            <span class="badge badge-${demo ? "warn" : "emerald"}">${demo ? "نتائج مختلطة / محاكاة" : "نتائج حية"}</span>
            <button type="button" class="btn-xs btn-outline" data-action="download-stix" data-domain="${esc(result.target_domain)}">تصدير STIX 2.1</button>
          </div>
        </div>
        <div class="scan-summary-grid">
          <div class="scan-metric"><span class="scan-metric-value">${fmtScore(result.aggregate_risk_score)}</span><span class="scan-metric-label">مؤشر المخاطر الكلي</span></div>
          <div class="scan-metric"><span class="scan-metric-value">${fmtNumber(breakdown.threat_findings)}</span><span class="scan-metric-label">نتائج تهديد</span></div>
          <div class="scan-metric"><span class="scan-metric-value">${fmtNumber(breakdown.stealer_credentials)}</span><span class="scan-metric-label">سجلات Stealer</span></div>
          <div class="scan-metric"><span class="scan-metric-value">${fmtNumber(breakdown.initial_access_listings)}</span><span class="scan-metric-label">إعلانات IAB</span></div>
          <div class="scan-metric"><span class="scan-metric-value">${fmtNumber(quality.live_findings)}</span><span class="scan-metric-label">نتائج حية</span></div>
          <div class="scan-metric"><span class="scan-metric-value">${fmtNumber(quality.simulated_findings)}</span><span class="scan-metric-label">نتائج محاكاة</span></div>
        </div>
        <div class="data-quality-note ${demo ? "warning" : ""}">${esc(quality.note || "")}</div>
        <div class="surface-summary">${surfaceRows}</div>
        <div class="table-responsive">
          <table class="cyber-table">
            <thead><tr><th>الطبقة</th><th>المجمع</th><th>الحالة</th><th>الأصل</th><th>النتائج</th><th>ملاحظات</th></tr></thead>
            <tbody>${layerRows}</tbody>
          </table>
        </div>
        ${adaptiveRun.run_id
          ? `<div class="adaptive-hypotheses-panel">
              <div class="panel-header">
                <div>
                  <span class="panel-tag">ADAPTIVE_RUN</span>
                  <h4>دورة التنفيذ التكيفية</h4>
                </div>
                <span class="badge">${esc(adaptiveRun.status || "—")}</span>
              </div>
              <div class="scan-summary-grid">
                <div class="scan-metric"><span class="scan-metric-value">${fmtNumber(adaptiveRun.iterations)}</span><span class="scan-metric-label">Iterations</span></div>
                <div class="scan-metric"><span class="scan-metric-value">${fmtNumber(adaptiveRun.collector_executions)}</span><span class="scan-metric-label">إجراءات منفذة</span></div>
                <div class="scan-metric"><span class="scan-metric-value">${fmtNumber(adaptiveRun.new_observations)}</span><span class="scan-metric-label">دلتا مادية</span></div>
                <div class="scan-metric"><span class="scan-metric-value">${fmtNumber(adaptiveRun.open_hypotheses)}</span><span class="scan-metric-label">فرضيات مفتوحة</span></div>
              </div>
              <p class="scan-footnote">سبب التوقف: ${esc(adaptiveRun.stop_reason || adaptiveRun.saturation_reason || "—")}</p>
            </div>`
          : ""}
        <div class="adaptive-hypotheses-panel">
          <div class="panel-header">
            <div>
              <span class="panel-tag">ADAPTIVE_HYPOTHESES</span>
              <h4>فرضيات مبنية على الأدلة</h4>
            </div>
            <span class="badge">${fmtNumber(hypotheses.length)}</span>
          </div>
          ${hypotheses.length
            ? `<div class="table-responsive">
                <table class="cyber-table hypothesis-table">
                  <thead>
                    <tr>
                      <th>الحالة</th><th>النوع</th><th>الهدف / الكيان</th>
                      <th>الثقة</th><th>دعم</th><th>تعارض</th><th>آخر تحديث</th>
                    </tr>
                  </thead>
                  <tbody>${hypothesisRows}</tbody>
                </table>
              </div>`
            : `<p class="scan-footnote">لم تُنشأ فرضيات من الأدلة الحالية. هذا لا يعني عدم وجود مخاطر؛ بل يعني أن قواعد Phase 3 لم تجد إشارة مبررة.</p>`}
        </div>
        <div class="adaptive-planner-panel">
          <div class="panel-header">
            <div>
              <span class="panel-tag">PLANNER_DECISIONS</span>
              <h4>قرارات المخطط الحتمي</h4>
            </div>
            <span class="badge">${fmtNumber(plannerDecisions.length)}</span>
          </div>
          ${plannerDecisions.length
            ? `<div class="table-responsive">
                <table class="cyber-table planner-table">
                  <thead>
                    <tr>
                      <th>القرار</th><th>الإجراء</th><th>الأولوية</th>
                      <th>المحفز</th><th>السبب</th><th>السياسة</th><th>الحالة</th>
                    </tr>
                  </thead>
                  <tbody>${plannerRows}</tbody>
                </table>
              </div>`
            : `<p class="scan-footnote">لا توجد إجراءات تالية مبررة من الأدلة الحالية. Phase 4 لا ينفّذ collectors تلقائيًا.</p>`}
        </div>
        ${errors.length ? `<div class="data-quality-note warning">أخطاء: ${esc(errors.join(", "))}</div>` : ""}
        <p class="scan-footnote">الدرجات محسوبة بواسطة محرك المخاطر من الحقول الفعلية. لا تُعد النتائج المحاكاة دليلاً على اختراق.</p>
      </div>`;
  }

  // ------------------------------------------------------------------
  // Scan
  // ------------------------------------------------------------------
  async function runScan(domain) {
    const button = $("btn-start-scan");
    const spinner = $("scan-spinner");
    const label = $("scan-btn-label");
    if (button) button.disabled = true;
    if (spinner) spinner.hidden = false;
    if (label) label.textContent = "جارٍ الفحص...";
    resetLayers();
    for (let layer = 1; layer <= 7; layer += 1) {
      setLayerState(layer, "running", "قيد التشغيل");
    }
    try {
      const response = await apiFetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domain,
          deep_scan_surface: true,
          hibp_enabled: true,
          include_simulated: true,
        }),
      });
      if (!response.ok) throw new Error(await readError(response));
      const result = await response.json();
      applyLayerResults(result.layers);
      renderScanResults(result);
      showToast(`اكتمل الفحص: ${result.findings_breakdown.total} نتيجة`, "success");
      await loadStats();
      await loadThreats();
      await loadStealers();
      await loadIAB();
      await loadAssets();
    } catch (error) {
      resetLayers();
      if (error.message !== "AUTH_REQUIRED") {
        showToast(`فشل الفحص: ${errorText(error)}`, "critical");
      }
    } finally {
      if (button) button.disabled = false;
      if (spinner) spinner.hidden = true;
      if (label) label.textContent = "🚀 بدء الفحص";
    }
  }

  // ------------------------------------------------------------------
  // Actions
  // ------------------------------------------------------------------
  async function overrideRisk(id, currentScore) {
    const entered = window.prompt("درجة المخاطر الجديدة (1–100):", currentScore);
    if (entered === null) return;
    const score = Number(entered);
    if (!Number.isFinite(score) || score < 1 || score > 100) {
      showToast("أدخل رقماً بين 1 و100.", "critical");
      return;
    }
    const reason = window.prompt("سبب التعديل (مطلوب للتدقيق):", "");
    if (!reason || reason.trim().length < 3) {
      showToast("سبب التعديل مطلوب.", "critical");
      return;
    }
    const analyst = window.prompt("معرّف المحلل:", "SOC_ANALYST") || "SOC_ANALYST";
    const response = await apiFetch(`/api/threats/${encodeURIComponent(id)}/override`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        new_score: score,
        analyst_id: analyst.trim().slice(0, 64),
        reason: reason.trim().slice(0, 500),
      }),
    });
    if (!response.ok) throw new Error(await readError(response));
    showToast("تم حفظ تعديل المحلل في سجل التدقيق.", "success");
    await loadThreats();
    await loadStats();
  }

  async function remediateThreat(id) {
    if (!window.confirm("سيتم تسجيل حالة المعالجة في قاعدة البيانات فقط. لن يتم استدعاء EDR/IAM. المتابعة؟")) return;
    const response = await apiFetch(`/api/threats/${encodeURIComponent(id)}/remediate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirm: true }),
    });
    if (!response.ok) throw new Error(await readError(response));
    const result = await response.json();
    showToast(result.note || "تم تسجيل الحالة.", "success");
    await loadThreats();
    await loadStats();
  }

  async function revokeStealer(id) {
    if (!window.confirm("سيتم وسم الجلسة كملغاة داخل قاعدة البيانات فقط. المتابعة؟")) return;
    const response = await apiFetch(`/api/stealers/${encodeURIComponent(id)}/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirm: true }),
    });
    if (!response.ok) throw new Error(await readError(response));
    showToast("تم وسم الجلسة كملغاة في قاعدة البيانات.", "success");
    await loadStealers();
    await loadStats();
  }

  async function revokeAllStealers() {
    if (!window.confirm("سيتم وسم كل الجلسات النشطة كملغاة في قاعدة البيانات. لا يوجد اتصال بمزود هوية. المتابعة؟")) return;
    const response = await apiFetch(`/api/stealers?active_only=true&limit=${PAGE_LIMIT}`);
    if (!response.ok) throw new Error(await readError(response));
    const data = await response.json();
    const items = Array.isArray(data.items) ? data.items : [];
    let changed = 0;
    for (const record of items) {
      const result = await apiFetch(`/api/stealers/${encodeURIComponent(record.id)}/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirm: true }),
      });
      if (result.ok) changed += 1;
    }
    showToast(`تم وسم ${changed} جلسة كملغاة في قاعدة البيانات.`, "success");
    await loadStealers();
    await loadStats();
  }

  async function containIAB(id) {
    const response = await apiFetch(`/api/iab/${encodeURIComponent(id)}/contain`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ confirm: true }),
    });
    if (!response.ok) throw new Error(await readError(response));
    showToast("تم تسجيل مراجعة الاحتواء في سجل التدقيق. لا يوجد إجراء خارجي.", "success");
  }

  async function testWebhook(integration, inputId) {
    const input = $(inputId);
    const status = $(`webhook-status-${integration.toLowerCase()}`);
    const url = input ? input.value.trim() : "";
    if (!url) {
      showToast("أدخل عنوان Webhook أولاً.", "critical");
      return;
    }
    if (status) {
      status.className = "integ-status";
      status.textContent = "جارٍ الإرسال...";
    }
    try {
      const response = await apiFetch("/api/webhook/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, integration_type: integration }),
      });
      if (!response.ok) throw new Error(await readError(response));
      const result = await response.json();
      if (result.delivered) {
        if (status) {
          status.className = "integ-status connected";
          status.textContent = `تم التسليم — HTTP ${result.status_code} — ${result.ip || ""}`;
        }
        showToast("تم تسليم Webhook بنجاح.", "success");
      } else {
        if (status) {
          status.className = "integ-status error";
          status.textContent = `فشل: ${result.error || "غير معروف"}`;
        }
        showToast("فشل تسليم Webhook. سُجلت المهمة في DLQ.", "critical");
      }
    } catch (error) {
      if (status) {
        status.className = "integ-status error";
        status.textContent = `فشل: ${errorText(error)}`;
      }
      if (error.message !== "AUTH_REQUIRED") showToast(errorText(error), "critical");
    }
  }

  async function downloadStix(domain) {
    const response = await apiFetch(`/api/export/stix/${encodeURIComponent(domain)}`);
    if (!response.ok) throw new Error(await readError(response));
    const blob = await response.blob();
    const link = document.createElement("a");
    const objectUrl = URL.createObjectURL(blob);
    link.href = objectUrl;
    link.download = `${domain}-stix21.json`;
    document.body.append(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 2000);
    showToast("تم تنزيل حزمة STIX 2.1.", "success");
  }

  async function deleteAsset(domain) {
    if (!window.confirm(`حذف ${domain} من المراقبة؟`)) return;
    const response = await apiFetch(`/api/assets/${encodeURIComponent(domain)}`, { method: "DELETE" });
    if (!response.ok) throw new Error(await readError(response));
    showToast("تم حذف الأصل.", "success");
    await loadAssets();
    await loadStats();
  }

  function scanAsset(domain) {
    activateTab("tab-scanner", "فاحص النطاقات");
    const input = $("scan-domain-input");
    if (input) input.value = domain;
    const form = $("domain-scan-form");
    if (form) form.requestSubmit();
  }

  async function handleAction(action, element) {
    switch (action) {
      case "open-key":
        openKeyModal("");
        break;
      case "close-key":
        closeKeyModal();
        break;
      case "recalibrate":
        if (state.radar) state.radar.recalibrate();
        showToast("تمت إعادة معايرة عرض الرادار (عرض فقط).", "success");
        break;
      case "test-webhook":
        await testWebhook(element.dataset.integration || "SIEM", element.dataset.input || "webhook-url-siem");
        break;
      case "download-stix": {
        const input = element.dataset.input ? $(element.dataset.input) : null;
        const domain = element.dataset.domain || (input ? input.value.trim() : "");
        if (!domain) {
          showToast("أدخل نطاقاً للتصدير.", "critical");
          break;
        }
        await downloadStix(domain);
        break;
      }
      case "print-report":
        window.print();
        break;
      case "override":
        await overrideRisk(element.dataset.id, element.dataset.score || "50");
        break;
      case "remediate":
        await remediateThreat(element.dataset.id);
        break;
      case "revoke-stealer":
        await revokeStealer(element.dataset.id);
        break;
      case "revoke-all":
        await revokeAllStealers();
        break;
      case "contain-iab":
        await containIAB(element.dataset.id);
        break;
      case "scan-asset":
        scanAsset(element.dataset.domain);
        break;
      case "delete-asset":
        await deleteAsset(element.dataset.domain);
        break;
      default:
        break;
    }
  }

  // ------------------------------------------------------------------
  // SSE stream
  // ------------------------------------------------------------------
  function setFeedStatus(connected) {
    const feed = $("feed-status-badge");
    if (feed) {
      feed.textContent = connected ? "متصل" : "غير متصل";
      feed.className = `badge ${connected ? "badge-emerald" : "badge-cyan"}`;
    }
    const radar = $("radar-mode-badge");
    if (radar) {
      radar.textContent = connected ? "LIVE" : "غير متصل";
      radar.className = `badge ${connected ? "badge-pulse" : "badge-cyan"}`;
    }
    setText("active-nodes-val", connected ? "SSE / خادم محلي" : "غير متصل");
    setText("system-status-text", connected ? "النظام يعمل" : "بانتظار الاتصال");
  }

  function appendLog(source, message, level = "info") {
    const logs = $("terminal-feed-logs");
    if (!logs) return;
    const row = document.createElement("div");
    row.className = `log-item ${level}`;
    const time = document.createElement("span");
    time.className = "log-time";
    time.textContent = new Date().toLocaleTimeString("en-GB", { hour12: false });
    const sourceElement = document.createElement("span");
    sourceElement.className = "log-source";
    sourceElement.textContent = String(source);
    const messageElement = document.createElement("span");
    messageElement.className = "log-msg";
    messageElement.textContent = String(message);
    row.append(time, sourceElement, messageElement);
    logs.prepend(row);
    while (logs.children.length > 80) {
      logs.lastElementChild.remove();
    }
  }

  function handleStreamEvent(chunk) {
    let eventName = "message";
    const dataLines = [];
    for (const line of chunk.split("\n")) {
      if (line.startsWith("event:")) eventName = line.slice(6).trim();
      if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
    }
    if (!dataLines.length) return;
    let payload = {};
    try {
      payload = JSON.parse(dataLines.join("\n"));
    } catch (error) {
      return;
    }
    if (eventName === "connected") {
      setFeedStatus(true);
      appendLog("SSE", "تم الاتصال بقناة الأحداث.", "info");
      return;
    }
    const type = payload.type || "event";
    if (type === "scan_completed") {
      appendLog(
        "SCAN",
        `اكتمل فحص ${payload.domain}: ${payload.findings} نتيجة، مخاطر ${payload.aggregate_risk_score}`,
        "high"
      );
    } else if (type === "threat_overridden") {
      appendLog("ANALYST", `تعديل درجة ${payload.threat_id} إلى ${payload.risk_score}`, "info");
    } else if (type === "threat_remediated") {
      appendLog("REMEDIATION", `تسجيل معالجة ${payload.threat_id}`, "info");
    } else if (type === "stealer_revoked") {
      appendLog("VAULT", `وسم جلسة ${payload.stealer_id} كملغاة`, "high");
    } else if (type === "stealers_ingested") {
      appendLog("INGEST", `تم إدخال ${payload.accepted} سجل Stealer`, "high");
    } else if (type === "asset_created") {
      appendLog("ASSET", `أصل جديد: ${payload.domain}`, "info");
    } else {
      appendLog("EVENT", type, "info");
    }
    if (state.config?.auth_required && !getApiKey()) return;
    void loadStats();
    if (type === "scan_completed" || type === "threat_overridden" || type === "threat_remediated") {
      void loadThreats();
    }
    if (type === "stealer_revoked" || type === "stealers_ingested") {
      void loadStealers();
    }
    if (type === "asset_created") {
      void loadAssets();
    }
  }

  async function startEventStream() {
    if (state.streamAbort) state.streamAbort.abort();
    if (state.streamTimer) window.clearTimeout(state.streamTimer);
    if (state.config?.auth_required && !getApiKey()) return;
    const controller = new AbortController();
    state.streamAbort = controller;
    try {
      const headers = {};
      if (getApiKey()) headers["X-API-Key"] = getApiKey();
      const response = await fetch("/api/stream/alerts", { headers, signal: controller.signal });
      if (!response.ok || !response.body) throw new Error(`SSE HTTP ${response.status}`);
      setFeedStatus(true);
      appendLog("SSE", "قناة الأحداث مفتوحة.", "info");
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let boundary = buffer.indexOf("\n\n");
        while (boundary >= 0) {
          const chunk = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          handleStreamEvent(chunk);
          boundary = buffer.indexOf("\n\n");
        }
      }
      throw new Error("انتهى بث SSE");
    } catch (error) {
      if (controller.signal.aborted) return;
      setFeedStatus(false);
      appendLog("SSE", `انقطع الاتصال: ${errorText(error)}. إعادة المحاولة بعد 5 ثوانٍ.`, "critical");
      state.streamTimer = window.setTimeout(() => void startEventStream(), 5000);
    }
  }

  // ------------------------------------------------------------------
  // Radar
  // ------------------------------------------------------------------
  class ThreatRadar {
    constructor(canvas) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.angle = 0;
      this.width = 620;
      this.height = 480;
      this.reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      this.blips = [];
      this.resize();
      this.resetBlips();
      window.addEventListener("resize", () => {
        this.resize();
        this.resetBlips();
      });
      this.loop = this.loop.bind(this);
      window.requestAnimationFrame(this.loop);
    }

    resize() {
      const rect = this.canvas.getBoundingClientRect();
      const ratio = Math.min(2, window.devicePixelRatio || 1);
      this.width = Math.max(320, rect.width || 620);
      this.height = Math.max(260, rect.height || 480);
      this.canvas.width = Math.round(this.width * ratio);
      this.canvas.height = Math.round(this.height * ratio);
      this.ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    }

    resetBlips() {
      const centerX = this.width / 2;
      const centerY = this.height / 2;
      const maxRadius = Math.min(centerX, centerY) - 26;
      this.blips = Array.from({ length: 11 }, (_, index) => {
        const angle = (Math.PI * 2 * index) / 11 + Math.random() * 0.4;
        const radius = maxRadius * (0.25 + Math.random() * 0.68);
        return {
          x: centerX + Math.cos(angle) * radius,
          y: centerY + Math.sin(angle) * radius,
          radius: 2 + Math.random() * 2.6,
          color: index % 3 === 0 ? "#ff0055" : index % 3 === 1 ? "#ffaa00" : "#00f2fe",
          phase: Math.random() * Math.PI * 2,
        };
      });
    }

    recalibrate() {
      this.resetBlips();
      this.angle = 0;
    }

    loop() {
      this.draw();
      window.requestAnimationFrame(this.loop);
    }

    draw() {
      const ctx = this.ctx;
      const centerX = this.width / 2;
      const centerY = this.height / 2;
      const maxRadius = Math.min(centerX, centerY) - 26;
      ctx.clearRect(0, 0, this.width, this.height);

      ctx.strokeStyle = "rgba(0, 242, 254, 0.22)";
      ctx.lineWidth = 1;
      for (let ring = 1; ring <= 4; ring += 1) {
        ctx.beginPath();
        ctx.arc(centerX, centerY, (maxRadius * ring) / 4, 0, Math.PI * 2);
        ctx.stroke();
      }
      ctx.beginPath();
      ctx.moveTo(centerX - maxRadius, centerY);
      ctx.lineTo(centerX + maxRadius, centerY);
      ctx.moveTo(centerX, centerY - maxRadius);
      ctx.lineTo(centerX, centerY + maxRadius);
      ctx.stroke();

      const sweep = ctx.createLinearGradient(
        centerX,
        centerY,
        centerX + Math.cos(this.angle) * maxRadius,
        centerY + Math.sin(this.angle) * maxRadius
      );
      sweep.addColorStop(0, "rgba(0, 242, 254, 0.35)");
      sweep.addColorStop(1, "rgba(0, 242, 254, 0)");
      ctx.strokeStyle = sweep;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(centerX, centerY);
      ctx.lineTo(centerX + Math.cos(this.angle) * maxRadius, centerY + Math.sin(this.angle) * maxRadius);
      ctx.stroke();

      const now = performance.now() / 1000;
      for (const blip of this.blips) {
        const pulse = this.reduceMotion ? 1 : 0.65 + Math.sin(now * 2 + blip.phase) * 0.35;
        ctx.fillStyle = blip.color;
        ctx.globalAlpha = pulse;
        ctx.beginPath();
        ctx.arc(blip.x, blip.y, blip.radius, 0, Math.PI * 2);
        ctx.fill();
        ctx.globalAlpha = 1;
      }

      ctx.fillStyle = "rgba(0, 242, 254, 0.8)";
      ctx.beginPath();
      ctx.arc(centerX, centerY, 4, 0, Math.PI * 2);
      ctx.fill();

      if (!this.reduceMotion) {
        this.angle += 0.007;
        if (this.angle > Math.PI * 2) this.angle = 0;
      }
    }
  }

  // ------------------------------------------------------------------
  // Audio
  // ------------------------------------------------------------------
  class TacticalAudio {
    constructor() {
      this.context = null;
      this.enabled = false;
    }

    async ensureContext() {
      if (!this.context) {
        const AudioContextClass = window.AudioContext || window.webkitAudioContext;
        if (!AudioContextClass) return;
        this.context = new AudioContextClass();
      }
      if (this.context.state === "suspended") {
        try {
          await this.context.resume();
        } catch (error) {
          /* autoplay policy */
        }
      }
    }

    async toggle() {
      await this.ensureContext();
      this.enabled = !this.enabled;
      if (this.enabled) this.beep(660, 0.08);
      return this.enabled;
    }

    beep(frequency, duration) {
      if (!this.enabled || !this.context) return;
      const oscillator = this.context.createOscillator();
      const gain = this.context.createGain();
      oscillator.type = "sine";
      oscillator.frequency.setValueAtTime(frequency, this.context.currentTime);
      gain.gain.setValueAtTime(0.0001, this.context.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.08, this.context.currentTime + 0.01);
      gain.gain.exponentialRampToValueAtTime(0.0001, this.context.currentTime + duration);
      oscillator.connect(gain);
      gain.connect(this.context.destination);
      oscillator.start();
      oscillator.stop(this.context.currentTime + duration + 0.02);
    }
  }

  // ------------------------------------------------------------------
  // Boot
  // ------------------------------------------------------------------
  function startClock() {
    const update = () => {
      const now = new Date();
      const value = now.toISOString().slice(11, 19);
      setText("cyber-utc-clock", `${value} UTC`);
    };
    update();
    window.setInterval(update, 1000);
  }

  function bindEvents() {
    document.addEventListener("click", (event) => {
      const actionElement = event.target.closest("[data-action]");
      if (actionElement) {
        event.preventDefault();
        void handleAction(actionElement.dataset.action, actionElement).catch((error) => {
          if (error.message !== "AUTH_REQUIRED") showToast(errorText(error), "critical");
        });
        return;
      }
      const tabButton = event.target.closest(".nav-item-btn");
      if (tabButton) {
        event.preventDefault();
        activateTab(tabButton.dataset.target, tabButton.dataset.title);
      }
    });

    $("btn-sidebar-toggle")?.addEventListener("click", () => {
      $("main-sidebar")?.classList.toggle("mobile-open");
    });

    $("btn-audio-toggle")?.addEventListener("click", async () => {
      const enabled = await state.audio.toggle();
      setText("audio-icon", enabled ? "🔊" : "🔇");
      setText("audio-label", enabled ? "الصوت" : "صامت");
      showToast(enabled ? "تم تفعيل المؤثرات الصوتية." : "تم كتم المؤثرات الصوتية.", "success");
    });

    $("domain-scan-form")?.addEventListener("submit", (event) => {
      event.preventDefault();
      const input = $("scan-domain-input");
      const domain = input ? input.value.trim() : "";
      if (!domain) {
        showToast("أدخل نطاقاً.", "critical");
        return;
      }
      void runScan(domain);
    });

    $("add-asset-form")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const domain = $("new-asset-domain")?.value.trim() || "";
      const organization = $("new-asset-name")?.value.trim() || "";
      const industry = $("new-asset-industry")?.value || "Commercial Enterprise";
      const criticality = $("new-asset-crit")?.value || "HIGH";
      const keywords = ($("new-asset-keywords")?.value || "")
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      try {
        const response = await apiFetch("/api/assets", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            domain,
            organization_name: organization,
            industry,
            criticality,
            monitored_keywords: keywords,
          }),
        });
        if (!response.ok) throw new Error(await readError(response));
        showToast("تم حفظ الأصل.", "success");
        event.target.reset();
        await loadAssets();
        await loadStats();
      } catch (error) {
        if (error.message !== "AUTH_REQUIRED") showToast(errorText(error), "critical");
      }
    });

    $("auth-form")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const input = $("api-key-input");
      const key = input ? input.value.trim() : "";
      const errorElement = $("auth-error");
      if (!key) {
        if (errorElement) errorElement.textContent = "أدخل المفتاح.";
        return;
      }
      try {
        const response = await fetch("/api/stats", { headers: { "X-API-Key": key } });
        if (!response.ok) {
          if (errorElement) {
            errorElement.textContent =
              response.status === 401 ? "المفتاح غير صحيح." : `تعذر التحقق (HTTP ${response.status}).`;
          }
          return;
        }
        setApiKey(key);
        closeKeyModal();
        showToast("تم حفظ المفتاح لهذه الجلسة.", "success");
        await loadAll();
        await startEventStream();
      } catch (error) {
        if (errorElement) errorElement.textContent = "تعذر الاتصال بالخادم.";
      }
    });

    $("auth-modal")?.addEventListener("click", (event) => {
      if (event.target === $("auth-modal")) closeKeyModal();
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeKeyModal();
    });

    $("filter-severity")?.addEventListener("change", () => void loadThreats());
    $("filter-source")?.addEventListener("change", () => void loadThreats());
    $("filter-origin")?.addEventListener("change", () => void loadThreats());
    $("btn-refresh-alerts")?.addEventListener("click", () => void loadThreats());
    $("search-alerts")?.addEventListener("input", () => {
      if (state.searchTimer) window.clearTimeout(state.searchTimer);
      state.searchTimer = window.setTimeout(() => renderThreats(state.threats), 200);
    });
  }

  async function loadConfig() {
    const response = await fetch("/api/config");
    if (!response.ok) throw new Error(`تعذر تحميل الإعدادات (HTTP ${response.status})`);
    state.config = await response.json();
    const demo = Boolean(state.config.demo_mode);
    const banner = $("demo-mode-banner");
    if (banner) banner.hidden = !demo;
    setText("data-mode-label", demo ? "DEMO (محاكاة)" : "LIVE");
    setText("asset-policy-badge", demo ? "نطاقات اختبار فقط" : "نطاقات عامة");
    const classification = $("report-classification");
    if (classification) {
      classification.textContent = `TLP:CLEAR · ${demo ? "DEMO" : "PRODUCTION"} · بيانات من قاعدة البيانات`;
    }
    if (state.config.auth_required && !getApiKey()) {
      openKeyModal("أدخل مفتاح API للبدء. المفتاح موجود في .env وليس داخل كود الواجهة.");
    }
  }

  async function boot() {
    state.audio = new TacticalAudio();
    const canvas = $("threat-radar-canvas");
    if (canvas) state.radar = new ThreatRadar(canvas);
    startClock();
    bindEvents();
    setFeedStatus(false);
    appendLog("SYSTEM", "تم تحميل الواجهة. بانتظار مفتاح API وقناة الأحداث.", "info");
    try {
      await loadConfig();
    } catch (error) {
      showToast(errorText(error), "critical");
    }
    if (state.config && (!state.config.auth_required || getApiKey())) {
      await loadAll();
      await startEventStream();
    }
    if (state.pollTimer) window.clearInterval(state.pollTimer);
    state.pollTimer = window.setInterval(() => {
      if (!state.config?.auth_required || getApiKey()) void loadAll();
    }, 30000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => void boot());
  } else {
    void boot();
  }
})();

