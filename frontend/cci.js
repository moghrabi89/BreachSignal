"use strict";

(() => {
  const KEY = "breachsignal_api_key";
  const byId = (id) => document.getElementById(id);

  function apiKey() {
    try {
      return window.sessionStorage.getItem(KEY) || "";
    } catch (error) {
      return "";
    }
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    const token = apiKey();
    if (token) headers.set("X-API-Key", token);
    const response = await fetch(path, { ...options, headers });
    let payload = null;
    try {
      payload = await response.json();
    } catch (error) {
      payload = null;
    }
    if (!response.ok) {
      const message = payload && payload.detail ? payload.detail : "HTTP " + response.status;
      throw new Error(message);
    }
    return payload;
  }

  function setText(id, value) {
    const element = byId(id);
    if (element) element.textContent = String(value);
  }

  function cell(value) {
    const td = document.createElement("td");
    td.textContent = String(value === null || value === undefined || value === "" ? "—" : value);
    return td;
  }

  function badge(value) {
    const span = document.createElement("span");
    span.className = "badge";
    span.textContent = String(value || "UNKNOWN");
    return span;
  }

  function renderSources(payload) {
    const body = byId("cci-source-body");
    const state = byId("cci-source-state");
    if (!body || !state) return;
    body.replaceChildren();
    const items = payload && Array.isArray(payload.items) ? payload.items : [];
    if (!items.length) {
      state.textContent = "لا توجد مصادر مسجلة بعد.";
      state.className = "form-note";
      return;
    }
    state.textContent = "تمت القراءة من SQLite بنجاح.";
    state.className = "form-note text-emerald";
    items.forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(item.name));
      tr.appendChild(cell(item.source_type));
      tr.appendChild(cell(item.access_class));
      tr.appendChild(cell(item.canonical_reference));
      const health = document.createElement("td");
      health.appendChild(badge(item.health_state));
      tr.appendChild(health);
      const freshness = document.createElement("td");
      freshness.appendChild(badge(item.freshness_state));
      tr.appendChild(freshness);
      const policy = document.createElement("td");
      policy.appendChild(badge(item.policy_decision));
      tr.appendChild(policy);
      tr.appendChild(cell(item.last_successful_read_at));
      body.appendChild(tr);
    });
  }

  function renderCapabilities(payload) {
    const body = byId("cci-capability-body");
    const state = byId("cci-ontology-state");
    if (!body || !state) return;
    body.replaceChildren();
    const items = payload && Array.isArray(payload.items) ? payload.items : [];
    if (!items.length) {
      state.textContent = "لا توجد عناصر ontology مطابقة للتصفية.";
      state.className = "form-note";
      return;
    }
    state.textContent = "Ontology readback من SQLite: " + String(items.length) + " عنصر.";
    state.className = "form-note text-emerald";
    items.forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(item.id));
      tr.appendChild(cell(item.canonical_name));
      tr.appendChild(cell(item.version));
      tr.appendChild(cell(item.ovp_class_id));
      tr.appendChild(cell(item.parent_id || "ROOT"));
      tr.appendChild(cell((item.aliases || []).join(" · ")));
      tr.appendChild(cell(item.behavior_scope));
      body.appendChild(tr);
    });
  }

  function capabilityPath() {
    const filter = byId("cci-ontology-filter");
    const selected = filter ? String(filter.value || "") : "";
    const query = selected ? "?ovp_class_id=" + encodeURIComponent(selected) : "";
    return "/api/cci/capabilities" + query;
  }

  function renderSummary(summary) {
    setText("cci-total-sources", summary.total_sources || 0);
    setText("cci-current-sources", (summary.by_freshness_state || {}).CURRENT || 0);
    setText("cci-stale-sources", (summary.by_freshness_state || {}).STALE || 0);
    setText("cci-unavailable-sources", (summary.by_health_state || {}).UNAVAILABLE || 0);
    setText("cci-schema-version", "SQLite v" + String(summary.schema_version || "—"));
  }

  async function load() {
    const state = byId("cci-source-state");
    if (state) {
      state.textContent = "جارٍ تحميل سجل المصادر...";
      state.className = "form-note";
    }
    try {
      const [summary, sources, capabilities, roots, me] = await Promise.all([
        api("/api/cci/summary"),
        api("/api/cci/sources?limit=100&offset=0"),
        api(capabilityPath()),
        api("/api/cci/capabilities?roots_only=true&limit=100"),
        api("/api/me"),
      ]);
      renderSummary(summary);
      renderSources(sources);
      renderCapabilities(capabilities);
      setText("cci-root-count", String(roots.total || 0) + " OVP roots");
      const form = byId("cci-source-form");
      const hint = byId("cci-admin-hint");
      const admin = Boolean(me && me.capabilities && me.capabilities.admin);
      if (form) form.hidden = !admin;
      if (hint) {
        hint.textContent = admin
          ? "التسجيل Admin-only؛ التسجيل لا يعني أن المصدر تم التحقق منه."
          : "العرض متاح؛ إضافة المصادر تتطلب صلاحية Admin.";
      }
    } catch (error) {
      if (state) {
        state.textContent = "تعذر تحميل سجل CCI: " + String(error.message || error);
        state.className = "form-error";
      }
    }
  }

  async function submit(event) {
    event.preventDefault();
    const form = event.currentTarget;
    if (!window.confirm("تسجيل هذا المصدر في CCI؟ التسجيل يحفظ metadata فقط ولا يثبت صحة المصدر.")) {
      return;
    }
    const payload = {
      name: byId("cci-source-name").value,
      source_type: byId("cci-source-type").value,
      access_class: byId("cci-access-class").value,
      canonical_reference: byId("cci-source-reference").value,
      license_identifier: byId("cci-license-identifier").value,
      provenance: byId("cci-provenance").value,
      notes: byId("cci-source-notes").value,
    };
    const state = byId("cci-source-state");
    try {
      await api("/api/cci/sources", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      form.reset();
      if (state) {
        state.textContent = "تم تسجيل المصدر وحفظ revision أولي.";
        state.className = "form-note text-emerald";
      }
      await load();
    } catch (error) {
      if (state) {
        state.textContent = "فشل التسجيل: " + String(error.message || error);
        state.className = "form-error";
      }
    }
  }

  function bind() {
    const tab = byId("tab-btn-cci");
    if (tab) tab.addEventListener("click", () => void load());
    const refresh = byId("btn-refresh-cci");
    if (refresh) refresh.addEventListener("click", () => void load());
    const form = byId("cci-source-form");
    if (form) form.addEventListener("submit", submit);
    const ontologyFilter = byId("cci-ontology-filter");
    if (ontologyFilter) ontologyFilter.addEventListener("change", () => void load());
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bind);
  } else {
    bind();
  }
})();
