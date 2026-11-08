"use strict";

(() => {
  const KEY = "breachsignal_api_key";
  const byId = (id) => document.getElementById(id);
  let scoreItemsCache = [];
  let loadEpoch = 0;

  const POSITIVE_STATES = new Set([
    "CURRENT", "HEALTHY", "ALLOW", "PASS", "COMPLETE", "PARITY", "SUPERIOR",
    "REPRODUCED", "REPRODUCED_BENCHMARK", "REPRODUCED_EVIDENCE",
    "APPROVED_FOR_ROADMAP", "CLOSED_VERIFIED"
  ]);
  const WARNING_STATES = new Set([
    "STALE", "PARTIAL", "UNVERIFIED", "UNKNOWN_UNVERIFIED", "MARKETING_CLAIM",
    "INFERRED_BEHAVIOR", "SINGLE_RUN", "NOT_TESTED", "DEFERRED",
    "BLOCKED_UNVERIFIED", "POLICY_BLOCKED", "BLOCKED", "NO_YIELD"
  ]);
  const DANGER_STATES = new Set([
    "UNAVAILABLE", "CONTRADICTED", "OPEN", "REJECTED", "CLOSED_STALE",
    "FAILED", "ERROR", "MISMATCH"
  ]);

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

  function stateClass(value) {
    const normalized = String(value || "UNKNOWN").toUpperCase();
    if (POSITIVE_STATES.has(normalized)) return "cci-state-positive";
    if (WARNING_STATES.has(normalized)) return "cci-state-warning";
    if (DANGER_STATES.has(normalized)) return "cci-state-danger";
    return "cci-state-neutral";
  }

  function badge(value) {
    const normalized = String(value || "UNKNOWN");
    const span = document.createElement("span");
    span.className = "badge " + stateClass(normalized);
    span.dataset.state = normalized;
    span.setAttribute("aria-label", "State: " + normalized);
    span.textContent = normalized;
    return span;
  }

  function stateCell(value) {
    const td = document.createElement("td");
    td.appendChild(badge(value));
    return td;
  }

  function setWorkspaceState(kind, message, loadMs = null) {
    const state = byId("cci-workspace-state");
    if (!state) return;
    state.dataset.state = kind;
    state.className = "cci-workspace-state cci-workspace-state-" + kind;
    if (loadMs !== null) state.dataset.loadMs = String(loadMs);
    else delete state.dataset.loadMs;
    state.textContent = message;
  }

  async function readSafe(key, path, fallback) {
    try {
      return { key, ok: true, value: await api(path), error: "" };
    } catch (error) {
      return {
        key,
        ok: false,
        value: fallback,
        error: String(error && error.message ? error.message : error),
      };
    }
  }

  function attentionItem(label, value, state, detail) {
    const li = document.createElement("li");
    li.className = "cci-attention-item " + stateClass(state);
    li.dataset.state = state;
    const header = document.createElement("div");
    header.className = "cci-attention-item-header";
    const title = document.createElement("strong");
    title.textContent = label;
    header.appendChild(title);
    header.appendChild(badge(state));
    const count = document.createElement("span");
    count.className = "cci-attention-count";
    count.textContent = String(value);
    header.appendChild(count);
    li.appendChild(header);
    const note = document.createElement("p");
    note.textContent = detail;
    li.appendChild(note);
    return li;
  }

  function renderWorkspaceOverview(context, failures) {
    const summary = context.summary || {};
    const evidence = context.evidence || { items: [], total: 0 };
    const mappingSummary = context.mappingSummary || {};
    const mappings = context.mappings || { items: [] };
    const benchmarkSummary = context.benchmarkSummary || {};
    const scoreSummary = context.scoreSummary || {};
    const deltaSummary = context.deltaSummary || {};
    const roadmapSummary = context.roadmapSummary || {};

    setText("cci-overview-sources", summary.total_sources || 0);
    setText("cci-overview-evidence", evidence.total || 0);
    setText("cci-overview-mappings", mappingSummary.total_mappings || 0);
    setText("cci-overview-benchmarks", benchmarkSummary.total_runs || 0);
    setText("cci-overview-deltas", deltaSummary.material_deltas || 0);
    setText("cci-overview-candidates", roadmapSummary.total_candidates || 0);
    setText("cci-flow-sources", summary.total_sources || 0);
    setText("cci-flow-evidence", evidence.total || 0);
    setText("cci-flow-mappings", mappingSummary.active_mappings || 0);
    setText("cci-flow-benchmarks", benchmarkSummary.total_runs || 0);
    setText("cci-flow-deltas", deltaSummary.material_deltas || 0);
    setText("cci-flow-candidates", roadmapSummary.total_candidates || 0);

    const attention = byId("cci-attention-list");
    if (!attention) return;
    attention.replaceChildren();

    const mappingCounts = mappingSummary.by_verdict || {};
    const mappingItems = Array.isArray(mappings.items) ? mappings.items : [];
    const evidenceItems = Array.isArray(evidence.items) ? evidence.items : [];
    const signals = [
      {
        label: "Unavailable sources",
        value: (summary.by_health_state || {}).UNAVAILABLE || 0,
        state: "UNAVAILABLE",
        detail: "تعطل المصدر لا يثبت غياب capability ويحتاج revalidation."
      },
      {
        label: "Stale evidence / sources",
        value: ((summary.by_freshness_state || {}).STALE || 0)
          + evidenceItems.filter((item) => item.freshness_state === "STALE").length,
        state: "STALE",
        detail: "الدليل القديم يخفض الثقة ولا يتحول إلى absence."
      },
      {
        label: "Partial / unverified mappings",
        value: (mappingCounts.PARTIAL || 0) + (mappingCounts.UNVERIFIED || 0),
        state: "UNVERIFIED",
        detail: "الحكم غير المكتمل يبقى ظاهراً ولا يُخفى داخل aggregate."
      },
      {
        label: "Open contradictions",
        value: mappingItems.filter((item) => item.material_contradiction_open).length,
        state: "CONTRADICTED",
        detail: "التناقض المفتوح يسبق التوسّع أو الالتزام بقرار comparative."
      },
      {
        label: "Benchmark mismatches",
        value: benchmarkSummary.expectation_mismatches || 0,
        state: "MISMATCH",
        detail: "اختلاف fixture لا يعني superiority عامة؛ النتيجة scoped."
      },
      {
        label: "Critical score blockers",
        value: scoreSummary.blocked_critical_scores || 0,
        state: "BLOCKED_UNVERIFIED",
        detail: "لا aggregate مكتمل عند بقاء بُعد حرج غير متحقق."
      },
      {
        label: "Policy-blocked candidates",
        value: roadmapSummary.policy_blocked || 0,
        state: "POLICY_BLOCKED",
        detail: "PolicyGate يحجب roadmap commitment ولا يمنح execution authority."
      },
    ];

    const activeSignals = signals.filter((item) => Number(item.value || 0) > 0);
    if (!activeSignals.length && !failures.length) {
      attention.appendChild(attentionItem(
        "No active attention signal",
        0,
        "CURRENT",
        "الـreadback الحالي لا يحتوي stale/unverified/contradicted/policy-blocked signal."
      ));
    } else {
      activeSignals.forEach((item) => {
        attention.appendChild(attentionItem(
          item.label, item.value, item.state, item.detail
        ));
      });
      if (failures.length) {
        attention.appendChild(attentionItem(
          "Partial readback",
          failures.length,
          "UNVERIFIED",
          "بعض مسارات القراءة فشلت؛ الواجهة تحفظ ما تم التحقق منه ولا تفترض بقية الحالة."
        ));
      }
    }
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

  function replaceOptions(selectId, items, valueOf, labelOf) {
    const select = byId(selectId);
    if (!select) return;
    const current = select.value;
    select.replaceChildren();
    items.forEach((item) => {
      const option = document.createElement("option");
      option.value = String(valueOf(item));
      option.textContent = String(labelOf(item));
      select.appendChild(option);
    });
    if (current && Array.from(select.options).some((option) => option.value === current)) {
      select.value = current;
    }
  }

  function populateEvidenceSelectors(sources, capabilities) {
    replaceOptions(
      "cci-evidence-source",
      sources.items || [],
      (item) => item.id,
      (item) => item.name + " · " + item.access_class
    );
    replaceOptions(
      "cci-evidence-capability",
      capabilities.items || [],
      (item) => item.id,
      (item) => item.id + " · " + item.canonical_name
    );
  }

  function renderEvidence(payload, graph) {
    const body = byId("cci-evidence-body");
    const state = byId("cci-evidence-state");
    if (!body || !state) return;
    body.replaceChildren();
    const items = payload && Array.isArray(payload.items) ? payload.items : [];
    setText("cci-evidence-total", String(payload.total || 0) + " evidence");
    setText("cci-evidence-count", payload.total || 0);
    setText(
      "cci-redacted-count",
      items.filter((item) => Number(item.redaction_count || 0) > 0).length
    );
    setText(
      "cci-evidence-stale-count",
      items.filter((item) => item.freshness_state === "STALE").length
    );
    setText(
      "cci-evidence-edge-count",
      graph && Array.isArray(graph.edges) ? graph.edges.length : 0
    );

    if (!items.length) {
      state.textContent = "لا توجد أدلة CCI مستوردة بعد.";
      state.className = "form-note";
      return;
    }
    state.textContent = "Evidence readback من SQLite: " + String(items.length) + " عنصر.";
    state.className = "form-note text-emerald";
    items.forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(item.id));
      tr.appendChild(stateCell(item.classification));
      tr.appendChild(cell(item.capability_id));
      tr.appendChild(cell(item.source_reference));
      tr.appendChild(cell(String(item.confidence) + " / " + item.confidence_band));
      tr.appendChild(stateCell(item.freshness_state));
      const contradiction = document.createElement("td");
      contradiction.appendChild(badge(item.contradiction_state));
      tr.appendChild(contradiction);
      tr.appendChild(cell(item.safe_excerpt));
      tr.appendChild(cell(String(item.content_sha256 || "").slice(0, 16) + "…"));
      body.appendChild(tr);
    });
  }

  function mappingPath() {
    const filter = byId("cci-mapping-filter");
    const selected = filter ? String(filter.value || "") : "";
    const query = new URLSearchParams();
    query.set("active_only", "true");
    query.set("limit", "100");
    query.set("offset", "0");
    if (selected) query.set("verdict", selected);
    return "/api/cci/mappings?" + query.toString();
  }

  function renderMappings(summary, payload) {
    const body = byId("cci-mapping-body");
    const state = byId("cci-mapping-state");
    if (!body || !state) return;
    body.replaceChildren();
    const counts = (summary && summary.by_verdict) || {};
    setText("cci-mapping-total", String((summary && summary.total_mappings) || 0) + " mappings");
    setText("cci-active-mappings", (summary && summary.active_mappings) || 0);
    setText("cci-parity-count", counts.PARITY || 0);
    setText("cci-gap-count", counts.GAP || 0);
    setText("cci-unverified-count", counts.UNVERIFIED || 0);

    const items = payload && Array.isArray(payload.items) ? payload.items : [];
    if (!items.length) {
      state.textContent = "لا توجد mappings مطابقة للتصفية.";
      state.className = "form-note";
      return;
    }
    state.textContent = "Capability Matrix readback من SQLite: " + String(items.length) + " mapping.";
    state.className = "form-note text-emerald";
    items.forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(
        item.reference_capability.id + " · " + item.reference_capability.canonical_name
      ));
      tr.appendChild(cell(
        (item.breachsignal_capabilities || [])
          .map((capability) => capability.id + " · " + capability.canonical_name)
          .join(" | ")
      ));
      const verdict = document.createElement("td");
      verdict.appendChild(badge(item.verdict));
      tr.appendChild(verdict);
      tr.appendChild(cell(String(item.confidence) + " / " + item.confidence_band));
      tr.appendChild(stateCell(item.freshness_state));
      tr.appendChild(stateCell(item.material_contradiction_open ? "OPEN" : "NONE"));
      tr.appendChild(cell(
        String((item.supporting_evidence_ids || []).length)
        + " support / "
        + String((item.contradicting_evidence_ids || []).length)
        + " contradict"
      ));
      const next = item.enrichment_plan && item.enrichment_plan.length
        ? item.enrichment_plan[0].action + " · " + item.enrichment_plan[0].rule_id
        : "No enrichment required";
      tr.appendChild(cell(next));
      body.appendChild(tr);
    });
  }

  function renderBenchmarks(summary, definitions, runs) {
    const definitionBody = byId("cci-benchmark-definition-body");
    const runBody = byId("cci-benchmark-run-body");
    const state = byId("cci-benchmark-state");
    if (!definitionBody || !runBody || !state) return;
    definitionBody.replaceChildren();
    runBody.replaceChildren();

    setText("cci-benchmark-definition-count", (summary && summary.total_definitions) || 0);
    setText("cci-benchmark-run-count", (summary && summary.total_runs) || 0);
    setText("cci-benchmark-reproducible-count", (summary && summary.reproducible_runs) || 0);
    setText("cci-benchmark-mismatch-count", (summary && summary.expectation_mismatches) || 0);

    const definitionItems = definitions && Array.isArray(definitions.items)
      ? definitions.items : [];
    definitionItems.forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(item.name));
      tr.appendChild(cell(item.dimension));
      tr.appendChild(cell(item.fixture_id + "@" + item.fixture_version));
      tr.appendChild(cell(item.direction));
      tr.appendChild(cell(String(item.tolerance) + " " + (item.unit || "")));
      tr.appendChild(cell(item.expected_outcome));
      tr.appendChild(cell(String(item.fixture_sha256 || "").slice(0, 16) + "…"));
      definitionBody.appendChild(tr);
    });

    const runItems = runs && Array.isArray(runs.items) ? runs.items : [];
    runItems.forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(item.id));
      tr.appendChild(cell(item.benchmark_id));
      const outcome = document.createElement("td");
      outcome.appendChild(badge(item.result && item.result.outcome));
      tr.appendChild(outcome);
      tr.appendChild(cell(
        String(item.result.reference_value) + " → " + String(item.result.breachsignal_value)
      ));
      tr.appendChild(stateCell(item.reproducible ? "REPRODUCED" : "FIRST_RUN"));
      tr.appendChild(stateCell(item.status));
      tr.appendChild(cell(String(item.result_sha256 || "").slice(0, 16) + "…"));
      runBody.appendChild(tr);
    });

    state.textContent = definitionItems.length || runItems.length
      ? "Benchmark Registry readback من SQLite ناجح."
      : "لا توجد benchmark definitions/runs بعد.";
    state.className = definitionItems.length || runItems.length
      ? "form-note text-emerald" : "form-note";

    replaceOptions(
      "cci-benchmark-run-definition",
      definitionItems,
      (item) => item.id,
      (item) => item.name + " · " + item.fixture_id + "@" + item.fixture_version
    );
  }

  function populateBenchmarkCapabilities(capabilities) {
    const items = capabilities && Array.isArray(capabilities.items)
      ? capabilities.items : [];
    replaceOptions(
      "cci-benchmark-reference-capability",
      items.filter((item) => !item.immutable_ovp_root),
      (item) => item.id,
      (item) => item.id + " · " + item.canonical_name
    );
    replaceOptions(
      "cci-benchmark-breachsignal-capability",
      items.filter((item) => item.immutable_ovp_root),
      (item) => item.id,
      (item) => item.id + " · " + item.canonical_name
    );
  }

  function parseSamples(id) {
    return byId(id).value
      .split(",")
      .map((value) => Number(value.trim()))
      .filter((value) => Number.isFinite(value));
  }

  function renderScoreDimensions(scoreId) {
    const body = byId("cci-score-dimension-body");
    if (!body) return;
    body.replaceChildren();
    const score = scoreItemsCache.find((item) => item.id === scoreId)
      || scoreItemsCache[0];
    if (!score) return;
    (score.dimensions || []).forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(item.dimension));
      const status = document.createElement("td");
      status.appendChild(badge(item.status));
      tr.appendChild(status);
      tr.appendChild(cell(item.score === null ? "WITHHELD" : item.score));
      tr.appendChild(cell(item.weight));
      const confidence = document.createElement("td");
      const confidenceText = document.createElement("span");
      confidenceText.textContent = String(item.confidence) + " / ";
      confidence.appendChild(confidenceText);
      confidence.appendChild(badge(item.freshness_state));
      tr.appendChild(confidence);
      tr.appendChild(cell(item.critical ? "CRITICAL" : "STANDARD"));
      tr.appendChild(cell(String((item.evidence_ids || []).length)));
      tr.appendChild(cell((item.benchmark_run_ids || []).join(" · ")));
      tr.appendChild(cell(item.explanation));
      body.appendChild(tr);
    });
  }

  function renderScores(summary, payload, mappings) {
    const body = byId("cci-score-body");
    const state = byId("cci-score-state");
    if (!body || !state) return;
    body.replaceChildren();
    const counts = (summary && summary.by_state) || {};
    const regressions = (summary && summary.by_regression) || {};
    setText("cci-score-count", (summary && summary.total_scores) || 0);
    setText("cci-score-complete-count", counts.COMPLETE || 0);
    setText(
      "cci-score-blocked-count",
      (summary && summary.blocked_critical_scores) || 0
    );
    setText("cci-score-regressed-count", regressions.REGRESSED || 0);

    scoreItemsCache = payload && Array.isArray(payload.items)
      ? payload.items : [];
    scoreItemsCache.forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(item.id));
      tr.appendChild(cell(item.mapping_id));
      const scoreState = document.createElement("td");
      scoreState.appendChild(badge(item.score_state));
      tr.appendChild(scoreState);
      tr.appendChild(cell(
        item.aggregate_score === null ? "WITHHELD" : item.aggregate_score
      ));
      tr.appendChild(cell(Math.round(Number(item.coverage_ratio || 0) * 100) + "%"));
      tr.appendChild(cell((item.critical_blockers || []).join(" · ")));
      tr.appendChild(stateCell(
        item.snapshot && item.snapshot.regression_state
          ? item.snapshot.regression_state
          : "UNKNOWN"
      ));
      body.appendChild(tr);
    });

    const mappingItems = mappings && Array.isArray(mappings.items)
      ? mappings.items : [];
    replaceOptions(
      "cci-score-mapping",
      mappingItems,
      (item) => item.id,
      (item) => item.id + " · " + item.verdict
    );
    replaceOptions(
      "cci-score-detail-select",
      scoreItemsCache,
      (item) => item.id,
      (item) => item.id + " · " + item.score_state
    );
    renderScoreDimensions(
      byId("cci-score-detail-select")
        ? byId("cci-score-detail-select").value
        : ""
    );

    state.textContent = scoreItemsCache.length
      ? "Comparative scoring readback من SQLite ناجح."
      : "لا توجد score snapshots بعد.";
    state.className = scoreItemsCache.length
      ? "form-note text-emerald" : "form-note";
  }

  function renderDeltas(summary, payload) {
    const body = byId("cci-delta-body");
    const state = byId("cci-delta-state");
    if (!body || !state) return;
    body.replaceChildren();
    setText("cci-delta-material-count", (summary && summary.material_deltas) || 0);
    setText(
      "cci-delta-revalidation-count",
      (summary && summary.scheduled_revalidations) || 0
    );
    setText(
      "cci-delta-saturation-count",
      (summary && summary.saturation_markers) || 0
    );
    setText("cci-delta-total-count", (summary && summary.total_deltas) || 0);
    const items = payload && Array.isArray(payload.items) ? payload.items : [];
    items.forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(item.delta_type));
      tr.appendChild(cell(
        item.source_id || item.evidence_id || item.mapping_id
        || item.score_id || item.snapshot_id || "SYSTEM"
      ));
      tr.appendChild(stateCell(item.material ? "MATERIAL" : "NO_YIELD"));
      tr.appendChild(cell(item.revalidation_rule_id || "—"));
      tr.appendChild(cell(item.revalidation_due_at || "—"));
      const saturation = document.createElement("td");
      saturation.appendChild(badge(item.saturation_state));
      tr.appendChild(saturation);
      tr.appendChild(cell(item.reason));
      body.appendChild(tr);
    });
    state.textContent = items.length
      ? "Material Delta Timeline readback من SQLite ناجح."
      : "لا توجد material deltas بعد.";
    state.className = items.length ? "form-note text-emerald" : "form-note";
  }

  function renderRoadmap(summary, payload) {
    const body = byId("cci-roadmap-body");
    const state = byId("cci-roadmap-state");
    if (!body || !state) return;
    body.replaceChildren();

    const total = (summary && summary.total_candidates) || 0;
    const approved = (summary && summary.approved_for_roadmap) || 0;
    const blocked = (summary && summary.policy_blocked) || 0;
    const execution = (summary && summary.implementation_authorized_count) || 0;
    setText("cci-roadmap-count", total);
    setText("cci-roadmap-approved-count", approved);
    setText("cci-roadmap-blocked-count", blocked);
    setText("cci-roadmap-execution-count", execution);

    const items = payload && Array.isArray(payload.items) ? payload.items : [];
    items.forEach((item) => {
      const tr = document.createElement("tr");
      tr.appendChild(cell(item.subject_key));
      const verdict = document.createElement("td");
      verdict.appendChild(badge(item.verdict));
      tr.appendChild(verdict);
      tr.appendChild(cell(item.priority_score));
      tr.appendChild(cell(item.impact_score));
      tr.appendChild(cell(String(item.confidence) + " / " + item.confidence_band));
      tr.appendChild(stateCell(item.reproducibility_state));
      tr.appendChild(cell(item.estimated_cost_score));
      tr.appendChild(cell(item.risk_score));
      const policy = document.createElement("td");
      policy.appendChild(badge(item.policy_state));
      tr.appendChild(policy);
      const status = document.createElement("td");
      status.appendChild(badge(item.status));
      tr.appendChild(status);
      tr.appendChild(cell(item.implementation_authorized ? "ERROR" : "NO"));
      tr.appendChild(cell(String((item.decisions || []).length)));
      body.appendChild(tr);
    });

    const actionable = items.filter((item) =>
      ["PENDING_REVIEW", "POLICY_BLOCKED", "DEFERRED"].includes(item.status)
    );
    replaceOptions(
      "cci-roadmap-decision-candidate",
      actionable,
      (item) => item.id,
      (item) => item.id + " · " + item.status + " · " + item.policy_state
    );

    if (execution !== 0) {
      state.textContent = "Invariant violation: implementation authorization must remain zero.";
      state.className = "form-error";
    } else if (items.length) {
      state.textContent = "Roadmap Queue readback ناجح؛ جميع المرشحين planning-only.";
      state.className = "form-note text-emerald";
    } else {
      state.textContent = "لا توجد roadmap candidates بعد.";
      state.className = "form-note";
    }
  }

  function renderSummary(summary) {
    setText("cci-total-sources", summary.total_sources || 0);
    setText("cci-current-sources", (summary.by_freshness_state || {}).CURRENT || 0);
    setText("cci-stale-sources", (summary.by_freshness_state || {}).STALE || 0);
    setText("cci-unavailable-sources", (summary.by_health_state || {}).UNAVAILABLE || 0);
    setText("cci-schema-version", "SQLite v" + String(summary.schema_version || "—"));
  }

  async function loadOntologyView() {
    const state = byId("cci-ontology-state");
    if (state) {
      state.textContent = "جارٍ تحديث ontology filter...";
      state.className = "form-note";
    }
    const result = await readSafe(
      "filteredCapabilities",
      capabilityPath(),
      { items: [], total: 0 }
    );
    if (result.ok) renderCapabilities(result.value);
    else if (state) {
      state.textContent = "تعذر تحديث ontology: " + result.error;
      state.className = "form-error";
    }
  }

  async function loadMappingView() {
    const state = byId("cci-mapping-state");
    if (state) {
      state.textContent = "جارٍ تحديث Capability Matrix...";
      state.className = "form-note";
    }
    const [summaryResult, mappingResult] = await Promise.all([
      readSafe("mappingSummary", "/api/cci/mappings/summary", {
        total_mappings: 0, active_mappings: 0, by_verdict: {}
      }),
      readSafe("mappings", mappingPath(), { items: [], total: 0 }),
    ]);
    renderMappings(summaryResult.value, mappingResult.value);
    if (!summaryResult.ok || !mappingResult.ok) {
      if (state) {
        state.textContent = "Capability Matrix readback جزئي؛ تعذر أحد مسارات القراءة.";
        state.className = "form-error";
      }
    }
  }

  async function load() {
    const epoch = ++loadEpoch;
    const startedAt = performance.now();
    const sourceState = byId("cci-source-state");
    const evidenceState = byId("cci-evidence-state");
    setWorkspaceState("loading", "جارٍ تحميل CCI Intelligence من SQLite/API...");
    if (sourceState) {
      sourceState.textContent = "جارٍ تحميل سجل المصادر...";
      sourceState.className = "form-note";
    }
    if (evidenceState) {
      evidenceState.textContent = "جارٍ تحميل Evidence Inspector...";
      evidenceState.className = "form-note";
    }

    const reads = await Promise.all([
      readSafe("summary", "/api/cci/summary", {
        total_sources: 0, schema_version: "—", by_freshness_state: {}, by_health_state: {}
      }),
      readSafe("sources", "/api/cci/sources?limit=100&offset=0", { items: [], total: 0 }),
      readSafe("filteredCapabilities", capabilityPath(), { items: [], total: 0 }),
      readSafe("allCapabilities", "/api/cci/capabilities?limit=200&offset=0", { items: [], total: 0 }),
      readSafe("roots", "/api/cci/capabilities?roots_only=true&limit=100", { items: [], total: 0 }),
      readSafe("evidence", "/api/cci/evidence?limit=100&offset=0", { items: [], total: 0 }),
      readSafe("graph", "/api/cci/evidence/graph?limit=200", { edges: [] }),
      readSafe("mappingSummary", "/api/cci/mappings/summary", {
        total_mappings: 0, active_mappings: 0, by_verdict: {}
      }),
      readSafe("mappings", mappingPath(), { items: [], total: 0 }),
      readSafe("benchmarkSummary", "/api/cci/benchmarks/summary", {
        total_definitions: 0, total_runs: 0, reproducible_runs: 0, expectation_mismatches: 0
      }),
      readSafe("benchmarkDefinitions", "/api/cci/benchmarks?limit=100&offset=0", {
        items: [], total: 0
      }),
      readSafe("benchmarkRuns", "/api/cci/benchmarks/runs?limit=100&offset=0", {
        items: [], total: 0
      }),
      readSafe("scoreSummary", "/api/cci/scores/summary", {
        total_scores: 0, blocked_critical_scores: 0, by_state: {}, by_regression: {}
      }),
      readSafe("scores", "/api/cci/scores?limit=100&offset=0", { items: [], total: 0 }),
      readSafe("deltaSummary", "/api/cci/deltas/summary", {
        total_deltas: 0, material_deltas: 0, scheduled_revalidations: 0, saturation_markers: 0
      }),
      readSafe("deltas", "/api/cci/deltas?limit=100&offset=0", { items: [], total: 0 }),
      readSafe("roadmapSummary", "/api/cci/roadmap-candidates/summary", {
        total_candidates: 0, approved_for_roadmap: 0, policy_blocked: 0,
        implementation_authorized_count: 0
      }),
      readSafe("roadmapCandidates", "/api/cci/roadmap-candidates?limit=100&offset=0", {
        items: [], total: 0
      }),
      readSafe("me", "/api/me", { capabilities: { admin: false } }),
    ]);

    if (epoch !== loadEpoch) return;

    const values = Object.fromEntries(reads.map((item) => [item.key, item.value]));
    const failures = reads.filter((item) => !item.ok);
    renderSummary(values.summary);
    renderSources(values.sources);
    renderCapabilities(values.filteredCapabilities);
    renderEvidence(values.evidence, values.graph);
    renderMappings(values.mappingSummary, values.mappings);
    renderBenchmarks(
      values.benchmarkSummary, values.benchmarkDefinitions, values.benchmarkRuns
    );
    renderScores(values.scoreSummary, values.scores, values.mappings);
    renderDeltas(values.deltaSummary, values.deltas);
    renderRoadmap(values.roadmapSummary, values.roadmapCandidates);
    renderWorkspaceOverview(values, failures);
    populateEvidenceSelectors(values.sources, values.allCapabilities);
    populateBenchmarkCapabilities(values.allCapabilities);
    setText("cci-root-count", String(values.roots.total || 0) + " OVP roots");

    const panelStateByKey = {
      sources: "cci-source-state",
      filteredCapabilities: "cci-ontology-state",
      allCapabilities: "cci-ontology-state",
      roots: "cci-ontology-state",
      evidence: "cci-evidence-state",
      graph: "cci-evidence-state",
      mappingSummary: "cci-mapping-state",
      mappings: "cci-mapping-state",
      benchmarkSummary: "cci-benchmark-state",
      benchmarkDefinitions: "cci-benchmark-state",
      benchmarkRuns: "cci-benchmark-state",
      scoreSummary: "cci-score-state",
      scores: "cci-score-state",
      deltaSummary: "cci-delta-state",
      deltas: "cci-delta-state",
      roadmapSummary: "cci-roadmap-state",
      roadmapCandidates: "cci-roadmap-state",
    };
    const failedStateIds = new Set();
    failures.forEach((failure) => {
      const stateId = panelStateByKey[failure.key];
      if (!stateId || failedStateIds.has(stateId)) return;
      const panelState = byId(stateId);
      if (panelState) {
        panelState.textContent = "Readback جزئي: " + failure.error;
        panelState.className = "form-error";
        failedStateIds.add(stateId);
      }
    });

    const me = values.me;
    const admin = Boolean(me && me.capabilities && me.capabilities.admin);
      const sourceForm = byId("cci-source-form");
      const sourceHint = byId("cci-admin-hint");
      const evidenceForm = byId("cci-evidence-form");
      const evidenceHint = byId("cci-evidence-admin-hint");
      const benchmarkDefinitionForm = byId("cci-benchmark-definition-form");
      const benchmarkRunForm = byId("cci-benchmark-run-form");
      const benchmarkHint = byId("cci-benchmark-admin-hint");
      const scoreForm = byId("cci-score-form");
      const scoreHint = byId("cci-score-admin-hint");
      const freshnessForm = byId("cci-freshness-form");
      const freshnessHint = byId("cci-freshness-admin-hint");
      const roadmapGenerateForm = byId("cci-roadmap-generate-form");
      const roadmapDecisionForm = byId("cci-roadmap-decision-form");
      const roadmapHint = byId("cci-roadmap-admin-hint");
      if (sourceForm) sourceForm.hidden = !admin;
      if (evidenceForm) evidenceForm.hidden = !admin;
      if (benchmarkDefinitionForm) benchmarkDefinitionForm.hidden = !admin;
      if (benchmarkRunForm) benchmarkRunForm.hidden = !admin;
      if (scoreForm) scoreForm.hidden = !admin;
      if (freshnessForm) freshnessForm.hidden = !admin;
      if (roadmapGenerateForm) roadmapGenerateForm.hidden = !admin;
      if (roadmapDecisionForm) roadmapDecisionForm.hidden = !admin;
      if (sourceHint) {
        sourceHint.textContent = admin
          ? "التسجيل Admin-only؛ التسجيل لا يعني أن المصدر تم التحقق منه."
          : "العرض متاح؛ إضافة المصادر تتطلب صلاحية Admin.";
      }
      if (evidenceHint) {
        evidenceHint.textContent = admin
          ? "الاستيراد Admin-only؛ confidence/freshness يُحسبان من الخادم ولا يقبلهما الطلب."
          : "Evidence Inspector للقراءة؛ الاستيراد يتطلب صلاحية Admin.";
      }
      if (benchmarkHint) {
        benchmarkHint.textContent = admin
          ? "التعريف والتشغيل Admin-only؛ runner محلي deterministic بلا شبكة أو shell."
          : "Benchmark Console للقراءة؛ التعريف والتشغيل يتطلبان صلاحية Admin.";
      }
      if (scoreHint) {
        scoreHint.textContent = admin
          ? "الحساب Admin-only؛ الأوزان والثقة والدرجات مشتقة من الخادم."
          : "Scorecards للقراءة؛ إنشاء snapshot يتطلب صلاحية Admin.";
      }
      if (freshnessHint) {
        freshnessHint.textContent = admin
          ? "Freshness sweep محلي ومحكوم؛ لا يجلب مصادر ولا ينفذ revalidation خارجياً."
          : "Delta Timeline للقراءة؛ تشغيل freshness sweep يتطلب Admin.";
      }
      if (roadmapHint) {
        roadmapHint.textContent = admin
          ? "القرار بشري وتخطيطي فقط؛ PolicyGate لا يمنح engineering execution authority."
          : "Roadmap Queue للقراءة؛ التوليد والقرارات يتطلبان Admin.";
      }

    const elapsed = Math.max(0, Math.round(performance.now() - startedAt));
    setText("cci-last-refresh", new Date().toLocaleTimeString("ar-JO"));
    if (failures.length === reads.length) {
      setWorkspaceState(
        "error",
        "تعذر تحميل CCI Intelligence؛ لا توجد قراءة موثوقة متاحة.",
        elapsed
      );
    } else if (failures.length) {
      setWorkspaceState(
        "partial",
        "Readback جزئي: " + String(failures.length)
          + " مسار غير متاح؛ الحقائق الناجحة فقط معروضة.",
        elapsed
      );
    } else {
      setWorkspaceState(
        "ready",
        "CCI readback مكتمل · " + String(elapsed)
          + "ms · لا توجد truth مشتقة من الواجهة.",
        elapsed
      );
    }
  }

  async function submitSource(event) {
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

  async function submitEvidence(event) {
    event.preventDefault();
    const form = event.currentTarget;
    if (!window.confirm("استيراد هذا الدليل؟ لن يُخزّن المحتوى الخام؛ سيُحفظ hash وexcerpt منقّح فقط.")) {
      return;
    }
    const effectiveInput = byId("cci-evidence-effective-at").value;
    const contradictionIds = byId("cci-evidence-contradicts").value
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean);
    const payload = {
      source_id: byId("cci-evidence-source").value,
      capability_id: byId("cci-evidence-capability").value,
      statement: byId("cci-evidence-statement").value,
      classification: byId("cci-evidence-classification").value,
      content: byId("cci-evidence-content").value,
      content_format: byId("cci-evidence-format").value,
      extraction_method: byId("cci-evidence-method").value,
      supersedes_claim_id: byId("cci-evidence-supersedes").value || null,
      contradicts_claim_ids: contradictionIds,
      contradiction_rationale: byId("cci-evidence-contradiction-rationale").value,
      sensitivity: byId("cci-evidence-sensitivity").value,
    };
    if (effectiveInput) payload.effective_at = new Date(effectiveInput).toISOString();

    const state = byId("cci-evidence-state");
    try {
      await api("/api/cci/evidence", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      form.reset();
      if (state) {
        state.textContent = "تم استيراد الدليل وحفظ claim/provenance/readback بأمان.";
        state.className = "form-note text-emerald";
      }
      await load();
    } catch (error) {
      if (state) {
        state.textContent = "فشل استيراد الدليل: " + String(error.message || error);
        state.className = "form-error";
      }
    }
  }

  async function submitBenchmarkDefinition(event) {
    event.preventDefault();
    const form = event.currentTarget;
    if (!window.confirm(
      "تسجيل benchmark fixture ثابت؟ تغيير المحتوى لاحقاً يتطلب fixture version جديد."
    )) return;

    const payload = {
      name: byId("cci-benchmark-name").value,
      reference_capability_id: byId("cci-benchmark-reference-capability").value,
      breachsignal_capability_id: byId("cci-benchmark-breachsignal-capability").value,
      dimension: byId("cci-benchmark-dimension").value,
      direction: byId("cci-benchmark-direction").value,
      tolerance: Number(byId("cci-benchmark-tolerance").value || "0"),
      expected_outcome: byId("cci-benchmark-expected").value,
      fixture: {
        fixture_id: byId("cci-benchmark-fixture-id").value,
        fixture_version: Number(byId("cci-benchmark-fixture-version").value || "1"),
        reference_samples: parseSamples("cci-benchmark-reference-samples"),
        breachsignal_samples: parseSamples("cci-benchmark-breachsignal-samples"),
        unit: byId("cci-benchmark-unit").value,
      },
      scope_note: byId("cci-benchmark-scope").value,
    };
    const state = byId("cci-benchmark-state");
    try {
      await api("/api/cci/benchmarks", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      form.reset();
      if (state) {
        state.textContent = "تم تسجيل benchmark definition والـfixture hash.";
        state.className = "form-note text-emerald";
      }
      await load();
    } catch (error) {
      if (state) {
        state.textContent = "فشل تسجيل benchmark: " + String(error.message || error);
        state.className = "form-error";
      }
    }
  }

  async function submitBenchmarkRun(event) {
    event.preventDefault();
    const definitionId = byId("cci-benchmark-run-definition").value;
    const state = byId("cci-benchmark-state");
    try {
      await api(
        "/api/cci/benchmarks/" + encodeURIComponent(definitionId) + "/runs",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            idempotency_key: byId("cci-benchmark-idempotency").value,
          }),
        }
      );
      if (state) {
        state.textContent = "تم تشغيل fixture محلياً وحفظ result hash/readback.";
        state.className = "form-note text-emerald";
      }
      await load();
    } catch (error) {
      if (state) {
        state.textContent = "فشل تشغيل benchmark: " + String(error.message || error);
        state.className = "form-error";
      }
    }
  }

  async function submitScore(event) {
    event.preventDefault();
    const state = byId("cci-score-state");
    try {
      await api("/api/cci/scores", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mapping_id: byId("cci-score-mapping").value,
        }),
      });
      if (state) {
        state.textContent = "تم حفظ score + immutable regression snapshot.";
        state.className = "form-note text-emerald";
      }
      await load();
    } catch (error) {
      if (state) {
        state.textContent = "فشل comparative scoring: " + String(error.message || error);
        state.className = "form-error";
      }
    }
  }

  async function submitFreshnessSweep(event) {
    event.preventDefault();
    const state = byId("cci-delta-state");
    try {
      const result = await api("/api/cci/freshness/sweep", { method: "POST" });
      if (state) {
        state.textContent = (
          "Freshness sweep: " + result.saturation_state
          + " · material=" + result.created_material_deltas
        );
        state.className = "form-note text-emerald";
      }
      await load();
    } catch (error) {
      if (state) {
        state.textContent = "فشل freshness sweep: " + String(error.message || error);
        state.className = "form-error";
      }
    }
  }

  async function submitRoadmapGenerate(event) {
    event.preventDefault();
    const state = byId("cci-roadmap-state");
    if (!window.confirm(
      "توليد roadmap candidates من الأدلة الحالية؟ لن يمنح ذلك أي صلاحية تنفيذ هندسي."
    )) return;
    try {
      const result = await api("/api/cci/roadmap-candidates/generate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      if (state) {
        state.textContent = (
          "Roadmap generation: generated=" + result.generated
          + " · deduplicated=" + result.deduplicated
          + " · implementation_authorized=0"
        );
        state.className = "form-note text-emerald";
      }
      await load();
    } catch (error) {
      if (state) {
        state.textContent = "فشل توليد roadmap candidates: " + String(error.message || error);
        state.className = "form-error";
      }
    }
  }

  async function submitRoadmapDecision(event) {
    event.preventDefault();
    const state = byId("cci-roadmap-state");
    const candidateId = byId("cci-roadmap-decision-candidate").value;
    const decision = byId("cci-roadmap-decision").value;
    if (!candidateId) return;
    if (!window.confirm(
      "حفظ القرار " + decision + "؟ هذا قرار roadmap فقط ولا يصرح بالتنفيذ الهندسي."
    )) return;
    try {
      await api(
        "/api/cci/roadmap-candidates/" + encodeURIComponent(candidateId) + "/decision",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            decision,
            rationale: byId("cci-roadmap-rationale").value,
          }),
        }
      );
      if (state) {
        state.textContent = "تم حفظ القرار البشري؛ implementation_authorized بقي false.";
        state.className = "form-note text-emerald";
      }
      await load();
    } catch (error) {
      if (state) {
        state.textContent = "رفض/فشل القرار: " + String(error.message || error);
        state.className = "form-error";
      }
    }
  }

  function bindWorkspaceNavigation() {
    const nav = byId("cci-workspace-nav");
    if (!nav) return;
    const links = Array.from(nav.querySelectorAll("a[href^='#cci-section-']"));
    const setCurrent = (link) => {
      links.forEach((item) => item.removeAttribute("aria-current"));
      link.setAttribute("aria-current", "location");
    };
    links.forEach((link, index) => {
      link.addEventListener("click", () => {
        setCurrent(link);
        const targetId = link.getAttribute("href").slice(1);
        const target = byId(targetId);
        window.setTimeout(() => {
          if (target) target.focus({ preventScroll: true });
        }, 0);
      });
      link.addEventListener("keydown", (event) => {
        let targetIndex = null;
        if (event.key === "ArrowRight" || event.key === "ArrowDown") {
          targetIndex = (index + 1) % links.length;
        } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
          targetIndex = (index - 1 + links.length) % links.length;
        } else if (event.key === "Home") {
          targetIndex = 0;
        } else if (event.key === "End") {
          targetIndex = links.length - 1;
        }
        if (targetIndex !== null) {
          event.preventDefault();
          links[targetIndex].focus();
        }
      });
    });
  }

  function bind() {
    bindWorkspaceNavigation();
    const tab = byId("tab-btn-cci");
    if (tab) tab.addEventListener("click", () => void load());
    const refresh = byId("btn-refresh-cci");
    if (refresh) refresh.addEventListener("click", () => void load());
    const sourceForm = byId("cci-source-form");
    if (sourceForm) sourceForm.addEventListener("submit", submitSource);
    const evidenceForm = byId("cci-evidence-form");
    if (evidenceForm) evidenceForm.addEventListener("submit", submitEvidence);
    const ontologyFilter = byId("cci-ontology-filter");
    if (ontologyFilter) {
      ontologyFilter.addEventListener("change", () => void loadOntologyView());
    }
    const mappingFilter = byId("cci-mapping-filter");
    if (mappingFilter) {
      mappingFilter.addEventListener("change", () => void loadMappingView());
    }
    const benchmarkDefinitionForm = byId("cci-benchmark-definition-form");
    if (benchmarkDefinitionForm) {
      benchmarkDefinitionForm.addEventListener("submit", submitBenchmarkDefinition);
    }
    const benchmarkRunForm = byId("cci-benchmark-run-form");
    if (benchmarkRunForm) benchmarkRunForm.addEventListener("submit", submitBenchmarkRun);
    const scoreForm = byId("cci-score-form");
    if (scoreForm) scoreForm.addEventListener("submit", submitScore);
    const freshnessForm = byId("cci-freshness-form");
    if (freshnessForm) {
      freshnessForm.addEventListener("submit", submitFreshnessSweep);
    }
    const roadmapGenerateForm = byId("cci-roadmap-generate-form");
    if (roadmapGenerateForm) {
      roadmapGenerateForm.addEventListener("submit", submitRoadmapGenerate);
    }
    const roadmapDecisionForm = byId("cci-roadmap-decision-form");
    if (roadmapDecisionForm) {
      roadmapDecisionForm.addEventListener("submit", submitRoadmapDecision);
    }
    const scoreDetail = byId("cci-score-detail-select");
    if (scoreDetail) {
      scoreDetail.addEventListener(
        "change",
        () => renderScoreDimensions(scoreDetail.value)
      );
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bind);
  } else {
    bind();
  }
})();
