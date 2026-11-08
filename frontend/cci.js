"use strict";

(() => {
  const KEY = "breachsignal_api_key";
  const byId = (id) => document.getElementById(id);
  let scoreItemsCache = [];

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
      tr.appendChild(cell(item.classification));
      tr.appendChild(cell(item.capability_id));
      tr.appendChild(cell(item.source_reference));
      tr.appendChild(cell(String(item.confidence) + " / " + item.confidence_band));
      tr.appendChild(cell(item.freshness_state));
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
      tr.appendChild(cell(item.freshness_state));
      tr.appendChild(cell(item.material_contradiction_open ? "OPEN" : "NONE"));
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
      tr.appendChild(cell(item.reproducible ? "REPRODUCED" : "FIRST_RUN"));
      tr.appendChild(cell(item.status));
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
      tr.appendChild(cell(
        String(item.confidence) + " / " + String(item.freshness_state)
      ));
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
      tr.appendChild(cell(item.snapshot && item.snapshot.regression_state));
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
      tr.appendChild(cell(item.material ? "MATERIAL" : "NO_YIELD"));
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
      tr.appendChild(cell(item.reproducibility_state));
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

  async function load() {
    const sourceState = byId("cci-source-state");
    const evidenceState = byId("cci-evidence-state");
    if (sourceState) {
      sourceState.textContent = "جارٍ تحميل سجل المصادر...";
      sourceState.className = "form-note";
    }
    if (evidenceState) {
      evidenceState.textContent = "جارٍ تحميل Evidence Inspector...";
      evidenceState.className = "form-note";
    }
    try {
      const [
        summary,
        sources,
        filteredCapabilities,
        allCapabilities,
        roots,
        evidence,
        graph,
        mappingSummary,
        mappings,
        benchmarkSummary,
        benchmarkDefinitions,
        benchmarkRuns,
        scoreSummary,
        scores,
        deltaSummary,
        deltas,
        roadmapSummary,
        roadmapCandidates,
        me,
      ] = await Promise.all([
        api("/api/cci/summary"),
        api("/api/cci/sources?limit=100&offset=0"),
        api(capabilityPath()),
        api("/api/cci/capabilities?limit=200&offset=0"),
        api("/api/cci/capabilities?roots_only=true&limit=100"),
        api("/api/cci/evidence?limit=100&offset=0"),
        api("/api/cci/evidence/graph?limit=200"),
        api("/api/cci/mappings/summary"),
        api(mappingPath()),
        api("/api/cci/benchmarks/summary"),
        api("/api/cci/benchmarks?limit=100&offset=0"),
        api("/api/cci/benchmarks/runs?limit=100&offset=0"),
        api("/api/cci/scores/summary"),
        api("/api/cci/scores?limit=100&offset=0"),
        api("/api/cci/deltas/summary"),
        api("/api/cci/deltas?limit=100&offset=0"),
        api("/api/cci/roadmap-candidates/summary"),
        api("/api/cci/roadmap-candidates?limit=100&offset=0"),
        api("/api/me"),
      ]);
      renderSummary(summary);
      renderSources(sources);
      renderCapabilities(filteredCapabilities);
      renderEvidence(evidence, graph);
      renderMappings(mappingSummary, mappings);
      renderBenchmarks(benchmarkSummary, benchmarkDefinitions, benchmarkRuns);
      renderScores(scoreSummary, scores, mappings);
      renderDeltas(deltaSummary, deltas);
      renderRoadmap(roadmapSummary, roadmapCandidates);
      populateEvidenceSelectors(sources, allCapabilities);
      populateBenchmarkCapabilities(allCapabilities);
      setText("cci-root-count", String(roots.total || 0) + " OVP roots");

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
    } catch (error) {
      const message = String(error.message || error);
      if (sourceState) {
        sourceState.textContent = "تعذر تحميل سجل CCI: " + message;
        sourceState.className = "form-error";
      }
      if (evidenceState) {
        evidenceState.textContent = "تعذر تحميل Evidence Inspector: " + message;
        evidenceState.className = "form-error";
      }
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

  function bind() {
    const tab = byId("tab-btn-cci");
    if (tab) tab.addEventListener("click", () => void load());
    const refresh = byId("btn-refresh-cci");
    if (refresh) refresh.addEventListener("click", () => void load());
    const sourceForm = byId("cci-source-form");
    if (sourceForm) sourceForm.addEventListener("submit", submitSource);
    const evidenceForm = byId("cci-evidence-form");
    if (evidenceForm) evidenceForm.addEventListener("submit", submitEvidence);
    const ontologyFilter = byId("cci-ontology-filter");
    if (ontologyFilter) ontologyFilter.addEventListener("change", () => void load());
    const mappingFilter = byId("cci-mapping-filter");
    if (mappingFilter) mappingFilter.addEventListener("change", () => void load());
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
