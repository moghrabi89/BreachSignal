from __future__ import annotations

import unittest
from pathlib import Path

from tests.support import TestServer

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "frontend" / "index.html"
CCI_JS = ROOT / "frontend" / "cci.js"
STYLES = ROOT / "frontend" / "styles.css"


class CciFrontendTests(unittest.TestCase):
    def test_source_registry_workspace_is_present_and_pure_dom(self) -> None:
        html = INDEX.read_text(encoding="utf-8")
        js = CCI_JS.read_text(encoding="utf-8")
        self.assertIn('id="tab-btn-cci"', html)
        self.assertIn('id="tab-cci"', html)
        self.assertIn('id="cci-source-form"', html)
        self.assertIn('id="cci-source-body"', html)
        self.assertIn('id="cci-capability-body"', html)
        self.assertIn('id="cci-ontology-filter"', html)
        self.assertIn('id="cci-evidence-form"', html)
        self.assertIn('id="cci-evidence-body"', html)
        self.assertIn('id="cci-evidence-source"', html)
        self.assertIn('id="cci-evidence-capability"', html)
        self.assertIn('id="cci-mapping-body"', html)
        self.assertIn('id="cci-mapping-filter"', html)
        self.assertIn('id="cci-mapping-state"', html)
        self.assertIn('id="cci-benchmark-definition-form"', html)
        self.assertIn('id="cci-benchmark-run-form"', html)
        self.assertIn('id="cci-benchmark-definition-body"', html)
        self.assertIn('id="cci-benchmark-run-body"', html)
        self.assertIn('id="cci-score-form"', html)
        self.assertIn('id="cci-score-body"', html)
        self.assertIn('id="cci-score-detail-select"', html)
        self.assertIn('id="cci-score-dimension-body"', html)
        self.assertIn('id="cci-freshness-form"', html)
        self.assertIn('id="cci-delta-body"', html)
        self.assertIn('id="cci-delta-state"', html)
        self.assertIn('id="cci-roadmap-generate-form"', html)
        self.assertIn('id="cci-roadmap-decision-form"', html)
        self.assertIn('id="cci-roadmap-body"', html)
        self.assertIn('id="cci-roadmap-state"', html)
        self.assertIn('id="cci-roadmap-execution-count"', html)
        self.assertIn('id="cci-section-overview"', html)
        self.assertIn('id="cci-workspace-nav"', html)
        self.assertIn('id="cci-workspace-state"', html)
        self.assertIn('aria-live="polite"', html)
        self.assertIn('id="cci-attention-list"', html)
        self.assertIn('id="cci-section-roadmap"', html)
        self.assertIn("/api/cci/sources", js)
        self.assertIn("/api/cci/capabilities", js)
        self.assertIn("/api/cci/evidence", js)
        self.assertIn("/api/cci/evidence/graph", js)
        self.assertIn("/api/cci/mappings", js)
        self.assertIn("/api/cci/mappings/summary", js)
        self.assertIn("/api/cci/benchmarks", js)
        self.assertIn("/api/cci/benchmarks/summary", js)
        self.assertIn("/api/cci/benchmarks/runs", js)
        self.assertIn("/api/cci/scores", js)
        self.assertIn("/api/cci/scores/summary", js)
        self.assertIn("/api/cci/deltas", js)
        self.assertIn("/api/cci/roadmap-candidates", js)
        self.assertIn("implementation_authorized", js)
        self.assertIn("readSafe", js)
        self.assertIn("renderWorkspaceOverview", js)
        self.assertIn("loadOntologyView", js)
        self.assertIn("loadMappingView", js)
        self.assertIn("bindWorkspaceNavigation", js)
        self.assertIn("data-state", html)
        self.assertIn("/api/cci/deltas/summary", js)
        self.assertIn("/api/cci/freshness/sweep", js)
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("eval(", js)

    def test_phase9_intelligence_ux_contract_is_accessible_and_responsive(self) -> None:
        html = INDEX.read_text(encoding="utf-8")
        js = CCI_JS.read_text(encoding="utf-8")
        styles = STYLES.read_text(encoding="utf-8")

        for section_id in (
            "cci-section-overview",
            "cci-section-sources",
            "cci-section-ontology",
            "cci-section-evidence",
            "cci-section-matrix",
            "cci-section-benchmarks",
            "cci-section-scores",
            "cci-section-deltas",
            "cci-section-roadmap",
        ):
            self.assertIn(f'id="{section_id}"', html)
            self.assertIn('tabindex="-1"', html)

        for state in (
            "STALE",
            "PARTIAL",
            "UNVERIFIED",
            "CONTRADICTED",
            "POLICY_BLOCKED",
        ):
            self.assertIn(state, js)

        self.assertIn('aria-current="location"', html)
        self.assertIn("ArrowRight", js)
        self.assertIn("ArrowLeft", js)
        self.assertIn("performance.now()", js)
        self.assertIn("loadEpoch", js)
        self.assertIn(".cci-workspace-nav", styles)
        self.assertIn(".cci-state-warning", styles)
        self.assertIn(".cci-state-danger", styles)
        self.assertIn("@media (max-width: 700px)", styles)
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("eval(", js)

    def test_cci_static_asset_is_served(self) -> None:
        with TestServer(seed_demo_data=False) as server:
            response = server.request("/static/cci.js")
            self.assertEqual(response.status, 200)
            self.assertIn("CCI", response.text)
            index = server.request("/", key=None)
            self.assertEqual(index.status, 200)
            self.assertIn('id="tab-cci"', index.text)


if __name__ == "__main__":
    unittest.main()
