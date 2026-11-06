"""Tests for Phase 8: Frontend Application Intelligence UX."""

from __future__ import annotations

import unittest
from pathlib import Path

from tests.support import TestServer

REPO_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = REPO_ROOT / "frontend"
ADAPTIVE_JS_PATH = FRONTEND_DIR / "adaptive.js"
STYLES_CSS_PATH = FRONTEND_DIR / "styles.css"
INDEX_HTML_PATH = FRONTEND_DIR / "index.html"


class FrontendAppIntelligenceTests(unittest.TestCase):
    def test_static_files_exist(self) -> None:
        self.assertTrue(ADAPTIVE_JS_PATH.is_file(), "adaptive.js must exist")
        self.assertTrue(STYLES_CSS_PATH.is_file(), "styles.css must exist")
        self.assertTrue(INDEX_HTML_PATH.is_file(), "index.html must exist")

    def test_static_serving_via_server(self) -> None:
        with TestServer(seed_demo_data=False) as server:
            js_res = server.request("/static/adaptive.js")
            self.assertEqual(js_res.status, 200)
            self.assertIn("APP_INTELLIGENCE", js_res.text)

            css_res = server.request("/static/styles.css")
            self.assertEqual(css_res.status, 200)
            self.assertIn(".app-mapping-grid", css_res.text)

            idx_res = server.request("/")
            self.assertEqual(idx_res.status, 200)
            self.assertIn("adaptive-intelligence-content", idx_res.text)
            self.assertIn("/static/adaptive.js", idx_res.text)

    def test_no_unsafe_inner_html_in_adaptive_js(self) -> None:
        content = ADAPTIVE_JS_PATH.read_text(encoding="utf-8")
        # Ensure adaptive.js has zero unsafe innerHTML assignments
        self.assertNotIn(".innerHTML", content, "adaptive.js must not assign or use innerHTML")
        self.assertIn("document.createElement", content)
        self.assertIn("textContent", content)
        self.assertIn("appendChild", content)

    def test_no_prohibited_security_claims(self) -> None:
        content = ADAPTIVE_JS_PATH.read_text(encoding="utf-8")
        # Strict rule: Never use "SAFE", "SECURE", or "NO VULNERABILITIES"
        self.assertNotIn('"SAFE"', content)
        self.assertNotIn('"SECURE"', content)
        self.assertNotIn('"NO VULNERABILITIES"', content)
        self.assertNotIn("'SAFE'", content)
        self.assertNotIn("'SECURE'", content)
        self.assertNotIn("'NO VULNERABILITIES'", content)

    def test_required_validation_statuses_supported(self) -> None:
        content = ADAPTIVE_JS_PATH.read_text(encoding="utf-8")
        required_statuses = [
            "PASS",
            "OBSERVED",
            "CONFIRMED_ABSENT",
            "NOT_APPLICABLE",
            "QUERY_FAILED",
            "BLOCKED",
            "SKIPPED",
        ]
        for st in required_statuses:
            self.assertIn(st, content, f"Status {st} must be supported in adaptive.js")

    def test_required_completeness_badges_supported(self) -> None:
        content = ADAPTIVE_JS_PATH.read_text(encoding="utf-8")
        completeness_statuses = [
            "COMPLETE",
            "PARTIAL",
            "LIMIT_REACHED",
            "FAILED",
        ]
        for comp in completeness_statuses:
            self.assertIn(comp, content, f"Completeness state {comp} must be handled")

    def test_action_labels_contain_workers(self) -> None:
        content = ADAPTIVE_JS_PATH.read_text(encoding="utf-8")
        required_actions = [
            "MAP_APPLICATION",
            "VALIDATE_POSTURE",
            "VALIDATE_API_CONTRACT",
        ]
        for act in required_actions:
            self.assertIn(act, content, f"Action {act} must be in actionLabel dictionary")

    def test_hypothesis_labels_contain_new_hypotheses(self) -> None:
        content = ADAPTIVE_JS_PATH.read_text(encoding="utf-8")
        required_hypotheses = [
            "APPLICATION_SURFACE_UNKNOWN",
            "APPLICATION_MAPPING_STALE",
            "UNDOCUMENTED_API_SURFACE_REQUIRES_REVIEW",
            "API_CONTRACT_UNVERIFIED",
        ]
        for hyp in required_hypotheses:
            self.assertIn(hyp, content, f"Hypothesis {hyp} must be in hypothesisLabel dictionary")

    def test_collector_labels_contain_validation_workers(self) -> None:
        content = ADAPTIVE_JS_PATH.read_text(encoding="utf-8")
        required_collectors = [
            "ApplicationMapper",
            "SecurityPostureValidator",
            "ApiContractValidator",
        ]
        for col in required_collectors:
            self.assertIn(col, content, f"Collector {col} must be in collectorLabel dictionary")

    def test_four_subsections_present(self) -> None:
        content = ADAPTIVE_JS_PATH.read_text(encoding="utf-8")
        # 1. Mapping Summary
        self.assertIn("ملخص استكشاف طوبولوجيا التطبيق", content)
        self.assertIn("app-mapping-grid", content)

        # 2. Material Changes
        self.assertIn("التغييرات المادية في طوبولوجيا التطبيق", content)
        self.assertIn("New Endpoints", content)
        self.assertIn("New APIs", content)
        self.assertIn("New Forms", content)

        # 3. Worker Activity
        self.assertIn("نشاط عمال التحقق المصرح لهم", content)
        self.assertIn("Authorized Worker Activity", content)

        # 4. Validation Results
        self.assertIn("نتائج فحوصات الوضع الأمني وعقود API", content)
        self.assertIn("Validation Results", content)
        self.assertIn("app-disclaimer-note", content)

    def test_css_rules_present_in_styles_css(self) -> None:
        css = STYLES_CSS_PATH.read_text(encoding="utf-8")
        required_selectors = [
            ".app-intel-sub-section",
            ".app-intel-sub-header",
            ".app-mapping-grid",
            ".app-mapping-card",
            ".app-delta-group",
            ".app-disclaimer-note",
        ]
        for sel in required_selectors:
            self.assertIn(sel, css, f"CSS rule {sel} must be defined in styles.css")


if __name__ == "__main__":
    unittest.main()
