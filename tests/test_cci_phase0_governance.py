import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs" / "governance"
FIXTURES = ROOT / "tests" / "fixtures" / "cci"
REQUIRED_DOCS = [
    "BREACHSIGNAL_CCI_V1_END_TO_END_EXECUTION_PLAN.md",
    "BREACHSIGNAL_CCI_V1_CHECKLIST.md",
    "BREACHSIGNAL_CCI_V1_ARCHITECTURE.md",
    "BREACHSIGNAL_CCI_SOURCE_POLICY.md",
    "BREACHSIGNAL_CCI_ONTOLOGY.md",
    "BREACHSIGNAL_CCI_BENCHMARK_CATALOG.md",
]

class CciPhase0GovernanceTests(unittest.TestCase):
    def test_required_documents_exist(self) -> None:
        for name in REQUIRED_DOCS:
            self.assertTrue((DOCS / name).is_file(), name)

    def test_baseline_binding_is_frozen(self) -> None:
        text = (DOCS / "BREACHSIGNAL_CCI_V1_CHECKLIST.md").read_text(encoding="utf-8")
        self.assertIn("v1.10.1", text)
        self.assertIn("813f7b7efdcdb633368067d36ac56fb8a9746b48", text)
        self.assertIn("SQLite Schema v10", text)
        self.assertIn("three consecutive independent no-yield pivots", text)

    def test_ontology_preserves_exactly_17_ovp_classes(self) -> None:
        text = (DOCS / "BREACHSIGNAL_CCI_ONTOLOGY.md").read_text(encoding="utf-8")
        ids = re.findall(r"^\| OVP-(\d{2}) \|", text, flags=re.MULTILINE)
        self.assertEqual(ids, [f"{i:02d}" for i in range(1, 18)])

    def test_source_policy_preserves_noncollapse_invariants(self) -> None:
        text = (DOCS / "BREACHSIGNAL_CCI_SOURCE_POLICY.md").read_text(encoding="utf-8")
        for value in (
            "PUBLIC_PRIMARY",
            "OPEN_SOURCE_LICENSED",
            "AUTHORIZED_OBSERVED_ENV",
            "RESTRICTED_PROHIBITED",
            "Unreachable => `UNAVAILABLE`, never `ABSENT`",
        ):
            self.assertIn(value, text)

    def test_all_fixtures_are_versioned_unique_and_parseable(self) -> None:
        items = []
        for path in sorted(FIXTURES.glob("*.json")):
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], "1.0")
            self.assertEqual(payload["fixture_version"], 1)
            items.append(payload["fixture_id"])
        required_phase0 = {
            "CCI-FIX-001",
            "CCI-FIX-002",
            "CCI-FIX-003",
            "CCI-FIX-004",
            "CCI-FIX-005",
            "CCI-FIX-006",
        }
        self.assertTrue(required_phase0.issubset(set(items)))
        self.assertEqual(len(items), len(set(items)))

    def test_truth_semantics_fixtures_fail_honest(self) -> None:
        contradiction = json.loads((FIXTURES / "contradiction_unverified_v1.json").read_text())
        stale = json.loads((FIXTURES / "freshness_stale_v1.json").read_text())
        score = json.loads((FIXTURES / "benchmark_unknown_dimension_v1.json").read_text())
        self.assertEqual(contradiction["expected"]["verdict"], "UNVERIFIED")
        self.assertFalse(stale["expected"]["capability_absent"])
        self.assertTrue(score["expected"]["aggregate_must_not_hide_unknown"])

    def test_material_delta_ignores_timestamp_only_refresh(self) -> None:
        payload = json.loads((FIXTURES / "material_delta_v1.json").read_text())
        self.assertFalse(payload["expected"]["timestamp_only_material"])
        self.assertTrue(payload["expected"]["mapping_change_material"])

if __name__ == "__main__":
    unittest.main()
