"""Adversarial regression coverage for forensic remediation phase 1."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from backend.adaptive.exploitability_contracts import (
    CleanupRequirement,
    CleanupStatus,
    ExploitabilityHypothesis,
    ExploitabilityVerdict,
    ImpactClass,
    ProofBoundary,
    ProofClass,
)
from backend.adaptive.graph import EvidenceGraphService
from backend.adaptive.normalizer import ObservationNormalizer
from backend.adaptive.retest_contracts import (
    FindingLifecycleRecord,
    FindingLifecycleState,
    RemediationClaim,
    RetestVerdict,
)
from backend.adaptive.workers.exploitability_prover import ControlledExploitabilityProver
from backend.adaptive.workers.retest_executor import TargetedRetestExecutor
from backend.collectors.registry import run_adaptive_collector
from backend.config import Settings
from backend.database import Database


class ForensicRemediationPhase1Tests(unittest.TestCase):
    def test_transport_failure_never_closes_finding(self) -> None:
        worker = TargetedRetestExecutor(
            executor=lambda *args, **kwargs: {"status": 0, "text": "Request failed", "headers": {}}
        )
        claim = RemediationClaim.create(
            finding_id="finding-transport",
            note="fix deployed",
            code_ref="abc123",
        )
        record = FindingLifecycleRecord.create(
            finding_id="finding-transport",
            target="example.test",
            finding_type="SQLI",
        ).transition_to(
            FindingLifecycleState.REMEDIATION_REPORTED,
            actor="test",
            reason="claim",
            remediation_claim=claim,
        )

        evidence = worker.execute_targeted_retest(
            "https://example.test",
            record.finding_id,
            record.finding_type,
            "/accounts/123",
            run_id="run-transport",
        )
        updated, regression = worker.evaluate_closure(record, evidence)

        self.assertEqual(evidence.verdict, RetestVerdict.INCONCLUSIVE_RETRY)
        self.assertEqual(updated.current_state, FindingLifecycleState.REMEDIATION_REPORTED)
        self.assertIsNone(regression)

    def test_registry_preserves_finding_endpoint_and_typed_sqlite_evidence(self) -> None:
        called: list[str] = []

        def executor(url: str, **kwargs: Any) -> dict[str, Any]:
            called.append(url)
            return {"status": 0, "text": "Request failed", "headers": {}}

        record = FindingLifecycleRecord.create(
            finding_id="finding-endpoint",
            target="example.test",
            finding_type="SQLI",
        )
        context = {
            "operation_methods": ["GET", "POST"],
            "is_mutation": True,
            "mutation_authorized": True,
            "execution_grant_id": "grant-test",
            "lifecycle_records": [record],
            "endpoints_map": {"finding-endpoint": "/accounts/123"},
            "run_id": "run-endpoint",
            "http_executor": executor,
        }
        outcome = asyncio.run(
            run_adaptive_collector(
                "targeted_retest_executor",
                "example.test",
                Settings(),
                context=context,
            )
        )

        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(called), 1)
        self.assertIn("/accounts/123", called[0])
        self.assertNotIn("/api/test", called[0])
        self.assertEqual(outcome.details["retest_verdicts"][0]["verdict"], "INCONCLUSIVE_RETRY")

        with tempfile.TemporaryDirectory(prefix="bs-forensic-phase1-") as tmp:
            db = Database(Path(tmp) / "test.db", Path(tmp) / "audit.jsonl")
            db.init()
            graph = EvidenceGraphService(db)
            bundle = ObservationNormalizer().normalize_outcomes(
                target="example.test",
                run_id="run-endpoint",
                outcomes=[outcome],
            )
            graph.commit(bundle)
            snapshot = db.adaptive_graph_snapshot("run-endpoint")
            types = {row["observation_type"] for row in snapshot["observations"]}
            self.assertIn("RETEST_VERDICT_OBSERVED", types)

    def test_failed_cleanup_cannot_be_certified_by_status_equality(self) -> None:
        state: dict[str, Any] = {"items": []}

        def executor(
            url: str,
            method: str = "GET",
            body: str | bytes | None = None,
            **kwargs: Any,
        ) -> dict[str, Any]:
            if method == "GET":
                return {"status": 200, "text": json.dumps(state)}
            if method == "POST":
                state["items"].append(json.loads(body or "{}"))
                return {"status": 201, "text": '{"created": true}'}
            if method == "DELETE":
                return {"status": 500, "text": '{"deleted": false}'}
            return {"status": 400, "text": "bad request"}

        prover = ControlledExploitabilityProver(executor=executor)
        hypothesis = ExploitabilityHypothesis.create(
            finding_id="finding-rollback",
            finding_type="UNAUTHORIZED_MUTATION",
            target_endpoint="/api/items",
            claimed_weakness="controlled mutation",
            expected_impact=ImpactClass.INTEGRITY,
            proposed_proof_class=ProofClass.CONTROLLED_STATE_CHANGE_PROOF,
        )
        observation = prover.prove_controlled_mutation_with_rollback(
            base_url="http://testserver",
            hypothesis=hypothesis,
            boundary=ProofBoundary(max_probes=1),
            cleanup_req=CleanupRequirement(
                cleanup_endpoint="/api/items/bs_proof_test_01",
                cleanup_method="DELETE",
            ),
            run_id="run-rollback",
        )

        self.assertEqual(observation.verdict, ExploitabilityVerdict.CONFIRMED_EXPLOITABLE)
        self.assertEqual(observation.cleanup_result.status, CleanupStatus.FAILED)
        self.assertEqual(len(state["items"]), 1)


if __name__ == "__main__":
    unittest.main()
