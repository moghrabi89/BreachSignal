from __future__ import annotations

import asyncio
import json
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.adaptive import (  # noqa: E402
    DeterministicPlanner,
    EvidenceGraphService,
    HypothesisEngine,
    ObservationNormalizer,
)
from backend.adaptive.auth_context import (  # noqa: E402
    PersonaRole,
    build_auth_context_entity,
    build_auth_context_observation,
    create_bearer_context,
)
from backend.adaptive.input_surface import InputLocation, InputParameter  # noqa: E402
from backend.adaptive.retest_contracts import (  # noqa: E402
    FindingLifecycleRecord,
    FindingLifecycleState,
    RemediationClaim,
)
from backend.adaptive.workers.retest_executor import TargetedRetestExecutor  # noqa: E402
from backend.adaptive.workers.ssti_ssrf_lfi_validators import (  # noqa: E402
    collect_rfi_validation,
)
from backend.collectors.base import CollectorOutcome  # noqa: E402
from backend.collectors.surface_osint import NAME as SURFACE_COLLECTOR  # noqa: E402
from backend.collectors.urlscan import NAME as URLSCAN_COLLECTOR  # noqa: E402
from backend.database import Database  # noqa: E402


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: seed_adaptive_fixture.py <db-path> <audit-path>")

    db = Database(Path(sys.argv[1]), Path(sys.argv[2]))
    db.init()
    run_id = "run-e2e-adaptive"
    if db.get_adaptive_run(run_id):
        return

    xss_marker = "<img src=x onerror=console.error('phase7-xss')>"

    # Real closure chain: production retest worker -> normalizer -> SQLite -> API -> browser.
    # The fixture supplies only a deterministic target transport; the verdict is generated
    # by TargetedRetestExecutor rather than being pre-seeded into the UI evidence.
    retest_finding_id = "find-e2e-sqli-closed"
    remediation_claim = RemediationClaim.create(
        finding_id=retest_finding_id,
        note="Parameterized query remediation deployed for browser E2E verification",
        code_ref="e2e-remediation-fixture",
    )
    retest_record = FindingLifecycleRecord.create(
        finding_id=retest_finding_id,
        target="example.com",
        finding_type="SQL_INJECTION",
        initial_state=FindingLifecycleState.CONFIRMED,
        actor="e2e-fixture",
        reason="Seeded confirmed SQL injection finding for production retest flow",
    ).transition_to(
        FindingLifecycleState.REMEDIATION_REPORTED,
        actor="e2e-fixture",
        reason="Remediation submitted for authoritative retest",
        remediation_claim=remediation_claim,
    )

    def retest_transport(url: str, **kwargs: object) -> dict[str, object]:
        del url, kwargs
        return {
            "status": 400,
            "text": "Request rejected by parameterized query validation",
            "headers": {},
        }

    retest_outcome = TargetedRetestExecutor(executor=retest_transport).run_collector(
        base_url="https://example.com",
        lifecycle_records=[retest_record],
        endpoints_map={retest_finding_id: "/api/v1/items"},
        run_id=run_id,
    )

    # True RFI closed loop for Browser E2E: a local authorized target performs a
    # server-side fetch from a second local origin that acts as the operator canary.
    # The exact worker-produced finding is then normalized/persisted and rendered.
    rfi_marker = "BS_RFI_BROWSER_E2E_CANARY_73A1"

    class QuietHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    class CanaryHandler(QuietHandler):
        def do_GET(self) -> None:
            body = rfi_marker.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    canary_httpd = ThreadingHTTPServer(("127.0.0.1", 0), CanaryHandler)
    canary_thread = threading.Thread(target=canary_httpd.serve_forever, daemon=True)
    canary_thread.start()
    canary_host, canary_port = canary_httpd.server_address
    canary_base = f"http://{canary_host}:{canary_port}"
    rfi_probe_url = f"{canary_base}/browser-rfi-canary.txt"

    class IncludeTargetHandler(QuietHandler):
        def do_GET(self) -> None:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            include_url = (query.get("file") or [""])[0]
            if include_url.startswith(canary_base):
                with urllib.request.urlopen(include_url, timeout=2) as response:  # nosec B310
                    included = response.read()
                body = b"target-rendered-remote-include:" + included
                self.send_response(200)
            else:
                body = b"remote include rejected"
                self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    target_httpd = ThreadingHTTPServer(("127.0.0.1", 0), IncludeTargetHandler)
    target_thread = threading.Thread(target=target_httpd.serve_forever, daemon=True)
    target_thread.start()
    target_host, target_port = target_httpd.server_address
    target_base = f"http://{target_host}:{target_port}"
    target_endpoint = f"{target_base}/include"

    def rfi_http_executor(
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> tuple[int, dict[str, str], str, float]:
        del kwargs
        request = urllib.request.Request(url, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(request, timeout=2) as response:  # nosec B310
                return (
                    int(response.status),
                    dict(response.headers),
                    response.read().decode(),
                    1.0,
                )
        except urllib.error.HTTPError as exc:
            return int(exc.code), dict(exc.headers), exc.read().decode(), 1.0

    try:
        rfi_parameter = InputParameter.create(
            target_endpoint,
            "file",
            InputLocation.QUERY,
        )
        rfi_outcome = asyncio.run(
            collect_rfi_validation(
                target_endpoint,
                parameters=[rfi_parameter],
                request_executor=rfi_http_executor,
                rfi_probe_url=rfi_probe_url,
                rfi_canary_marker=rfi_marker,
            )
        )
    finally:
        target_httpd.shutdown()
        target_httpd.server_close()
        target_thread.join(timeout=2)
        canary_httpd.shutdown()
        canary_httpd.server_close()
        canary_thread.join(timeout=2)

    if len(rfi_outcome.findings) != 1:
        raise RuntimeError("Browser E2E RFI closed loop did not produce one confirmed finding")

    outcomes = [
        CollectorOutcome(
            name="Certificate Transparency (crt.sh)",
            layer=2,
            status="ok",
            data_origin="LIVE",
            details={
                "subdomains": ["api.example.com"],
                "certificate_rows": 1,
            },
        ),
        CollectorOutcome(
            name=SURFACE_COLLECTOR,
            layer=1,
            status="ok",
            data_origin="LIVE",
            details={
                "domain": "example.com",
                "dns": {"status": "RESOLVED", "ip_addresses": ["203.0.113.44"]},
                "http_security": {
                    "final_url": "https://example.com/",
                    "server_banner": xss_marker,
                },
                "ssl_tls": {"status": "NO_TLS"},
            },
        ),
        CollectorOutcome(
            name=URLSCAN_COLLECTOR,
            layer=3,
            status="ok",
            data_origin="LIVE",
            findings=[
                {
                    "id": "urlscan-phase7",
                    "title": "External scan signal",
                    "timestamp": "2026-11-05T00:00:00Z",
                    "confidence": 0.8,
                    "data_origin": "LIVE",
                }
            ],
            details={
                "page_url": "https://example.com/",
                "server": "nginx",
                "ips": ["203.0.113.10"],
            },
        ),
        CollectorOutcome(
            name="Simulated Fixture",
            layer=7,
            status="simulated",
            data_origin="SIMULATED",
            findings=[
                {
                    "id": "simulated-phase7",
                    "title": "Simulated evidence fixture",
                    "timestamp": "2026-11-05T00:00:00Z",
                    "confidence": 0.5,
                    "data_origin": "SIMULATED",
                }
            ],
            details={"fixture": True},
        ),
        CollectorOutcome(
            name="BolaValidator",
            layer=8,
            status="ok",
            data_origin="LIVE",
            details={
                "endpoint_url": "https://example.com/api/users/123",
                "object_id": "123",
                "verdict": "ACCESS_DENIED_ENFORCED",
                "has_violations": False,
                "total_comparisons": 1,
                "comparisons": [
                    {
                        "challenger_role": "STANDARD_USER",
                        "tested_role": "STANDARD_USER",
                        "endpoint_path": "/api/users/123",
                        "http_method": "GET",
                        "expected_allowed": False,
                        "observed_allowed": False,
                        "is_violation": False,
                        "differential_reason": "403 Forbidden enforced correctly across persona",
                    }
                ],
                "findings": [],
            },
        ),
        CollectorOutcome(
            name="TokenObserver",
            layer=8,
            status="ok",
            data_origin="LIVE",
            details={
                "findings": [
                    {
                        "rule_id": "JWT_EXPIRATION_PRESENT",
                        "severity": "LOW",
                        "title": "Token has valid exp claim",
                        "description": "JWT contains verified expiration timestamp",
                    }
                ]
            },
        ),
        CollectorOutcome(
            name="AuthenticatedApplicationMapper",
            layer=8,
            status="ok",
            data_origin="LIVE",
            details={
                "target": "example.com",
                "persona_id": "admin-test-persona",
                "persona_role": "ADMINISTRATOR",
                "pages": [{"url": "https://example.com/portal/dashboard", "title": "Portal Dashboard"}],
                "routes": [{"path": "/portal/dashboard", "method": "GET", "status_code": 200, "fingerprint": "fp1234567890abcdef"}],
                "forms": [{"action": "/portal/transfer", "method": "POST", "mutation_class": "MUTATION_CAPABLE"}],
                "session_bound_resources": [{"url": "https://example.com/portal/api/session"}],
                "role_elements": ["#admin-tools"],
            },
        ),
        CollectorOutcome(
            name="AuthenticatedDifferentialValidator",
            layer=8,
            status="ok",
            data_origin="LIVE",
            details={
                "target": "example.com",
                "route": "/portal/admin",
                "verdict": "EXPECTED_DIFFERENTIAL_OBSERVED",
                "comparisons": [
                    {
                        "route": "/portal/admin",
                        "persona_a_id": "Admin Test Persona",
                        "persona_b_id": "Standard User Persona",
                        "role_a": "ADMINISTRATOR",
                        "role_b": "STANDARD_USER",
                        "status_code_a": 200,
                        "status_code_b": 403,
                        "verdict": "EXPECTED_DIFFERENTIAL_OBSERVED",
                        "is_violation": False,
                        "rationale": "Admin portal restricted (403 for Standard User)",
                    }
                ],
            },
        ),
        CollectorOutcome(
            name="BoundaryValidator",
            layer=8,
            status="ok",
            data_origin="LIVE",
            details={
                "target": "example.com",
                "session_checks_count": 1,
                "findings_count": 0,
            },
        ),
        CollectorOutcome(
            name="SqlInjectionValidator",
            layer=8,
            status="ok",
            data_origin="LIVE",
            findings=[
                {
                    "title": "SQL Injection Signal in parameter 'item_id'",
                    "severity": "CRITICAL",
                    "verdict": "CONFIRMED",
                    "parameter": "item_id",
                    "proof_summary": "Controlled boolean differential confirmed on item_id",
                    "confidence": 0.95,
                    "evidence_id": "inj-ev-sqli-e2e",
                    "target": "example.com",
                }
            ],
            details={
                "target": "example.com",
                "parameters_evaluated": 1,
                "findings_count": 1,
            },
        ),
        rfi_outcome,
        CollectorOutcome(
            name="sequence_prereq_validator",
            layer=9,
            status="ok",
            data_origin="LIVE",
            findings=[
                {
                    "title": "Business Logic Sequence Flaw: /checkout/confirm",
                    "severity": "HIGH",
                    "summary": "Target operation '/checkout/confirm' succeeded (HTTP 200) despite prerequisite '/cart/review' never executed.",
                    "metadata": {
                        "invariant_id": "inv-seq-checkout-confirm",
                        "rule_type": "SEQUENCE",
                        "status_code": 200,
                    },
                    "confidence": 0.95,
                }
            ],
            details={"target": "example.com"},
        ),
        CollectorOutcome(
            name="controlled_exploitability_prover",
            layer=10,
            status="ok",
            data_origin="LIVE",
            findings=[
                {
                    "title": "Proven Exploitability (SERVER_SIDE_EXECUTION_BOUNDARY) on /api/v1/preview",
                    "severity": "HIGH",
                    "summary": "Target endpoint '/api/v1/preview' confirmed exploitable using CONTROLLED_MARKER_PROOF. Validated impact: SERVER_SIDE_EXECUTION_BOUNDARY. Cleanup status: CLEANED_UP.",
                    "metadata": {
                        "hypothesis_id": "hypo-exp-ssti-e2e",
                        "impact_class": "SERVER_SIDE_EXECUTION_BOUNDARY",
                        "proof_class": "CONTROLLED_MARKER_PROOF",
                        "verdict": "CONFIRMED_EXPLOITABLE",
                        "probes_executed": 1,
                    },
                    "confidence": 0.95,
                }
            ],
            details={"target": "example.com"},
        ),
        retest_outcome,
    ]

    graph = EvidenceGraphService(db)
    bundle = ObservationNormalizer().normalize_outcomes(
        target="example.com",
        run_id=run_id,
        outcomes=outcomes,
    )

    ctx_admin = create_bearer_context(
        name="Admin Test Persona",
        token="demo-admin-token-e2e",
        target_domain="example.com",
        persona_role=PersonaRole.ADMINISTRATOR,
    )
    ctx_user = create_bearer_context(
        name="Standard User Persona",
        token="demo-user-token-e2e",
        target_domain="example.com",
        persona_role=PersonaRole.STANDARD_USER,
    )
    bundle.entities.append(build_auth_context_entity(run_id, ctx_admin).model_dump())
    bundle.observations.append(build_auth_context_observation(run_id, ctx_admin).model_dump())
    bundle.entities.append(build_auth_context_entity(run_id, ctx_user).model_dump())
    bundle.observations.append(build_auth_context_observation(run_id, ctx_user).model_dump())

    graph.commit(bundle)
    snapshot = db.adaptive_graph_snapshot(run_id)
    retest_observations = [
        row
        for row in snapshot["observations"]
        if row["observation_type"] == "RETEST_VERDICT_OBSERVED"
    ]
    if not any(
        json.loads(str(row.get("value_json") or "{}")).get("finding_id")
        == retest_finding_id
        and json.loads(str(row.get("value_json") or "{}")).get("new_lifecycle_state")
        == "CLOSED_VERIFIED"
        for row in retest_observations
    ):
        raise RuntimeError("E2E retest worker verdict did not persist as typed closure evidence")

    rfi_observations = [
        row
        for row in snapshot["observations"]
        if row["observation_type"] == "INJECTION_SIGNAL_OBSERVED"
        and row.get("collector") == "RfiValidator"
    ]
    if not any(
        json.loads(str(row.get("value_json") or "{}")).get("parameter") == "file"
        and json.loads(str(row.get("value_json") or "{}")).get("verdict") == "CONFIRMED"
        for row in rfi_observations
    ):
        raise RuntimeError("True RFI worker evidence did not persist as typed injection evidence")

    delta = graph.material_delta_since_prior_run("example.com", run_id)
    HypothesisEngine(db, actor="e2e-phase7").generate_for_run(
        run_id=run_id,
        target="example.com",
        material_delta=delta,
    )
    DeterministicPlanner(db, actor="e2e-phase7").plan_run(
        run_id=run_id,
        target="example.com",
        criticality="HIGH",
        material_delta=delta,
    )
    db.update_adaptive_run_state(
        run_id,
        status="SATURATED",
        provenance_update={
            "adaptive_loop_result": {
                "iterations": 2,
                "collector_executions": 2,
                "stop_reason": "REPEATED_NO_YIELD",
            }
        },
    )


if __name__ == "__main__":
    main()
