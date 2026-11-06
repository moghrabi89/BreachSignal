from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.adaptive import (  # noqa: E402
    DeterministicPlanner,
    EvidenceGraphService,
    HypothesisEngine,
    ObservationNormalizer,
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
    ]

    graph = EvidenceGraphService(db)
    bundle = ObservationNormalizer().normalize_outcomes(
        target="example.com",
        run_id=run_id,
        outcomes=outcomes,
    )
    graph.commit(bundle)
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
