"""
Deterministic demo seed data.

Only IANA-reserved documentation domains are used (``.example`` / ``.test``).
Every record is marked ``SIMULATED``. Seeding is skipped when the datastore
already contains assets.
"""

from __future__ import annotations

import logging
from typing import Any

from backend.collectors import demo
from backend.collectors.base import utc_now
from backend.config import Settings
from backend.database import Database
from backend.engine.risk_scorer import ThreatRiskScorer
from backend.models import ThreatSource

logger = logging.getLogger("BreachSignal.Seed")

DEMO_ASSETS: list[dict[str, str | list[str]]] = [
    {
        "domain": "northwind-bank.example",
        "organization_name": "Northwind Bank (Demo)",
        "industry": "Financial Services",
        "criticality": "CRITICAL",
        "keywords": ["northwind", "northwind-bank"],
    },
    {
        "domain": "acme-telecom.example",
        "organization_name": "Acme Telecom (Demo)",
        "industry": "Telecommunications",
        "criticality": "HIGH",
        "keywords": ["acme-telecom", "acme"],
    },
    {
        "domain": "example-energy.test",
        "organization_name": "Example Energy (Demo)",
        "industry": "Energy & Utilities",
        "criticality": "HIGH",
        "keywords": ["example-energy"],
    },
]


def _score(finding: dict[str, Any], criticality: str) -> dict[str, Any]:
    finding["risk_score"] = ThreatRiskScorer.calculate_score(
        severity=str(finding["severity"]),
        source=str(finding["source"]),
        confidence=float(finding.get("confidence", 0.5)),
        asset_criticality=criticality,
        is_executive=False,
        has_active_session=bool(finding.get("metadata", {}).get("has_active_session", False)),
        privilege_level="User",
        hours_since_discovery=2.0,
    )
    finding["original_risk_score"] = finding["risk_score"]
    return finding


def seed_demo_data(db: Database, settings: Settings) -> bool:
    if not settings.demo_mode or not settings.seed_demo_data:
        return False
    if db.list_assets(limit=1):
        return False

    now = utc_now()
    for item in DEMO_ASSETS:
        domain: str = item["domain"]  # type: ignore[assignment]
        db.upsert_asset(
            {
                "id": f"asset-{domain}",
                "domain": domain,
                "organization_name": item["organization_name"],
                "industry": item["industry"],
                "criticality": item["criticality"],
                "created_at": now,
                "monitored_keywords": item["keywords"],
                "data_origin": "SIMULATED",
            }
        )

        outcomes = [
            demo.code_findings(domain),
            demo.stealer_outcome(domain),
            demo.teleint_findings(domain),
            demo.tor_findings(domain),
            demo.iab_outcome(domain),
        ]
        threats: list[dict[str, Any]] = []
        for outcome in outcomes:
            for finding in outcome.findings:
                threats.append(_score(finding, item["criticality"]))  # type: ignore[arg-type]

        stealers = demo.stealer_records(domain)
        for record in stealers:
            record["risk_score"] = ThreatRiskScorer.calculate_score(
                severity=record["severity"],
                source=ThreatSource.STEALER_LOG.value,
                confidence=record["confidence"],
                asset_criticality=item["criticality"],  # type: ignore[arg-type]
                has_active_session=record["has_active_session"],
                privilege_level="User",
                hours_since_discovery=2.0,
            )
        listings = demo.iab_listings(domain)
        for listing in listings:
            listing["risk_score"] = ThreatRiskScorer.calculate_score(
                severity=listing["severity"],
                source=ThreatSource.INITIAL_ACCESS_BROKER.value,
                confidence=listing["confidence"],
                asset_criticality=item["criticality"],  # type: ignore[arg-type]
                privilege_level=listing["privilege_level"],
                hours_since_discovery=2.0,
            )

        db.insert_threats(threats)
        db.insert_stealers(stealers)
        db.insert_iab_listings(listings)
        db.recompute_asset_stats(domain)

    db.add_audit_log(
        event_type="DEMO_DATA_SEEDED",
        target_id="demo",
        action_details="Reserved documentation domains seeded with SIMULATED evidence.",
        analyst_id="SYSTEM",
    )
    logger.info("demo_seed_completed", extra={"assets": len(DEMO_ASSETS)})
    return True
