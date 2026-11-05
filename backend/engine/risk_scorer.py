"""
Quantitative risk scoring engine.

The score is a bounded, explainable function of severity, source reliability,
asset criticality, privilege level, session validity and evidence age.
It is applied by the scan pipeline (never replaced by hard-coded values).
"""

from __future__ import annotations

import math
from datetime import UTC, datetime
from typing import Any

from backend.models import SeverityLevel, ThreatSource


class ThreatRiskScorer:
    SOURCE_WEIGHTS: dict[str, float] = {
        ThreatSource.INITIAL_ACCESS_BROKER.value: 1.00,
        ThreatSource.STEALER_LOG.value: 0.95,
        ThreatSource.CARDING_DUMP.value: 0.90,
        ThreatSource.DATA_BREACH.value: 0.90,
        ThreatSource.DARKNET_FORUM.value: 0.85,
        ThreatSource.TELEINT.value: 0.80,
        ThreatSource.CODE_REPO.value: 0.80,
        ThreatSource.EXPOSED_BUCKET.value: 0.75,
        ThreatSource.PASTE_SITE.value: 0.70,
        ThreatSource.SURFACE_OSINT.value: 0.55,
        ThreatSource.CERTIFICATE_TRANSPARENCY.value: 0.45,
    }

    SEVERITY_BASE: dict[str, float] = {
        SeverityLevel.CRITICAL.value: 95.0,
        SeverityLevel.HIGH.value: 80.0,
        SeverityLevel.MEDIUM.value: 55.0,
        SeverityLevel.LOW.value: 30.0,
        SeverityLevel.INFO.value: 10.0,
    }

    @classmethod
    def calculate_score(
        cls,
        severity: str,
        source: str,
        confidence: float,
        asset_criticality: str = "CRITICAL",
        is_executive: bool = False,
        has_active_session: bool = False,
        privilege_level: str = "User",
        hours_since_discovery: float = 1.0,
    ) -> float:
        base = cls.SEVERITY_BASE.get(severity.upper(), 50.0)
        source_weight = cls.SOURCE_WEIGHTS.get(source, 0.60)
        confidence = min(1.0, max(0.0, float(confidence)))

        privilege_mult = 1.0
        if privilege_level in {"Domain Admin", "Enterprise Admin", "Root", "CISO", "CEO"}:
            privilege_mult = 1.35
        elif privilege_level in {"Local Admin", "IT Support", "DevOps"}:
            privilege_mult = 1.20

        exec_bonus = 15.0 if is_executive else 0.0
        session_bonus = 12.0 if has_active_session else 0.0

        crit_factor = 1.0
        if asset_criticality.upper() == "CRITICAL":
            crit_factor = 1.15
        elif asset_criticality.upper() == "HIGH":
            crit_factor = 1.05
        elif asset_criticality.upper() == "LOW":
            crit_factor = 0.85

        # 14-day half-life, capped at 30 days so old unresolved access stays visible.
        decay = math.exp(-0.002 * min(max(float(hours_since_discovery), 0.0), 720.0))

        raw_score = (
            (base * source_weight * crit_factor * privilege_mult * confidence)
            + exec_bonus
            + session_bonus
        ) * decay
        return round(min(100.0, max(5.0, raw_score)), 1)

    @classmethod
    def explain(
        cls,
        severity: str,
        source: str,
        confidence: float,
        **kwargs: Any,
    ) -> dict[str, Any]:
        score = cls.calculate_score(severity, source, confidence, **kwargs)
        return {
            "score": score,
            "severity": severity.upper(),
            "source": source,
            "source_weight": cls.SOURCE_WEIGHTS.get(source, 0.60),
            "confidence": min(1.0, max(0.0, float(confidence))),
            "formula_version": "3.0",
        }

    @classmethod
    def aggregate(cls, scores: list[float]) -> float:
        """Blend the worst finding with the mean so one critical item dominates."""
        if not scores:
            return 0.0
        worst = max(scores)
        mean = sum(scores) / len(scores)
        return round(min(100.0, worst * 0.7 + mean * 0.3), 1)

    @classmethod
    def age_hours(cls, timestamp: str) -> float:
        try:
            parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return max(0.0, (datetime.now(UTC) - parsed).total_seconds() / 3600)
        except (TypeError, ValueError):
            return 1.0
