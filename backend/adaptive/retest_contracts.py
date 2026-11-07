"""Continuous Retest & Verified Closure Contracts (Program C - Phases C1, C2, C6).

Defines finding lifecycle states, auditable transition records, remediation claims,
targeted retest evidence, freshness metrics, and regression event models.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from backend.adaptive.contracts import stable_adaptive_id


def _now() -> str:
    return datetime.now(UTC).isoformat()


class FindingLifecycleState(StrEnum):
    """Canonical lifecycle states for BreachSignal findings."""

    OPEN = "OPEN"
    CONFIRMED = "CONFIRMED"
    REMEDIATION_REPORTED = "REMEDIATION_REPORTED"
    RETEST_PENDING = "RETEST_PENDING"
    RETEST_RUNNING = "RETEST_RUNNING"
    REMEDIATED = "REMEDIATED"
    CLOSED_VERIFIED = "CLOSED_VERIFIED"
    REGRESSED = "REGRESSED"
    REOPENED = "REOPENED"
    DEFERRED = "DEFERRED"
    ACCEPTED_RISK = "ACCEPTED_RISK"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    STALE = "STALE"


class RetestVerdict(StrEnum):
    """Authoritative outcome of a targeted retest execution."""

    VERIFIED_FIXED = "VERIFIED_FIXED"
    STILL_VULNERABLE = "STILL_VULNERABLE"
    INCONCLUSIVE_RETRY = "INCONCLUSIVE_RETRY"
    REGRESSED = "REGRESSED"


class RemediationClaim(BaseModel):
    """Auditable claim that a vulnerability has been addressed (Phase C2)."""

    model_config = ConfigDict(frozen=True)

    claim_id: str
    finding_id: str
    note: str
    code_ref: str | None = None
    affected_version: str = "1.8.0"
    claimed_at: str = Field(default_factory=_now)
    expected_behavior: str = "Request rejected with HTTP 4xx or properly sanitized"

    @classmethod
    def create(
        cls,
        *,
        finding_id: str,
        note: str,
        code_ref: str | None = None,
        affected_version: str = "1.8.0",
        expected_behavior: str = "Request rejected with HTTP 4xx or properly sanitized",
    ) -> RemediationClaim:
        cid = stable_adaptive_id("remclaim", finding_id, note[:32])
        return cls(
            claim_id=cid,
            finding_id=finding_id,
            note=note,
            code_ref=code_ref,
            affected_version=affected_version,
            claimed_at=_now(),
            expected_behavior=expected_behavior,
        )


class LifecycleTransition(BaseModel):
    """Immutable audit trail of a state machine transition (Phase C1)."""

    model_config = ConfigDict(frozen=True)

    from_state: FindingLifecycleState
    to_state: FindingLifecycleState
    actor: str
    reason: str
    evidence_ref: str | None = None
    transitioned_at: str = Field(default_factory=_now)


class RetestEvidence(BaseModel):
    """Concrete evidence gathered during a targeted retest execution (Phase C4)."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str
    finding_id: str
    retest_run_id: str
    collector_name: str
    verdict: RetestVerdict
    probe_summary: str
    status_code: int = 200
    details: dict[str, Any] = Field(default_factory=dict)
    verified_at: str = Field(default_factory=_now)

    @classmethod
    def create(
        cls,
        *,
        finding_id: str,
        retest_run_id: str,
        collector_name: str,
        verdict: RetestVerdict,
        probe_summary: str,
        status_code: int = 200,
        details: dict[str, Any] | None = None,
    ) -> RetestEvidence:
        eid = stable_adaptive_id("retestev", finding_id, retest_run_id, verdict.value)
        return cls(
            evidence_id=eid,
            finding_id=finding_id,
            retest_run_id=retest_run_id,
            collector_name=collector_name,
            verdict=verdict,
            probe_summary=probe_summary,
            status_code=status_code,
            details=details or {},
            verified_at=_now(),
        )


class RegressionEvent(BaseModel):
    """Auditable record created when a closed finding reoccurs (Phase C5)."""

    model_config = ConfigDict(frozen=True)

    regression_id: str
    finding_id: str
    previous_closed_at: str
    regressed_at: str = Field(default_factory=_now)
    retest_evidence_id: str
    delta_trigger: str

    @classmethod
    def create(
        cls,
        *,
        finding_id: str,
        previous_closed_at: str,
        retest_evidence_id: str,
        delta_trigger: str,
    ) -> RegressionEvent:
        rid = stable_adaptive_id("regress", finding_id, retest_evidence_id)
        return cls(
            regression_id=rid,
            finding_id=finding_id,
            previous_closed_at=previous_closed_at,
            regressed_at=_now(),
            retest_evidence_id=retest_evidence_id,
            delta_trigger=delta_trigger,
        )


class FindingLifecycleRecord(BaseModel):
    """Aggregate entity tracking finding state, remediation, and retest history."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    target: str
    finding_type: str
    current_state: FindingLifecycleState
    transitions: tuple[LifecycleTransition, ...]
    remediation_claim: RemediationClaim | None = None
    latest_retest: RetestEvidence | None = None
    last_authoritative_at: str = Field(default_factory=_now)
    last_verified_fixed_at: str | None = None
    evidence_ttl_seconds: int = 86400

    @classmethod
    def create(
        cls,
        *,
        finding_id: str,
        target: str,
        finding_type: str,
        initial_state: FindingLifecycleState = FindingLifecycleState.OPEN,
        actor: str = "system",
        reason: str = "Initial finding discovery",
        evidence_ttl_seconds: int = 86400,
    ) -> FindingLifecycleRecord:
        now = _now()
        initial_transition = LifecycleTransition(
            from_state=FindingLifecycleState.OPEN,
            to_state=initial_state,
            actor=actor,
            reason=reason,
            transitioned_at=now,
        )
        return cls(
            finding_id=finding_id,
            target=target,
            finding_type=finding_type,
            current_state=initial_state,
            transitions=(initial_transition,),
            last_authoritative_at=now,
            evidence_ttl_seconds=evidence_ttl_seconds,
        )

    def transition_to(
        self,
        to_state: FindingLifecycleState,
        *,
        actor: str,
        reason: str,
        evidence_ref: str | None = None,
        remediation_claim: RemediationClaim | None = None,
        retest_evidence: RetestEvidence | None = None,
    ) -> FindingLifecycleRecord:
        """Create a new record instance with appended transition history."""
        now = _now()
        new_transition = LifecycleTransition(
            from_state=self.current_state,
            to_state=to_state,
            actor=actor,
            reason=reason,
            evidence_ref=evidence_ref,
            transitioned_at=now,
        )
        updated_fixed_at = self.last_verified_fixed_at
        if to_state == FindingLifecycleState.CLOSED_VERIFIED:
            updated_fixed_at = now

        return FindingLifecycleRecord(
            finding_id=self.finding_id,
            target=self.target,
            finding_type=self.finding_type,
            current_state=to_state,
            transitions=(*self.transitions, new_transition),
            remediation_claim=remediation_claim or self.remediation_claim,
            latest_retest=retest_evidence or self.latest_retest,
            last_authoritative_at=now,
            last_verified_fixed_at=updated_fixed_at,
            evidence_ttl_seconds=self.evidence_ttl_seconds,
        )

    @property
    def is_closed(self) -> bool:
        return self.current_state == FindingLifecycleState.CLOSED_VERIFIED

    @property
    def is_regressed(self) -> bool:
        return self.current_state in (FindingLifecycleState.REGRESSED, FindingLifecycleState.REOPENED)
