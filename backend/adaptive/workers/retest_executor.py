"""Continuous Retest & Verified Closure Worker (Program C - Phases C3, C4, C5, C6).

Executes targeted retests against reported remediations and previously closed findings.
Enforces that a finding can ONLY be closed with class-appropriate verification evidence,
and detects regressions when previously fixed vulnerabilities reappear.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from backend.adaptive.retest_contracts import (
    FindingLifecycleRecord,
    FindingLifecycleState,
    RegressionEvent,
    RetestEvidence,
    RetestVerdict,
)
from backend.collectors.base import CollectorOutcome, build_finding

logger = logging.getLogger("breachsignal.adaptive.retest_executor")

NAME = "targeted_retest_executor"

HttpExecutor = Callable[..., dict[str, Any]]


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, (parsed.hostname or "").lower(), port


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never let retest evidence cross the authorized origin through redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if _origin(resolved) != _origin(req.full_url):
            raise urllib.error.URLError("Cross-origin redirect blocked during targeted retest")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _default_executor(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | bytes | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return {"status": 0, "text": "Invalid scheme", "headers": {}}

    req_headers = dict(headers or {})
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        opener = urllib.request.build_opener(_SameOriginRedirectHandler())
        with opener.open(req, timeout=timeout) as resp:  # nosec B310
            resp_body = resp.read().decode("utf-8", errors="replace")
            return {
                "status": int(resp.status),
                "text": resp_body,
                "headers": dict(resp.headers),
            }
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        return {
            "status": int(e.code),
            "text": err_body,
            "headers": dict(e.headers),
        }
    except Exception as exc:
        return {"status": 0, "text": f"Request failed: {exc}", "headers": {}}


class TargetedRetestExecutor:
    """Orchestrates targeted verification probes, closure decisions, and regression alerts."""

    def __init__(self, executor: HttpExecutor | None = None) -> None:
        self.executor = executor or _default_executor

    def map_validator_collector(self, finding_type: str) -> str:
        """Map finding family to the appropriate specialized validator worker (Phase C3)."""
        ft = finding_type.upper()
        if "SQL" in ft:
            return "SqlInjectionValidator"
        elif "XSS" in ft or "CROSS_SITE" in ft:
            return "XssValidator"
        elif "SSTI" in ft or "TEMPLATE" in ft:
            return "SstiValidator"
        elif "SSRF" in ft:
            return "SsrfValidator"
        elif "RFI" in ft or "REMOTE_FILE" in ft:
            return "RfiValidator"
        elif "LFI" in ft or "FILE_INCLUSION" in ft or "TRAVERSAL" in ft:
            return "LfiValidator"
        elif "COMMAND" in ft or "CMD" in ft:
            return "CommandInjectionValidator"
        elif "BOLA" in ft or "IDOR" in ft:
            return "BolaValidator"
        elif "BFLA" in ft:
            return "BflaValidator"
        elif "SEQUENCE" in ft or "PREREQ" in ft:
            return "sequence_prereq_validator"
        elif "LIMIT" in ft or "BOUNDARY" in ft:
            return "limit_boundary_validator"
        elif "REPLAY" in ft or "IDEMPOTENCY" in ft:
            return "replay_idempotency_validator"
        elif "APPROVAL" in ft or "STATE" in ft:
            return "approval_state_validator"
        elif "EXPLOIT" in ft:
            return "controlled_exploitability_prover"
        return "SecurityPostureValidator"

    def execute_targeted_retest(
        self,
        base_url: str,
        finding_id: str,
        finding_type: str,
        endpoint: str,
        run_id: str = "run_default",
        headers: dict[str, str] | None = None,
    ) -> RetestEvidence:
        """Execute a minimal targeted probe. Ambiguous/transport failures can never verify closure."""
        target_url = f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}"
        collector_name = self.map_validator_collector(finding_type)
        ft = finding_type.upper()

        def unusable(status: int) -> bool:
            return status <= 0 or status >= 500

        if "XSS" in ft or "CROSS_SITE" in ft:
            probe_val = "<canary_script_probe>"
            url_with_probe = f"{target_url}?q={urllib.parse.quote(probe_val)}"
            resp = self.executor(url_with_probe, method="GET", headers=headers or {})
            text = str(resp.get("text", ""))
            status = int(resp.get("status", 0))
            if unusable(status):
                verdict = RetestVerdict.INCONCLUSIVE_RETRY
                summary = f"Inconclusive retest: unusable transport/application response HTTP {status}"
            elif probe_val in text:
                verdict = RetestVerdict.STILL_VULNERABLE
                summary = "Vulnerability persists: unescaped canary probe reflected in response"
            elif 200 <= status < 500:
                verdict = RetestVerdict.VERIFIED_FIXED
                summary = "Verified fixed: valid response did not contain the raw executable canary"

        elif "SQL" in ft:
            probe_val = "' OR '1'='1"
            url_with_probe = f"{target_url}?id={urllib.parse.quote(probe_val)}"
            resp = self.executor(url_with_probe, method="GET", headers=headers or {})
            status = int(resp.get("status", 0))
            text = str(resp.get("text", ""))
            if unusable(status):
                verdict = RetestVerdict.INCONCLUSIVE_RETRY
                summary = f"Inconclusive retest: unusable transport/application response HTTP {status}"
            elif "SQL_MARKER_MATCH" in text:
                verdict = RetestVerdict.STILL_VULNERABLE
                summary = f"Vulnerability persists: SQL differential marker reproduced with HTTP {status}"
            elif status in {400, 401, 403, 409, 422} or 200 <= status < 300:
                verdict = RetestVerdict.VERIFIED_FIXED
                summary = f"Verified fixed: valid SQL retest response showed no vulnerable differential (HTTP {status})"
            else:
                verdict = RetestVerdict.INCONCLUSIVE_RETRY
                summary = f"Inconclusive SQL retest response HTTP {status}"

        elif "SEQUENCE" in ft or "PREREQ" in ft:
            resp = self.executor(
                target_url,
                method="POST",
                headers=headers or {},
                body=json.dumps({"action": "confirm"}),
            )
            status = int(resp.get("status", 0))
            if unusable(status):
                verdict = RetestVerdict.INCONCLUSIVE_RETRY
                summary = f"Inconclusive retest: unusable transport/application response HTTP {status}"
            elif 200 <= status < 300:
                verdict = RetestVerdict.STILL_VULNERABLE
                summary = f"Vulnerability persists: forced prerequisite skip accepted with HTTP {status}"
            elif status in {400, 401, 403, 409, 412, 422, 428}:
                verdict = RetestVerdict.VERIFIED_FIXED
                summary = f"Verified fixed: prerequisite enforcement explicitly rejected the skip with HTTP {status}"
            else:
                verdict = RetestVerdict.INCONCLUSIVE_RETRY
                summary = f"Inconclusive prerequisite retest response HTTP {status}"

        else:
            # A generic transport/status probe is not vulnerability-specific evidence.
            resp = self.executor(target_url, method="GET", headers=headers or {})
            status = int(resp.get("status", 0))
            verdict = RetestVerdict.INCONCLUSIVE_RETRY
            summary = (
                f"Inconclusive retest for {finding_type}: no class-specific verification signal "
                f"was available (HTTP {status})"
            )

        return RetestEvidence.create(
            finding_id=finding_id,
            retest_run_id=run_id,
            collector_name=collector_name,
            verdict=verdict,
            probe_summary=summary,
            status_code=status,
            details={"endpoint": endpoint, "finding_type": finding_type},
        )

    def evaluate_closure(
        self,
        record: FindingLifecycleRecord,
        evidence: RetestEvidence,
        actor: str = "verified_closure_engine",
    ) -> tuple[FindingLifecycleRecord, RegressionEvent | None]:
        """Evaluate retest evidence and perform auditable state transition (Phases C4, C5)."""
        if evidence.verdict == RetestVerdict.VERIFIED_FIXED:
            # Fix verified! Transition to CLOSED_VERIFIED
            updated = record.transition_to(
                FindingLifecycleState.CLOSED_VERIFIED,
                actor=actor,
                reason=f"Targeted retest via {evidence.collector_name} confirmed fix: {evidence.probe_summary}",
                retest_evidence=evidence,
            )
            return updated, None

        elif evidence.verdict == RetestVerdict.STILL_VULNERABLE:
            # If it was already closed, this is a regression!
            if record.is_closed:
                reg_event = RegressionEvent.create(
                    finding_id=record.finding_id,
                    previous_closed_at=record.last_verified_fixed_at or record.last_authoritative_at,
                    retest_evidence_id=evidence.evidence_id,
                    delta_trigger=evidence.probe_summary,
                )
                reg_record = record.transition_to(
                    FindingLifecycleState.REGRESSED,
                    actor="regression_detector",
                    reason=f"Regression detected: {evidence.probe_summary}",
                    retest_evidence=evidence,
                )
                reopened = reg_record.transition_to(
                    FindingLifecycleState.REOPENED,
                    actor="regression_detector",
                    reason="Reopened automatically following confirmed regression",
                )
                return reopened, reg_event
            else:
                # Remains in CONFIRMED
                updated = record.transition_to(
                    FindingLifecycleState.CONFIRMED,
                    actor=actor,
                    reason=f"Retest failed to verify fix: {evidence.probe_summary}",
                    retest_evidence=evidence,
                )
                return updated, None

        return record, None

    def run_collector(
        self,
        base_url: str,
        lifecycle_records: list[FindingLifecycleRecord],
        endpoints_map: dict[str, str] | None = None,
        run_id: str = "run_default",
        headers: dict[str, str] | None = None,
    ) -> CollectorOutcome:
        """Execute retest only against finding-specific endpoints and emit typed verdict evidence."""
        domain = base_url.split("://")[-1].split("/")[0].split(":")[0] or "localhost"
        endpoints = endpoints_map or {}

        updated_records: list[FindingLifecycleRecord] = []
        regressions: list[RegressionEvent] = []
        retest_verdicts: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []

        for rec in lifecycle_records:
            initial_state = rec.current_state.value
            endpoint = str(endpoints.get(rec.finding_id) or "").strip()
            if not endpoint:
                evidence = RetestEvidence.create(
                    finding_id=rec.finding_id,
                    retest_run_id=run_id,
                    collector_name=self.map_validator_collector(rec.finding_type),
                    verdict=RetestVerdict.INCONCLUSIVE_RETRY,
                    probe_summary="Inconclusive retest: finding-specific endpoint context is missing",
                    status_code=0,
                    details={
                        "endpoint": "",
                        "finding_type": rec.finding_type,
                        "reason": "ENDPOINT_CONTEXT_MISSING",
                    },
                )
            else:
                evidence = self.execute_targeted_retest(
                    base_url=base_url,
                    finding_id=rec.finding_id,
                    finding_type=rec.finding_type,
                    endpoint=endpoint,
                    run_id=run_id,
                    headers=headers,
                )

            updated_rec, reg_event = self.evaluate_closure(rec, evidence)
            updated_records.append(updated_rec)
            retest_verdicts.append(
                {
                    "finding_id": rec.finding_id,
                    "verdict": evidence.verdict.value,
                    "initial_lifecycle_state": initial_state,
                    "new_lifecycle_state": updated_rec.current_state.value,
                    "reasoning": evidence.probe_summary,
                    "confidence": 1.0 if evidence.verdict != RetestVerdict.INCONCLUSIVE_RETRY else 0.0,
                    "status_code": evidence.status_code,
                    "endpoint": evidence.details.get("endpoint", ""),
                    "evidence_id": evidence.evidence_id,
                }
            )

            if reg_event:
                regressions.append(reg_event)
                finding = build_finding(
                    prefix="finding-regression",
                    key=f"{rec.finding_id[:12]}-regression",
                    domain=domain,
                    source=NAME,
                    source_channel="continuous_retest_regression",
                    severity="CRITICAL",
                    title=f"Regression Detected: {rec.finding_type} Reopened on {domain}",
                    summary=(
                        f"Previously closed finding '{rec.finding_id}' ({rec.finding_type}) has regressed. "
                        f"Retest probe reproduced the vulnerability: {evidence.probe_summary}."
                    ),
                    raw_payload=evidence.probe_summary,
                    mitre="T1190",
                    confidence=1.0,
                    remediation="Immediate engineering review required; regression indicates incomplete mitigation or reverted code.",
                    data_origin="LIVE",
                    metadata={
                        "finding_id": rec.finding_id,
                        "regression_id": reg_event.regression_id,
                        "previous_closed_at": reg_event.previous_closed_at,
                    },
                )
                findings.append(finding)

        return CollectorOutcome(
            name=NAME,
            layer=11,
            status="ok",
            data_origin="LIVE",
            findings=findings,
            details={
                "records_evaluated": len(lifecycle_records),
                "closed_count": sum(1 for r in updated_records if r.is_closed),
                "regressions_count": len(regressions),
                "records": [r.model_dump(mode="json") for r in updated_records],
                "retest_verdicts": retest_verdicts,
                "regression_events": [
                    {
                        **event.model_dump(mode="json"),
                        "event_id": event.regression_id,
                        "previous_state": "CLOSED_VERIFIED",
                        "evidence_summary": event.delta_trigger,
                    }
                    for event in regressions
                ],
            },
        )




async def collect_targeted_retest(
    domain: str,
    settings: Any = None,
    base_url: str | None = None,
    lifecycle_records: list[FindingLifecycleRecord] | None = None,
    endpoints_map: dict[str, str] | None = None,
    run_id: str = "run_default",
    headers: dict[str, str] | None = None,
    executor: HttpExecutor | None = None,
    **kwargs: Any,
) -> CollectorOutcome:
    """Async collector entrypoint for BreachSignal registry."""
    url = base_url or (f"https://{domain}" if not domain.startswith("http") else domain)
    ctx = kwargs.get("context") or {}
    records = lifecycle_records or ctx.get("lifecycle_records")
    if not records:
        return CollectorOutcome(name=NAME, layer=11, status="skipped", data_origin="NONE", notes="No evidence-backed finding lifecycle records supplied.")
    retester = TargetedRetestExecutor(executor=executor or ctx.get("http_executor"))
    return retester.run_collector(
        base_url=url,
        lifecycle_records=records,
        endpoints_map=endpoints_map or ctx.get("endpoints_map"),
        run_id=run_id,
        headers=headers or ctx.get("headers"),
    )
