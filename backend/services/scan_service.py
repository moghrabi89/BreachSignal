"""
End-to-end scan pipeline.

Collectors produce evidence, the risk engine assigns every score, the NLP
extractor enriches findings, and the database persists the result atomically.
No score is pre-baked in this module.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from backend.adaptive import (
    AdaptiveRunService,
    DeterministicPlanner,
    EvidenceGraphService,
    HypothesisEngine,
    ObservationNormalizer,
    stable_adaptive_id,
)
from backend.adaptive.auth_context import (
    AuthContext,
    PersonaRole,
    create_api_key_context,
    create_bearer_context,
    create_cookie_context,
)
from backend.collectors.registry import run_collectors
from backend.collectors.surface_osint import NAME as SURFACE_OSINT_NAME
from backend.config import Settings
from backend.database import Database
from backend.engine.nlp_extractor import ThreatEntityExtractor
from backend.engine.risk_scorer import ThreatRiskScorer
from backend.models import (
    Criticality,
    DataOrigin,
    ScanRequest,
    SeverityLevel,
    ThreatFinding,
    ThreatSource,
)
from backend.providers.notifications import send as send_provider_notification

logger = logging.getLogger("BreachSignal.ScanService")


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _hours_since(timestamp: Any) -> float:
    """Convert an evidence timestamp into a bounded age in hours."""
    try:
        value = str(timestamp or "").replace("Z", "+00:00")
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return max(0.0, (datetime.now(UTC) - parsed).total_seconds() / 3600.0)
    except (TypeError, ValueError):
        return 1.0


def _is_executive(username: str) -> bool:
    lowered = (username or "").lower()
    return any(token in lowered for token in ("ceo", "cfo", "cto", "ciso", "admin", "director"))


def _build_ephemeral_runtime_context(request: ScanRequest) -> dict[str, Any]:
    """Convert API-supplied one-scan credentials into in-memory AuthContext objects.

    The source request field is excluded from Pydantic serialization, and AuthContext
    itself redacts credentials. Nothing returned here is written to SQLite directly.
    """
    bundle = request.runtime_context
    if bundle is None:
        return {}

    def build_persona(persona: Any) -> AuthContext:
        role = PersonaRole(str(persona.persona_role))
        secret = persona.credential.get_secret_value()
        common = {
            "name": persona.name,
            "target_domain": request.domain,
            "role_hint": persona.role_hint,
            "persona_role": role,
            "expires_at": persona.expires_at,
            "source": "AUTHORIZED_RUNTIME_INPUT",
        }
        if persona.credential_type == "SESSION_COOKIE":
            return create_cookie_context(
                cookie_value=secret,
                cookie_name=persona.cookie_name,
                **common,
            )
        if persona.credential_type == "API_KEY":
            return create_api_key_context(
                api_key=secret,
                header_name=persona.header_name,
                **common,
            )
        return create_bearer_context(
            token=secret,
            header_name=persona.header_name,
            **common,
        )

    owner = build_persona(bundle.owner_context) if bundle.owner_context else None
    challengers = [build_persona(item) for item in bundle.challenger_contexts]
    unauthorized = [build_persona(item) for item in bundle.unauthorized_contexts]
    all_contexts = [item for item in [owner, *challengers, *unauthorized] if item is not None]

    runtime: dict[str, Any] = {}
    if owner is not None:
        runtime["owner_context"] = owner
        runtime["auth_context"] = owner
    if challengers:
        runtime["challenger_contexts"] = challengers
    if unauthorized:
        runtime["unauthorized_contexts"] = unauthorized
    if all_contexts:
        runtime["auth_contexts"] = all_contexts
        runtime["personas"] = all_contexts

    if bundle.rfi_probe_url and bundle.rfi_canary_marker:
        runtime["rfi_probe_url"] = bundle.rfi_probe_url
        runtime["rfi_canary_marker"] = bundle.rfi_canary_marker.get_secret_value()

    return runtime


def _enrich(finding: dict[str, Any], request: ScanRequest) -> dict[str, Any]:
    text = " ".join(
        [
            str(finding.get("title", "")),
            str(finding.get("summary", "")),
            str(finding.get("raw_payload_snippet", "")),
        ]
    )
    entities = ThreatEntityExtractor.extract_entities(text)
    metadata = dict(finding.get("metadata") or {})
    metadata["entities"] = entities
    finding["metadata"] = metadata
    age_hours = _hours_since(finding.get("timestamp"))
    finding["risk_score"] = ThreatRiskScorer.calculate_score(
        severity=str(finding["severity"]),
        source=str(finding["source"]),
        confidence=float(finding.get("confidence", 0.5)),
        asset_criticality=request.criticality.value,
        is_executive=_is_executive(str(finding.get("target_entity", ""))),
        has_active_session=bool(metadata.get("has_active_session", False)),
        privilege_level=str(metadata.get("privilege_level", "User")),
        hours_since_discovery=age_hours,
    )
    finding["original_risk_score"] = finding["risk_score"]
    finding["metadata"]["risk_explain"] = ThreatRiskScorer.explain(
        severity=str(finding["severity"]),
        source=str(finding["source"]),
        confidence=float(finding.get("confidence", 0.5)),
        asset_criticality=request.criticality.value,
        is_executive=_is_executive(str(finding.get("target_entity", ""))),
        has_active_session=bool(metadata.get("has_active_session", False)),
        privilege_level=str(metadata.get("privilege_level", "User")),
        hours_since_discovery=age_hours,
    )
    return finding


def _validate(finding: dict[str, Any]) -> dict[str, Any] | None:
    try:
        return ThreatFinding.model_validate(finding).model_dump(mode="json")
    except Exception as exc:
        logger.warning("collector_contract_violation", extra={"error": str(exc)})
        return None


def _score_stealers(records: list[dict[str, Any]], request: ScanRequest) -> list[dict[str, Any]]:
    for record in records:
        record["risk_score"] = ThreatRiskScorer.calculate_score(
            severity=str(record.get("severity", SeverityLevel.HIGH.value)),
            source=ThreatSource.STEALER_LOG.value,
            confidence=float(record.get("confidence", 0.9)),
            asset_criticality=request.criticality.value,
            is_executive=_is_executive(record.get("username", "")),
            has_active_session=bool(record.get("has_active_session")),
            privilege_level="User",
            hours_since_discovery=_hours_since(record.get("timestamp")),
        )
    return records


def _score_iab(records: list[dict[str, Any]], request: ScanRequest) -> list[dict[str, Any]]:
    for record in records:
        record["risk_score"] = ThreatRiskScorer.calculate_score(
            severity=str(record.get("severity", SeverityLevel.HIGH.value)),
            source=ThreatSource.INITIAL_ACCESS_BROKER.value,
            confidence=float(record.get("confidence", 0.9)),
            asset_criticality=request.criticality.value,
            is_executive=False,
            has_active_session=False,
            privilege_level=str(record.get("privilege_level", "User")),
            hours_since_discovery=_hours_since(record.get("discovered_at")),
        )
    return records


async def run_scan(
    db: Database,
    settings: Settings,
    request: ScanRequest,
    actor: str = "scan-engine",
    initiated_by: str | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    domain = request.domain
    requested_profile = str(request.policy_profile or request.scope_preset or "LOCAL_SAFE").upper()
    execution_grant: dict[str, Any] | None = None
    if requested_profile != "LOCAL_SAFE":
        if not bool(getattr(settings, "adaptive_execution_enabled", False)):
            raise ValueError(
                "Advanced adaptive profile requested while adaptive execution is disabled"
            )
        if not request.execution_grant_id:
            raise ValueError("Advanced adaptive profile requires an execution grant")
        execution_grant = db.consume_adaptive_execution_grant(
            request.execution_grant_id,
            target=domain,
            policy_profile=requested_profile,
            consumed_by=initiated_by or actor,
        )
    scan_id = f"scan-{uuid.uuid4().hex[:12]}"
    existing_asset = db.get_asset(domain)
    organization_name = (
        request.organization_name
        or (existing_asset or {}).get("organization_name")
        or domain.split(".")[0].replace("-", " ").title()
    )

    # A scan of an existing asset must not silently downgrade its criticality
    # just because the caller omitted the optional field.
    scan_request = request
    if existing_asset and "criticality" not in request.model_fields_set:
        try:
            scan_request = request.model_copy(
                update={"criticality": Criticality(existing_asset["criticality"])}
            )
        except (KeyError, ValueError):
            pass

    outcomes = await run_collectors(domain, settings, scan_request, db)

    findings: list[dict[str, Any]] = []
    stealers: list[dict[str, Any]] = []
    iab: list[dict[str, Any]] = []
    surface_details: dict[str, Any] = {}

    for outcome in outcomes:
        for finding in outcome.findings:
            enriched = _enrich(finding, scan_request)
            validated = _validate(enriched)
            if validated:
                findings.append(validated)
        if outcome.layer == 1 and outcome.name == SURFACE_OSINT_NAME:
            surface_details = outcome.details
        if outcome.layer == 4:
            stealers.extend(_score_stealers(outcome.details.get("stealers", []), scan_request))
        if outcome.layer == 7:
            iab.extend(_score_iab(outcome.details.get("iab_listings", []), scan_request))

    scores = [float(item["risk_score"]) for item in findings]
    scores.extend(float(item["risk_score"]) for item in stealers)
    scores.extend(float(item["risk_score"]) for item in iab)
    aggregate = ThreatRiskScorer.aggregate(scores)

    live_count = sum(1 for item in findings if item["data_origin"] == DataOrigin.LIVE.value)
    manual_count = sum(1 for item in findings if item["data_origin"] == DataOrigin.MANUAL.value)
    simulated_count = sum(
        1 for item in findings if item["data_origin"] == DataOrigin.SIMULATED.value
    )
    live_count += sum(1 for item in stealers if item.get("data_origin") == DataOrigin.LIVE.value)
    manual_count += sum(
        1 for item in stealers if item.get("data_origin") == DataOrigin.MANUAL.value
    )
    simulated_count += sum(
        1 for item in stealers if item.get("data_origin") == DataOrigin.SIMULATED.value
    )
    live_count += sum(1 for item in iab if item.get("data_origin") == DataOrigin.LIVE.value)
    manual_count += sum(1 for item in iab if item.get("data_origin") == DataOrigin.MANUAL.value)
    simulated_count += sum(
        1 for item in iab if item.get("data_origin") == DataOrigin.SIMULATED.value
    )

    # Simulated rows must never influence the real risk posture. In explicit
    # demo mode they are included so the UI can be exercised offline.
    evidence_scores = []
    for item in [*findings, *stealers, *iab]:
        if settings.demo_mode or str(item.get("data_origin")) != DataOrigin.SIMULATED.value:
            evidence_scores.append(float(item["risk_score"]))
    aggregate = ThreatRiskScorer.aggregate(evidence_scores)

    asset = {
        "id": (existing_asset or {}).get("id") or str(uuid.uuid4()),
        "domain": domain,
        "organization_name": organization_name,
        "industry": (existing_asset or {}).get("industry", "Commercial Enterprise"),
        "criticality": scan_request.criticality.value,
        "created_at": (existing_asset or {}).get("created_at") or _now(),
        "monitored_keywords": (existing_asset or {}).get("monitored_keywords")
        or [domain.split(".")[0]],
        "data_origin": (
            DataOrigin.LIVE.value
            if live_count
            else DataOrigin.MANUAL.value
            if manual_count
            else DataOrigin.SIMULATED.value
        ),
    }
    db.persist_scan_atomic(asset, findings, stealers, iab)

    adaptive_hypotheses: list[dict[str, Any]] = []
    planner_decisions: list[dict[str, Any]] = []
    adaptive_run: dict[str, Any] = {}
    try:
        graph = EvidenceGraphService(db)
        previous_run = graph.latest_run_for_target(domain)
        adaptive_run_id = stable_adaptive_id("adaptive-run", scan_id)
        bundle = ObservationNormalizer().normalize_outcomes(
            target=domain,
            run_id=adaptive_run_id,
            outcomes=outcomes,
            previous_run_id=str(previous_run["id"]) if previous_run else None,
        )
        adaptive_readback = graph.commit(bundle)
        material_delta = graph.material_delta_since_prior_run(domain, adaptive_run_id)
        if bool(getattr(settings, "adaptive_execution_enabled", False)):
            req_profile = requested_profile
            ephemeral_runtime_context = _build_ephemeral_runtime_context(scan_request)
            adaptive_run = await AdaptiveRunService(
                db,
                settings,
                actor=actor,
                authorized_validation_allowed=execution_grant is not None,
                policy_profile=req_profile,
                mutation_allowed=bool(
                    execution_grant and execution_grant.get("mutation_allowed")
                ),
                execution_grant_id=(
                    str(execution_grant["id"]) if execution_grant else None
                ),
                runtime_context=ephemeral_runtime_context,
            ).continue_run(
                run_id=adaptive_run_id,
                target=domain,
                criticality=scan_request.criticality.value,
                request=scan_request,
                material_delta=material_delta,
            )
            adaptive_hypotheses = list(adaptive_run["hypotheses"])
            planner_decisions = list(adaptive_run["planner_decisions"])
        else:
            adaptive_hypotheses = HypothesisEngine(
                db, actor=actor
            ).generate_for_run(
                run_id=adaptive_run_id,
                target=domain,
                material_delta=material_delta,
            )
            planner_decisions = DeterministicPlanner(
                db, actor=actor
            ).plan_run(
                run_id=adaptive_run_id,
                target=domain,
                criticality=scan_request.criticality.value,
                material_delta=material_delta,
            )
        logger.info(
            "adaptive_evidence_committed",
            extra={
                "domain": domain,
                "adaptive_run_id": adaptive_run_id,
                "entities": adaptive_readback["counts"]["entities"],
                "relationships": adaptive_readback["counts"]["relationships"],
                "observations": adaptive_readback["counts"]["observations"],
                "hypotheses": len(adaptive_hypotheses),
                "planner_decisions": len(planner_decisions),
                "adaptive_iterations": int(adaptive_run.get("iterations", 0)),
                "adaptive_executions": int(
                    adaptive_run.get("collector_executions", 0)
                ),
                "material_delta": sum(
                    len(material_delta.get(key, []))
                    for key in (
                        "added_entities",
                        "removed_entities",
                        "added_relationships",
                        "removed_relationships",
                        "added_observations",
                        "removed_observations",
                        "changed_observations",
                    )
                ),
            },
        )
    except Exception:
        logger.exception(
            "adaptive_evidence_persist_failed",
            extra={"domain": domain, "scan_id": scan_id},
        )

    severity_breakdown: dict[str, int] = {}
    for item in findings:
        severity_breakdown[item["severity"]] = severity_breakdown.get(item["severity"], 0) + 1

    by_source: dict[str, int] = {}
    for item in findings:
        by_source[item["source"]] = by_source.get(item["source"], 0) + 1

    # Audit actor: record who initiated the scan and what executed it.
    initiated_by = initiated_by or actor
    executed_by = "SCAN_ENGINE"
    db.add_audit_log(
        event_type="SCAN_COMPLETED",
        target_id=domain,
        action_details=(
            f"Scan initiated_by={initiated_by} executed_by={executed_by} with "
            f"{len(findings)} finding(s), {len(stealers)} stealer record(s), "
            f"{len(iab)} IAB listing(s); aggregate score {aggregate}; "
            f"live={live_count} simulated={simulated_count}"
        ),
        analyst_id=executed_by,
    )

    errors = [outcome.name for outcome in outcomes if outcome.status == "error"]
    result = {
        "status": "PARTIAL" if errors else "COMPLETED",
        "scan_id": scan_id,
        "target_domain": domain,
        "organization_name": organization_name,
        "scanned_at_utc": _now(),
        "duration_ms": round((time.perf_counter() - started) * 1000, 1),
        "aggregate_risk_score": aggregate,
        "surface_osint": surface_details,
        "layers": [outcome.to_dict() for outcome in outcomes],
        "findings_breakdown": {
            "total": len(findings) + len(stealers) + len(iab),
            "threat_findings": len(findings),
            "stealer_credentials": len(stealers),
            "initial_access_listings": len(iab),
            "by_severity": severity_breakdown,
            "by_source": by_source,
        },
        "data_quality": {
            "demo_mode": settings.demo_mode,
            "live_findings": live_count,
            "simulated_findings": simulated_count,
            "simulated": simulated_count > 0,
            "note": (
                "SIMULATED rows are generated demo data and must not be treated as evidence."
                if simulated_count
                else "No simulated evidence was returned."
            ),
        },
        "threats": findings,
        "stealer_credentials": stealers,
        "initial_access": iab,
        "adaptive_hypotheses": adaptive_hypotheses,
        "planner_decisions": planner_decisions,
        "adaptive_run": adaptive_run,
        "errors": errors,
    }
    notification_provider = str(
        getattr(settings, "notification_provider", "none") or "none"
    )
    notification_on_scan = bool(getattr(settings, "notification_on_scan", False))
    notification_result: dict[str, Any] = {
        "status": "DISABLED",
        "provider": notification_provider,
        "delivered": False,
    }
    if notification_on_scan and notification_provider != "none":
        try:
            notification_result = await asyncio.to_thread(
                send_provider_notification,
                db,
                settings,
                title=f"BreachSignal scan completed: {domain}",
                message=(
                    f"Scan {scan_id} completed with aggregate risk {aggregate}; "
                    f"findings={len(findings)} stealers={len(stealers)}."
                ),
                metadata={
                    "scan_id": scan_id,
                    "target_domain": domain,
                    "aggregate_risk_score": aggregate,
                    "findings": len(findings),
                    "stealers": len(stealers),
                    "status": result["status"],
                },
            )
            db.add_audit_log(
                event_type="PROVIDER_NOTIFICATION_RESULT",
                target_id=scan_id,
                action_details=(
                    f"provider={notification_provider}; "
                    f"status={notification_result.get('status')}"
                ),
                analyst_id=executed_by,
            )
        except Exception as exc:
            logger.exception(
                "provider_notification_failed",
                extra={"domain": domain, "scan_id": scan_id},
            )
            notification_result = {
                "status": "FAILED",
                "provider": notification_provider,
                "delivered": False,
                "error": type(exc).__name__,
            }
    result["notification"] = notification_result

    logger.info(
        "scan_completed",
        extra={
            "domain": domain,
            "findings": len(findings),
            "stealers": len(stealers),
            "iab": len(iab),
            "aggregate": aggregate,
            "live": live_count,
            "simulated": simulated_count,
        },
    )
    return result
