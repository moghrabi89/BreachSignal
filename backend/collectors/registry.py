"""Collector registry and orchestration."""

from __future__ import annotations

import asyncio
import inspect
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

from backend.adaptive.auth_matrix import (
    collect_authorization_matrix,
)
from backend.adaptive.execution_semantics import validate_authorized_dispatch
from backend.adaptive.workers.api_validator import (
    NAME as API_VALIDATOR_NAME,
)
from backend.adaptive.workers.api_validator import (
    collect_api_validation,
)
from backend.adaptive.workers.app_mapper import (
    NAME as APP_MAPPER_NAME,
)
from backend.adaptive.workers.app_mapper import (
    collect_app_mapping,
)
from backend.adaptive.workers.approval_state_validator import (
    collect_approval_state_validation,
)
from backend.adaptive.workers.auth_app_mapper import (
    NAME as AUTH_APP_MAPPER_NAME,
)
from backend.adaptive.workers.auth_app_mapper import (
    collect_auth_app_mapping,
)
from backend.adaptive.workers.auth_diff_validator import (
    NAME as AUTH_DIFF_VALIDATOR_NAME,
)
from backend.adaptive.workers.auth_diff_validator import (
    collect_auth_diff_validation,
)
from backend.adaptive.workers.bfla_validator import (
    NAME as BFLA_VALIDATOR_NAME,
)
from backend.adaptive.workers.bfla_validator import (
    collect_bfla_validation,
)
from backend.adaptive.workers.bola_validator import (
    NAME as BOLA_VALIDATOR_NAME,
)
from backend.adaptive.workers.bola_validator import (
    collect_bola_validation,
)
from backend.adaptive.workers.boundary_validator import (
    NAME as BOUNDARY_VALIDATOR_NAME,
)
from backend.adaptive.workers.boundary_validator import (
    collect_boundary_validation,
)
from backend.adaptive.workers.command_api_validators import (
    collect_api_input_validation,
    collect_command_injection_validation,
    collect_graphql_input_validation,
)
from backend.adaptive.workers.exploitability_prover import (
    collect_controlled_exploitability,
)
from backend.adaptive.workers.limit_boundary_validator import (
    collect_limit_boundary_validation,
)
from backend.adaptive.workers.posture_validator import (
    NAME as POSTURE_VALIDATOR_NAME,
)
from backend.adaptive.workers.posture_validator import (
    collect_posture_validation,
)
from backend.adaptive.workers.replay_idempotency_validator import (
    collect_replay_idempotency_validation,
)
from backend.adaptive.workers.retest_executor import (
    collect_targeted_retest,
)
from backend.adaptive.workers.sequence_prereq_validator import (
    collect_sequence_prereq_validation,
)
from backend.adaptive.workers.sqli_validator import (
    NAME as SQLI_VALIDATOR_NAME,
)
from backend.adaptive.workers.sqli_validator import (
    collect_sqli_validation,
)
from backend.adaptive.workers.ssti_ssrf_lfi_validators import (
    collect_lfi_validation,
    collect_ssrf_validation,
    collect_ssti_validation,
)
from backend.adaptive.workers.token_observer import (
    NAME as TOKEN_OBSERVER_NAME,
)
from backend.adaptive.workers.token_observer import (
    collect_token_observation,
)
from backend.adaptive.workers.xss_validator import (
    NAME as XSS_VALIDATOR_NAME,
)
from backend.adaptive.workers.xss_validator import (
    collect_xss_validation,
)
from backend.collectors import (
    cert_transparency,
    demo,
    dns_hygiene,
    github_live,
    hibp,
    surface_osint,
)
from backend.collectors.base import CollectorOutcome
from backend.collectors.provider_intelligence import (
    BREACH_NAME as PROVIDER_BREACH_NAME,
)
from backend.collectors.provider_intelligence import (
    REPOSITORY_NAME as PROVIDER_REPOSITORY_NAME,
)
from backend.collectors.provider_intelligence import (
    WEB_NAME as PROVIDER_WEB_NAME,
)
from backend.collectors.provider_intelligence import (
    collect_breach_intelligence,
    collect_repository_intelligence,
    collect_web_intelligence,
)
from backend.config import Settings
from backend.models import ScanRequest

logger = logging.getLogger("BreachSignal.Registry")

Collector = Callable[..., Awaitable[CollectorOutcome]]


def _skipped(name: str, layer: int, reason: str) -> CollectorOutcome:
    return CollectorOutcome(
        name=name,
        layer=layer,
        status="skipped",
        data_origin="NONE",
        notes=reason,
    )


async def _run_safely(
    collector: Collector, name: str, layer: int, domain: str, settings: Settings, *args
) -> CollectorOutcome:
    started = time.perf_counter()
    try:
        return await asyncio.wait_for(
            collector(domain, settings, *args), timeout=settings.scan_timeout_seconds
        )
    except TimeoutError:
        return CollectorOutcome(
            name=name,
            layer=layer,
            status="error",
            data_origin="NONE",
            notes=f"Collector exceeded the {settings.scan_timeout_seconds:.0f}s timeout.",
            duration_ms=(time.perf_counter() - started) * 1000,
        )
    except Exception as exc:  # pragma: no cover - defensive isolation
        logger.exception("collector_failed", extra={"collector": name, "layer": layer})
        return CollectorOutcome(
            name=name,
            layer=layer,
            status="error",
            data_origin="NONE",
            notes=f"Collector failed safely: {type(exc).__name__}",
            duration_ms=(time.perf_counter() - started) * 1000,
        )


async def run_collectors(
    domain: str,
    settings: Settings,
    request: ScanRequest,
    db: Any | None = None,
) -> list[CollectorOutcome]:
    """Run enabled collectors in parallel and always return a layer manifest."""
    tasks: list[Awaitable[CollectorOutcome]] = []
    manifest: list[CollectorOutcome] = []

    # Layer 1-2: live reconnaissance.
    if request.deep_scan_surface:
        tasks.append(_run_safely(surface_osint.collect, surface_osint.NAME, 1, domain, settings))
        tasks.append(_run_safely(dns_hygiene.collect, dns_hygiene.NAME, 1, domain, settings))
        tasks.append(
            _run_safely(cert_transparency.collect, cert_transparency.NAME, 2, domain, settings)
        )
    else:
        manifest.append(_skipped(surface_osint.NAME, 1, "Disabled by deep_scan_surface=false"))
        manifest.append(_skipped(dns_hygiene.NAME, 1, "Disabled by deep_scan_surface=false"))
        manifest.append(_skipped(cert_transparency.NAME, 2, "Disabled by deep_scan_surface=false"))

    # Demo mode is deliberately evidence-isolated: provider adapters are live
    # evidence paths and therefore never run inside a simulated demo scan.
    providers_enabled = not settings.demo_mode

    # Layer 3: provider-routed web/repository intelligence. External urlscan
    # and GitHub are optional enrichers; local/OSS adapters form the baseline.
    if providers_enabled and request.deep_scan_code:
        tasks.append(
            _run_safely(
                collect_repository_intelligence,
                PROVIDER_REPOSITORY_NAME,
                3,
                domain,
                settings,
            )
        )
    else:
        manifest.append(
            _skipped(
                PROVIDER_REPOSITORY_NAME,
                3,
                "Disabled by deep_scan_code=false",
            )
        )

    if providers_enabled and (request.deep_scan_surface or request.urlscan_enabled):
        tasks.append(
            _run_safely(
                collect_web_intelligence,
                PROVIDER_WEB_NAME,
                3,
                domain,
                settings,
                request,
            )
        )
    else:
        manifest.append(
            _skipped(
                PROVIDER_WEB_NAME,
                3,
                "Disabled by deep_scan_surface=false and urlscan_enabled=false",
            )
        )

    if request.deep_scan_code or request.deep_scan_paste:
        if settings.demo_mode and request.include_simulated:
            tasks.append(
                _run_demo(
                    demo.code_findings,
                    domain,
                    "Code & Paste Recon (simulated)",
                    3,
                )
            )
        else:
            manifest.append(
                _skipped(
                    "Code & Paste Recon (simulated)",
                    3,
                    "Simulated collector disabled",
                )
            )
    else:
        manifest.append(
            _skipped("Code & Paste Recon (simulated)", 3, "Disabled by request")
        )

    # Layer 4: local/OSS breach intelligence is the normal coverage baseline.
    # Demo mode skips every live provider to preserve SIMULATED/NONE isolation.
    if providers_enabled:
        tasks.append(
            _run_safely(
                collect_breach_intelligence,
                PROVIDER_BREACH_NAME,
                4,
                domain,
                settings,
                request,
                db,
            )
        )
    else:
        manifest.append(
            _skipped(
                PROVIDER_BREACH_NAME,
                4,
                "Disabled in demo mode to preserve simulated evidence isolation",
            )
        )

    # Stealer log monitor (simulated) remains controlled by deep_scan_stealers.
    if request.deep_scan_stealers:
        if settings.demo_mode and request.include_simulated:
            tasks.append(
                _run_demo(demo.stealer_outcome, domain, "Stealer Log Monitor (simulated)", 4)
            )
        else:
            manifest.append(
                _skipped(
                    "Stealer Log Monitor (simulated)",
                    4,
                    "Simulated collector disabled (DEMO_MODE=false)",
                )
            )
    else:
        manifest.append(_skipped("Stealer Log Monitor (simulated)", 4, "Disabled by request flag"))

    demo_layers = [
        (request.deep_scan_teleint, 5, "TELEINT Monitor (simulated)", demo.teleint_findings),
        (request.deep_scan_darknet, 6, "Darknet Crawler (simulated)", demo.tor_findings),
        (request.deep_scan_iab, 7, "Initial Access Broker Tracker (simulated)", demo.iab_outcome),
    ]
    for enabled, layer, name, factory in demo_layers:
        if not enabled:
            manifest.append(_skipped(name, layer, "Disabled by request flag"))
        elif settings.demo_mode and request.include_simulated:
            tasks.append(_run_demo(factory, domain, name, layer))
        else:
            manifest.append(_skipped(name, layer, "Simulated collector disabled (DEMO_MODE=false)"))

    outcomes = await asyncio.gather(*tasks)
    return sorted([*manifest, *outcomes], key=lambda item: item.layer)


ADAPTIVE_SAFE_COLLECTORS: dict[str, tuple[Collector, int]] = {
    surface_osint.NAME: (surface_osint.collect, 1),
    dns_hygiene.NAME: (dns_hygiene.collect, 1),
    cert_transparency.NAME: (cert_transparency.collect, 2),
    github_live.NAME: (github_live.collect, 3),
    hibp.NAME: (hibp.collect, 4),
    APP_MAPPER_NAME: (collect_app_mapping, 3),
    POSTURE_VALIDATOR_NAME: (collect_posture_validation, 3),
    API_VALIDATOR_NAME: (collect_api_validation, 3),
    BOLA_VALIDATOR_NAME: (collect_bola_validation, 3),
    BFLA_VALIDATOR_NAME: (collect_bfla_validation, 3),
    TOKEN_OBSERVER_NAME: (collect_token_observation, 3),
    AUTH_APP_MAPPER_NAME: (collect_auth_app_mapping, 8),
    AUTH_DIFF_VALIDATOR_NAME: (collect_auth_diff_validation, 8),
    BOUNDARY_VALIDATOR_NAME: (collect_boundary_validation, 8),
    "AuthorizationMatrixManager": (collect_authorization_matrix, 8),
    "collect_authorization_matrix": (collect_authorization_matrix, 8),
    SQLI_VALIDATOR_NAME: (collect_sqli_validation, 8),
    XSS_VALIDATOR_NAME: (collect_xss_validation, 8),
    "SstiValidator": (collect_ssti_validation, 8),
    "SsrfValidator": (collect_ssrf_validation, 8),
    "LfiValidator": (collect_lfi_validation, 8),
    "CommandInjectionValidator": (collect_command_injection_validation, 8),
    "ApiInputValidator": (collect_api_input_validation, 8),
    "GraphqlInputValidator": (collect_graphql_input_validation, 8),
    "sequence_prereq_validator": (collect_sequence_prereq_validation, 9),
    "replay_idempotency_validator": (collect_replay_idempotency_validation, 9),
    "limit_boundary_validator": (collect_limit_boundary_validation, 9),
    "approval_state_validator": (collect_approval_state_validation, 9),
    "controlled_exploitability_prover": (collect_controlled_exploitability, 10),
    "targeted_retest_executor": (collect_targeted_retest, 11),
}


async def run_adaptive_collector(
    collector_name: str,
    domain: str,
    settings: Settings,
    *,
    timeout_seconds: float | None = None,
    context: dict[str, Any] | None = None,
) -> CollectorOutcome:
    """Execute one existing LOCAL_SAFE collector for an adaptive action."""
    dispatch_allowed, dispatch_reason = validate_authorized_dispatch(collector_name, context)
    if not dispatch_allowed:
        return CollectorOutcome(name=collector_name, layer=0, status="blocked", data_origin="NONE", notes=dispatch_reason)

    spec = ADAPTIVE_SAFE_COLLECTORS.get(collector_name)
    if spec is None:
        return CollectorOutcome(
            name=collector_name,
            layer=0,
            status="error",
            data_origin="NONE",
            notes="Collector is outside the adaptive LOCAL_SAFE allowlist.",
        )

    collector, layer = spec
    configured = float(getattr(settings, "scan_timeout_seconds", 20.0))
    timeout = configured if timeout_seconds is None else min(configured, float(timeout_seconds))
    started = time.perf_counter()
    try:
        sig = inspect.signature(collector)
        kwargs: dict[str, Any] = {}
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if "context" in sig.parameters or has_var_kw:
            kwargs["context"] = context
        if context:
            if "invariants" in sig.parameters and "invariants" in context:
                kwargs["invariants"] = context["invariants"]
            if "hypotheses" in sig.parameters and "hypotheses" in context:
                kwargs["hypotheses"] = context["hypotheses"]
            if "lifecycle_records" in sig.parameters and "lifecycle_records" in context:
                kwargs["lifecycle_records"] = context["lifecycle_records"]
            if "parameters" in sig.parameters and "parameters" in context:
                kwargs["parameters"] = context["parameters"]
            if "run_id" in sig.parameters and "run_id" in context:
                kwargs["run_id"] = context["run_id"]

        return await asyncio.wait_for(collector(domain, settings, **kwargs), timeout=timeout)
    except TimeoutError:
        return CollectorOutcome(
            name=collector_name,
            layer=layer,
            status="error",
            data_origin="NONE",
            notes=f"Adaptive collector exceeded the {timeout:.0f}s action timeout.",
            duration_ms=(time.perf_counter() - started) * 1000,
        )
    except Exception as exc:  # pragma: no cover - defensive isolation
        logger.exception(
            "adaptive_collector_failed",
            extra={"collector": collector_name, "layer": layer, "domain": domain},
        )
        return CollectorOutcome(
            name=collector_name,
            layer=layer,
            status="error",
            data_origin="NONE",
            notes=f"Adaptive collector failed safely: {type(exc).__name__}",
            duration_ms=(time.perf_counter() - started) * 1000,
        )


async def _run_demo(
    factory: Callable[[str], CollectorOutcome], domain: str, name: str, layer: int
) -> CollectorOutcome:
    started = time.perf_counter()
    outcome = await asyncio.to_thread(factory, domain)
    outcome.duration_ms = (time.perf_counter() - started) * 1000
    return outcome
