"""Bounded Cross-Site Scripting (XSS) Validator for BreachSignal DAST v1.

Phase 4 implements targeted, non-destructive XSS validation:
1. Distinguishes reflection from executable context (Reflection != Exploitable XSS)
2. Analyzes HTML, attribute, and JavaScript contexts
3. Verifies delimiter escaping (&lt;, &quot;, &#39;)
4. Uses harmless canary probes without weaponized code
5. Enforces negative controls and stop-on-first-proof
"""

from __future__ import annotations

import html
import logging
import re
import time
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from backend.adaptive.dast_contracts import (
    ExploitabilityVerdict,
    InjectionEvidence,
    InjectionFamily,
    InputLocation,
    PayloadCandidate,
    PayloadSafetyClass,
    ValidationObservation,
    ValidationRequest,
)
from backend.adaptive.input_surface import InputParameter
from backend.collectors.base import CollectorOutcome
from backend.security import safe_request

logger = logging.getLogger(__name__)

NAME = "XssValidator"


class XssValidator:
    """Bounded, safe XSS validation worker."""

    def __init__(self, request_executor: Any | None = None) -> None:
        self.request_executor = request_executor or self._default_executor

    def _default_executor(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        data: Any = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, str], str, float]:
        start = time.perf_counter()
        raw_body = data.encode("utf-8") if isinstance(data, str) else (data if isinstance(data, bytes) else None)
        resp = safe_request(
            url=url,
            method=method,
            headers=headers,
            body=raw_body if method != "GET" else None,
            timeout=timeout,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return int(resp.get("status", 0)), dict(resp.get("headers", {})), str(resp.get("text", "")), elapsed_ms

    def analyze_reflection_context(self, body: str, token: str) -> str:
        """Determine the DOM/syntactic context in which a token is reflected."""
        if token not in body:
            return "NONE"

        # Check inside <script>...</script>
        script_pattern = re.compile(rf"<script[^>]*>.*?(?:{re.escape(token)}).*?</script>", re.DOTALL | re.IGNORECASE)
        if script_pattern.search(body):
            return "JAVASCRIPT"

        # Check inside HTML tag attribute: <tag attr="...token..."> or <tag attr='...token...'>
        attr_pattern = re.compile(rf"<[a-zA-Z0-9_\-]+[^>]*?\b(?:value|placeholder|title|href|src|data-[a-zA-Z0-9_\-]+)=[\"'][^\"']*?{re.escape(token)}[^\"']*?[\"'][^>]*>", re.IGNORECASE)
        if attr_pattern.search(body):
            return "ATTRIBUTE"

        # Check in HTML body
        return "HTML_BODY"

    def validate_parameter(
        self,
        base_url: str,
        param: InputParameter,
        http_method: str = "GET",
        headers: dict[str, str] | None = None,
        auth_context_id: str | None = None,
    ) -> InjectionEvidence:
        """Execute bounded XSS validation against a single parameter (max 3 requests)."""
        observations: list[ValidationObservation] = []
        hdrs = headers or {}

        # -------------------------------------------------------------------
        # Step 1: Baseline / Negative Control
        # -------------------------------------------------------------------
        ctrl_token = "bs_safe_xss_ctrl_8123"
        control_payload = PayloadCandidate.create(
            family=InjectionFamily.XSS,
            safety_class=PayloadSafetyClass.NON_MUTATING,
            payload_text=ctrl_token,
            description="Safe control baseline canary",
            expected_signal="clean_reflection_check",
            negative_control=True,
        )
        ctrl_url = self._inject_param(base_url, param, control_payload.payload_text)
        req_ctrl = ValidationRequest.create(
            target_url=ctrl_url,
            input_location=param.location,
            parameter_name=param.name,
            payload=control_payload,
            method=http_method,
            headers=hdrs,
            auth_context_id=auth_context_id,
        )

        try:
            status_ctrl, resp_hdrs_ctrl, body_ctrl, elapsed_ctrl = self.request_executor(
                ctrl_url, method=http_method, headers=hdrs
            )
        except Exception as e:
            return InjectionEvidence.create(
                family=InjectionFamily.XSS,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.0,
                proof_summary=f"Baseline control request failed: {e}",
                stop_reason="BASELINE_FAILED",
            )

        ctrl_context = self.analyze_reflection_context(body_ctrl, ctrl_token)
        ctrl_reflected = ctrl_context != "NONE"
        ctrl_obs = ValidationObservation.create(
            request_id=req_ctrl.request_id,
            status_code=status_ctrl,
            elapsed_ms=elapsed_ctrl,
            response_headers=resp_hdrs_ctrl,
            body_snippet=body_ctrl[:500],
            reflected=ctrl_reflected,
        )
        observations.append(ctrl_obs)

        # If control is not reflected anywhere, parameter is not reflected at all
        if not ctrl_reflected:
            return InjectionEvidence.create(
                family=InjectionFamily.XSS,
                verdict=ExploitabilityVerdict.REJECTED,
                confidence=0.1,
                proof_summary="Input parameter is not reflected in target HTTP response; XSS hypothesis rejected.",
                observations=observations,
                negative_control_passed=True,
                stop_reason="NOT_REFLECTED",
            )

        # -------------------------------------------------------------------
        # Step 2: Safe Context Breakout Probe
        # -------------------------------------------------------------------
        breakout_canary = "bs_xss_proof_984"
        # Non-destructive proof probe containing delimiters: double-quote, single-quote, tag bracket
        breakout_probe = f"bs'{breakout_canary}\">"
        probe_payload = PayloadCandidate.create(
            family=InjectionFamily.XSS,
            safety_class=PayloadSafetyClass.LOW_IMPACT_PROBE,
            payload_text=breakout_probe,
            description="Bounded non-weaponized context breakout probe",
            expected_signal="unescaped_delimiters",
        )
        probe_url = self._inject_param(base_url, param, probe_payload.payload_text)
        req_probe = ValidationRequest.create(
            target_url=probe_url,
            input_location=param.location,
            parameter_name=param.name,
            payload=probe_payload,
            method=http_method,
            headers=hdrs,
            auth_context_id=auth_context_id,
        )

        try:
            status_p, resp_hdrs_p, body_p, elapsed_p = self.request_executor(
                probe_url, method=http_method, headers=hdrs
            )
        except Exception as e:
            return InjectionEvidence.create(
                family=InjectionFamily.XSS,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.2,
                proof_summary=f"Breakout probe request failed: {e}",
                observations=observations,
                stop_reason="PROBE_FAILED",
            )

        # Check whether raw delimiters survived or were encoded
        raw_delimiters_survived = f"'{breakout_canary}\">" in body_p or f"\"{breakout_canary}>" in body_p
        encoded_properly = (
            html.escape(breakout_probe) in body_p
            or "&quot;&gt;" in body_p
            or f"&#39;{breakout_canary}&quot;&gt;" in body_p
            or "&lt;script" in body_p
        )

        obs_p = ValidationObservation.create(
            request_id=req_probe.request_id,
            status_code=status_p,
            elapsed_ms=elapsed_p,
            response_headers=resp_hdrs_p,
            body_snippet=body_p[:500],
            reflected=breakout_canary in body_p,
            execution_marker_found=raw_delimiters_survived,
        )
        observations.append(obs_p)

        content_type = resp_hdrs_p.get("Content-Type", resp_hdrs_p.get("content-type", "")).lower()
        is_html = "text/html" in content_type or "application/xhtml+xml" in content_type or not content_type

        # Case A: Raw delimiters survived in an HTML response -> Confirmed / High Confidence
        if raw_delimiters_survived and is_html:
            return InjectionEvidence.create(
                family=InjectionFamily.XSS,
                verdict=ExploitabilityVerdict.CONFIRMED,
                confidence=0.90,
                proof_summary=f"Raw HTML delimiters survived without sanitization in {ctrl_context} context (token: {breakout_canary}).",
                observations=observations,
                negative_control_passed=True,
                stop_reason="STOP_ON_PROOF_UNESCAPED_DELIMITERS",
            )

        # Case B: Delimiters escaped -> Rejected (Safe Reflection)
        if encoded_properly or not raw_delimiters_survived:
            return InjectionEvidence.create(
                family=InjectionFamily.XSS,
                verdict=ExploitabilityVerdict.REJECTED,
                confidence=0.1,
                proof_summary=f"Input is reflected but properly HTML-entity encoded or sanitized (context: {ctrl_context}). Reflection != Vulnerability.",
                observations=observations,
                negative_control_passed=True,
                stop_reason="SAFE_ESCAPED_REFLECTION",
            )

        # Case C: Reflected in non-HTML JSON/plain text -> Safe
        return InjectionEvidence.create(
            family=InjectionFamily.XSS,
            verdict=ExploitabilityVerdict.REJECTED,
            confidence=0.1,
            proof_summary=f"Input reflected strictly within non-HTML content-type ('{content_type}'); harmless.",
            observations=observations,
            negative_control_passed=True,
            stop_reason="NON_HTML_RESPONSE",
        )

    def _inject_param(self, url: str, param: InputParameter, payload: str) -> str:
        parsed = urlparse(url)
        if param.location == InputLocation.QUERY:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            qs[param.name] = [payload]
            new_query = urlencode(qs, doseq=True)
            return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
        sep = "&" if "?" in url else "?"
        return f"{url}{sep}{param.name}={payload}"


async def collect_xss_validation(
    target: str,
    settings: Any = None,
    *,
    context: dict[str, Any] | None = None,
    http_client: Any = None,
    timeout_seconds: float = 30.0,
    parameters: list[InputParameter] | None = None,
    request_executor: Any | None = None,
) -> CollectorOutcome:
    """Async collector adapter for XSS validation."""
    clean_target = target.strip()
    if not clean_target.startswith(("http://", "https://")):
        clean_target = f"https://{clean_target}"

    validator = XssValidator(request_executor=request_executor)
    ctx = context or {}
    params = parameters or ctx.get("parameters", [])
    findings: list[dict[str, Any]] = []
    verdicts: list[dict[str, Any]] = []

    for param in params:
        evidence = validator.validate_parameter(
            base_url=clean_target,
            param=param,
            auth_context_id=ctx.get("auth_context_id"),
        )
        verdicts.append(evidence.model_dump())
        if evidence.verdict == ExploitabilityVerdict.CONFIRMED:
            findings.append({
                "title": f"Reflected XSS in parameter '{param.name}'",
                "severity": "HIGH",
                "verdict": str(evidence.verdict),
                "parameter": param.name,
                "proof_summary": evidence.proof_summary,
                "confidence": evidence.confidence,
                "evidence_id": evidence.evidence_id,
                "target": clean_target,
            })

    return CollectorOutcome(
        name=NAME,
        layer=8,
        status="ok",
        data_origin="LIVE",
        findings=findings,
        details={
            "target": clean_target,
            "parameters_evaluated": len(params),
            "verdicts": verdicts,
            "findings_count": len(findings),
        },
    )
