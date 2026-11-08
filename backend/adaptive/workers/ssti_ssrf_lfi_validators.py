"""Bounded Validators for SSTI, SSRF, and LFI/RFI in BreachSignal DAST v1.

Phase 5 implements:
1. SstiValidator: Harmless deterministic math evaluations ({{7*7}} -> 49), distinguishing literal reflection from template evaluation.
2. SsrfValidator: Bounded controlled callback / fixture verification without attacking cloud metadata.
3. LfiValidator: Seeded fixture file traversal without touching sensitive OS files on arbitrary targets.
4. RfiValidator: operator-controlled remote canary inclusion with exact marker proof.
5. Deterministic negative controls for every family.
"""

from __future__ import annotations

import logging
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
)
from backend.adaptive.input_surface import InputParameter
from backend.collectors.base import CollectorOutcome
from backend.security import safe_request

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 1. SSTI Validator
# ---------------------------------------------------------------------------


class SstiValidator:
    """Bounded, safe Server-Side Template Injection validator."""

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

    def validate_parameter(
        self,
        base_url: str,
        param: InputParameter,
        http_method: str = "GET",
        headers: dict[str, str] | None = None,
        auth_context_id: str | None = None,
    ) -> InjectionEvidence:
        """Validate SSTI via harmless deterministic math expression (e.g. 7*7 -> 49)."""
        observations: list[ValidationObservation] = []
        hdrs = headers or {}

        # Step 1: Baseline Negative Control
        ctrl_token = "bs_safe_ssti_ctrl_661"
        ctrl_payload = PayloadCandidate.create(
            family=InjectionFamily.SSTI,
            safety_class=PayloadSafetyClass.NON_MUTATING,
            payload_text=ctrl_token,
            description="Safe control baseline canary",
            expected_signal="clean_reflection_check",
            negative_control=True,
        )
        ctrl_url = self._inject_param(base_url, param, ctrl_payload.payload_text)

        try:
            status_ctrl, resp_hdrs_ctrl, body_ctrl, el_ctrl = self.request_executor(
                ctrl_url, method=http_method, headers=hdrs
            )
        except Exception as e:
            return InjectionEvidence.create(
                family=InjectionFamily.SSTI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.0,
                proof_summary=f"Baseline request failed: {e}",
                stop_reason="BASELINE_FAILED",
            )

        ctrl_obs = ValidationObservation.create(
            request_id="ssti-ctrl",
            status_code=status_ctrl,
            elapsed_ms=el_ctrl,
            response_headers=resp_hdrs_ctrl,
            body_snippet=body_ctrl[:500],
            reflected=ctrl_token in body_ctrl,
        )
        observations.append(ctrl_obs)

        # Step 2: Harmless Math Evaluation Probe {{7*7}} -> 49
        math_expr = "{{7*7}}"
        expected_eval = "49"
        ssti_payload = PayloadCandidate.create(
            family=InjectionFamily.SSTI,
            safety_class=PayloadSafetyClass.LOW_IMPACT_PROBE,
            payload_text=math_expr,
            description="Harmless deterministic math evaluation expression",
            expected_signal="evaluated_49",
        )
        ssti_url = self._inject_param(base_url, param, ssti_payload.payload_text)

        try:
            status_p, resp_hdrs_p, body_p, el_p = self.request_executor(
                ssti_url, method=http_method, headers=hdrs
            )
        except Exception as e:
            return InjectionEvidence.create(
                family=InjectionFamily.SSTI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.2,
                proof_summary=f"SSTI probe failed: {e}",
                observations=observations,
                stop_reason="PROBE_FAILED",
            )

        has_eval_result = expected_eval in body_p and "49" not in body_ctrl
        has_literal_reflection = math_expr in body_p

        obs_p = ValidationObservation.create(
            request_id="ssti-eval",
            status_code=status_p,
            elapsed_ms=el_p,
            response_headers=resp_hdrs_p,
            body_snippet=body_p[:500],
            reflected=has_literal_reflection,
            execution_marker_found=has_eval_result,
        )
        observations.append(obs_p)

        # Case 1: Template evaluated the expression (49 appears, expression itself was processed)
        if has_eval_result and not has_literal_reflection:
            return InjectionEvidence.create(
                family=InjectionFamily.SSTI,
                verdict=ExploitabilityVerdict.CONFIRMED,
                confidence=0.90,
                proof_summary=f"Deterministic SSTI confirmed: expression '{math_expr}' evaluated to '{expected_eval}' without literal echo.",
                observations=observations,
                negative_control_passed=True,
                stop_reason="STOP_ON_PROOF_SSTI_EVALUATED",
            )

        # Case 2: Literal reflection (not evaluated) -> Rejected
        if has_literal_reflection:
            return InjectionEvidence.create(
                family=InjectionFamily.SSTI,
                verdict=ExploitabilityVerdict.REJECTED,
                confidence=0.1,
                proof_summary=f"Expression '{math_expr}' reflected literally as text without server-side template evaluation.",
                observations=observations,
                negative_control_passed=True,
                stop_reason="LITERAL_REFLECTION_NOT_EVALUATED",
            )

        return InjectionEvidence.create(
            family=InjectionFamily.SSTI,
            verdict=ExploitabilityVerdict.REJECTED,
            confidence=0.1,
            proof_summary="No template evaluation or reflection observed.",
            observations=observations,
            negative_control_passed=True,
            stop_reason="NO_SIGNAL",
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


# ---------------------------------------------------------------------------
# 2. SSRF Validator
# ---------------------------------------------------------------------------


class SsrfValidator:
    """Bounded, safe Server-Side Request Forgery validator."""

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

    def validate_parameter(
        self,
        base_url: str,
        param: InputParameter,
        http_method: str = "GET",
        headers: dict[str, str] | None = None,
        auth_context_id: str | None = None,
        fixture_callback_verifier: Any | None = None,
    ) -> InjectionEvidence:
        """Validate SSRF using controlled local fixture loopback probe without targeting cloud metadata."""
        observations: list[ValidationObservation] = []
        hdrs = headers or {}

        # Step 1: Baseline with standard external domain
        safe_url = "https://example.com/safe_baseline"
        ctrl_payload = PayloadCandidate.create(
            family=InjectionFamily.SSRF,
            safety_class=PayloadSafetyClass.NON_MUTATING,
            payload_text=safe_url,
            description="Safe public domain control",
            expected_signal="normal_fetch_or_validation",
            negative_control=True,
        )
        ctrl_req_url = self._inject_param(base_url, param, ctrl_payload.payload_text)

        try:
            status_ctrl, resp_hdrs_ctrl, body_ctrl, el_ctrl = self.request_executor(
                ctrl_req_url, method=http_method, headers=hdrs
            )
        except Exception as e:
            return InjectionEvidence.create(
                family=InjectionFamily.SSRF,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.0,
                proof_summary=f"Baseline request failed: {e}",
                stop_reason="BASELINE_FAILED",
            )

        ctrl_obs = ValidationObservation.create(
            request_id="ssrf-ctrl",
            status_code=status_ctrl,
            elapsed_ms=el_ctrl,
            response_headers=resp_hdrs_ctrl,
            body_snippet=body_ctrl[:500],
        )
        observations.append(ctrl_obs)

        # Step 2: Controlled fixture loopback probe (127.0.0.1 or local fixture)
        loopback_probe = "http://127.0.0.1:8080/canary_ssrf_token_7712"
        ssrf_payload = PayloadCandidate.create(
            family=InjectionFamily.SSRF,
            safety_class=PayloadSafetyClass.LOW_IMPACT_PROBE,
            payload_text=loopback_probe,
            description="Controlled local loopback canary probe",
            expected_signal="loopback_fetch_observed",
        )
        ssrf_req_url = self._inject_param(base_url, param, ssrf_payload.payload_text)

        try:
            status_p, resp_hdrs_p, body_p, el_p = self.request_executor(
                ssrf_req_url, method=http_method, headers=hdrs
            )
        except Exception as e:
            return InjectionEvidence.create(
                family=InjectionFamily.SSRF,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.2,
                proof_summary=f"SSRF probe request failed: {e}",
                observations=observations,
                stop_reason="PROBE_FAILED",
            )

        # Check if backend relayed local response content or fixture callback was triggered
        callback_verified = False
        if fixture_callback_verifier:
            callback_verified = fixture_callback_verifier("canary_ssrf_token_7712")

        relayed_internal_content = "canary_ssrf_token_7712" in body_p and "canary_ssrf_token_7712" not in body_ctrl

        obs_p = ValidationObservation.create(
            request_id="ssrf-loopback",
            status_code=status_p,
            elapsed_ms=el_p,
            response_headers=resp_hdrs_p,
            body_snippet=body_p[:500],
            execution_marker_found=relayed_internal_content or callback_verified,
        )
        observations.append(obs_p)

        if relayed_internal_content or callback_verified:
            return InjectionEvidence.create(
                family=InjectionFamily.SSRF,
                verdict=ExploitabilityVerdict.CONFIRMED,
                confidence=0.90,
                proof_summary="Server-Side Request Forgery confirmed: target fetched and relayed local loopback canary content.",
                observations=observations,
                negative_control_passed=True,
                stop_reason="STOP_ON_PROOF_SSRF_RELAY",
            )

        # If rejected or blocked with 400/403 (e.g. invalid URL or private IP blocked)
        if status_p in (400, 403, 422):
            return InjectionEvidence.create(
                family=InjectionFamily.SSRF,
                verdict=ExploitabilityVerdict.REJECTED,
                confidence=0.1,
                proof_summary=f"Target rejected internal loopback probe with HTTP {status_p}; SSRF protection active.",
                observations=observations,
                negative_control_passed=True,
                stop_reason="LOOPBACK_BLOCKED",
            )

        return InjectionEvidence.create(
            family=InjectionFamily.SSRF,
            verdict=ExploitabilityVerdict.REJECTED,
            confidence=0.1,
            proof_summary="Target did not fetch or relay local loopback probe.",
            observations=observations,
            negative_control_passed=True,
            stop_reason="NO_OUTBOUND_FETCH",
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


# ---------------------------------------------------------------------------
# 3. LFI / RFI Validator
# ---------------------------------------------------------------------------


class LfiValidator:
    """Bounded, safe Local File Inclusion (LFI/RFI) validator."""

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

    def validate_parameter(
        self,
        base_url: str,
        param: InputParameter,
        http_method: str = "GET",
        headers: dict[str, str] | None = None,
        auth_context_id: str | None = None,
        seeded_fixture_marker: str = "bs_fixture_canary_content_5521",
    ) -> InjectionEvidence:
        """Validate LFI using seeded fixture path traversal without touching OS files."""
        observations: list[ValidationObservation] = []
        hdrs = headers or {}

        # Step 1: Baseline with standard non-existent file
        ctrl_path = "non_existent_doc_8172.txt"
        ctrl_payload = PayloadCandidate.create(
            family=InjectionFamily.LFI_RFI,
            safety_class=PayloadSafetyClass.NON_MUTATING,
            payload_text=ctrl_path,
            description="Safe non-existent file baseline",
            expected_signal="404_or_clean_missing",
            negative_control=True,
        )
        ctrl_url = self._inject_param(base_url, param, ctrl_payload.payload_text)

        try:
            status_ctrl, resp_hdrs_ctrl, body_ctrl, el_ctrl = self.request_executor(
                ctrl_url, method=http_method, headers=hdrs
            )
        except Exception as e:
            return InjectionEvidence.create(
                family=InjectionFamily.LFI_RFI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.0,
                proof_summary=f"Baseline request failed: {e}",
                stop_reason="BASELINE_FAILED",
            )

        ctrl_obs = ValidationObservation.create(
            request_id="lfi-ctrl",
            status_code=status_ctrl,
            elapsed_ms=el_ctrl,
            response_headers=resp_hdrs_ctrl,
            body_snippet=body_ctrl[:500],
        )
        observations.append(ctrl_obs)

        # Step 2: Bounded Traversal Probe to seeded fixture
        # Non-destructive relative traversal to seeded fixture
        traversal_probe = "../../fixtures/seeded_canary.txt"
        lfi_payload = PayloadCandidate.create(
            family=InjectionFamily.LFI_RFI,
            safety_class=PayloadSafetyClass.LOW_IMPACT_PROBE,
            payload_text=traversal_probe,
            description="Bounded relative traversal to fixture",
            expected_signal="seeded_fixture_token",
        )
        lfi_url = self._inject_param(base_url, param, lfi_payload.payload_text)

        try:
            status_p, resp_hdrs_p, body_p, el_p = self.request_executor(
                lfi_url, method=http_method, headers=hdrs
            )
        except Exception as e:
            return InjectionEvidence.create(
                family=InjectionFamily.LFI_RFI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.2,
                proof_summary=f"LFI probe request failed: {e}",
                observations=observations,
                stop_reason="PROBE_FAILED",
            )

        marker_found = seeded_fixture_marker in body_p and seeded_fixture_marker not in body_ctrl
        obs_p = ValidationObservation.create(
            request_id="lfi-traversal",
            status_code=status_p,
            elapsed_ms=el_p,
            response_headers=resp_hdrs_p,
            body_snippet=body_p[:500],
            execution_marker_found=marker_found,
        )
        observations.append(obs_p)

        if marker_found:
            return InjectionEvidence.create(
                family=InjectionFamily.LFI_RFI,
                verdict=ExploitabilityVerdict.CONFIRMED,
                confidence=0.90,
                proof_summary=f"Local File Inclusion confirmed: seeded fixture content was retrieved via path traversal ('{traversal_probe}').",
                observations=observations,
                negative_control_passed=True,
                stop_reason="STOP_ON_PROOF_LFI_RETRIEVED",
            )

        return InjectionEvidence.create(
            family=InjectionFamily.LFI_RFI,
            verdict=ExploitabilityVerdict.REJECTED,
            confidence=0.1,
            proof_summary="Path traversal probe did not disclose file content; parameter is resilient.",
            observations=observations,
            negative_control_passed=True,
            stop_reason="NO_FILE_LEAK",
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


# ---------------------------------------------------------------------------
# 4. Remote File Inclusion Validator
# ---------------------------------------------------------------------------


class RfiValidator:
    """Prove remote file inclusion only with an explicitly controlled remote canary."""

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
        raw_body = (
            data.encode("utf-8")
            if isinstance(data, str)
            else (data if isinstance(data, bytes) else None)
        )
        resp = safe_request(
            url=url,
            method=method,
            headers=headers,
            body=raw_body if method != "GET" else None,
            timeout=timeout,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return (
            int(resp.get("status", 0)),
            dict(resp.get("headers", {})),
            str(resp.get("text", "")),
            elapsed_ms,
        )

    @staticmethod
    def _inject_param(url: str, param: InputParameter, payload: str) -> str:
        parsed = urlparse(url)
        if param.location == InputLocation.QUERY:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            qs[param.name] = [payload]
            new_query = urlencode(qs, doseq=True)
            return urlunparse(
                (
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    parsed.params,
                    new_query,
                    parsed.fragment,
                )
            )
        sep = "&" if "?" in url else "?"
        return f"{url}{sep}{param.name}={payload}"

    def validate_parameter(
        self,
        base_url: str,
        param: InputParameter,
        *,
        rfi_probe_url: str,
        rfi_canary_marker: str,
        http_method: str = "GET",
        headers: dict[str, str] | None = None,
        auth_context_id: str | None = None,
    ) -> InjectionEvidence:
        del auth_context_id
        observations: list[ValidationObservation] = []
        hdrs = headers or {}
        probe = urlparse(rfi_probe_url)
        target = urlparse(base_url)
        if (
            probe.scheme not in {"http", "https"}
            or not probe.netloc
            or probe.username
            or probe.password
            or not rfi_canary_marker.strip()
        ):
            return InjectionEvidence.create(
                family=InjectionFamily.LFI_RFI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.0,
                proof_summary="RFI validation requires an absolute controlled HTTP(S) canary URL and marker.",
                stop_reason="RFI_CANARY_INVALID",
            )

        target_port = target.port or (443 if target.scheme == "https" else 80)
        probe_port = probe.port or (443 if probe.scheme == "https" else 80)
        same_origin = (
            target.scheme.lower(),
            (target.hostname or "").lower(),
            target_port,
        ) == (
            probe.scheme.lower(),
            (probe.hostname or "").lower(),
            probe_port,
        )
        if same_origin:
            return InjectionEvidence.create(
                family=InjectionFamily.LFI_RFI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.0,
                proof_summary="RFI canary must be remote from the target origin.",
                stop_reason="RFI_CANARY_NOT_REMOTE",
            )

        # Reserved .invalid is the negative control: it cannot identify an operator resource.
        control_value = "https://breachsignal-rfi-control.invalid/not-present.txt"
        control_url = self._inject_param(base_url, param, control_value)
        try:
            status_ctrl, hdr_ctrl, body_ctrl, elapsed_ctrl = self.request_executor(
                control_url, method=http_method, headers=hdrs
            )
        except Exception as exc:
            return InjectionEvidence.create(
                family=InjectionFamily.LFI_RFI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.0,
                proof_summary=f"RFI negative control request failed: {exc}",
                stop_reason="RFI_BASELINE_FAILED",
            )

        observations.append(
            ValidationObservation.create(
                request_id="rfi-control",
                status_code=status_ctrl,
                elapsed_ms=elapsed_ctrl,
                response_headers=hdr_ctrl,
                body_snippet=body_ctrl[:500],
                execution_marker_found=rfi_canary_marker in body_ctrl,
            )
        )
        if rfi_canary_marker in body_ctrl:
            return InjectionEvidence.create(
                family=InjectionFamily.LFI_RFI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.0,
                proof_summary="RFI canary marker was already present in the negative-control response.",
                observations=observations,
                stop_reason="RFI_BASELINE_CONTAMINATED",
            )

        probe_request_url = self._inject_param(base_url, param, rfi_probe_url)
        try:
            status_probe, hdr_probe, body_probe, elapsed_probe = self.request_executor(
                probe_request_url, method=http_method, headers=hdrs
            )
        except Exception as exc:
            return InjectionEvidence.create(
                family=InjectionFamily.LFI_RFI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.2,
                proof_summary=f"RFI controlled-canary probe failed: {exc}",
                observations=observations,
                stop_reason="RFI_PROBE_FAILED",
            )

        marker_found = rfi_canary_marker in body_probe
        observations.append(
            ValidationObservation.create(
                request_id="rfi-controlled-remote-canary",
                status_code=status_probe,
                elapsed_ms=elapsed_probe,
                response_headers=hdr_probe,
                body_snippet=body_probe[:500],
                execution_marker_found=marker_found,
            )
        )
        if marker_found:
            return InjectionEvidence.create(
                family=InjectionFamily.LFI_RFI,
                verdict=ExploitabilityVerdict.CONFIRMED,
                confidence=0.95,
                proof_summary=(
                    "Remote File Inclusion confirmed: target response contained the exact "
                    "operator-controlled remote canary marker after the remote URL was supplied "
                    f"through parameter '{param.name}'."
                ),
                observations=observations,
                negative_control_passed=True,
                stop_reason="STOP_ON_PROOF_RFI_REMOTE_CONTENT_INCLUDED",
            )

        if status_probe <= 0 or status_probe >= 500:
            return InjectionEvidence.create(
                family=InjectionFamily.LFI_RFI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.1,
                proof_summary=f"RFI probe returned unusable HTTP {status_probe}; no conclusion.",
                observations=observations,
                negative_control_passed=True,
                stop_reason="RFI_PROBE_UNUSABLE",
            )

        return InjectionEvidence.create(
            family=InjectionFamily.LFI_RFI,
            verdict=ExploitabilityVerdict.REJECTED,
            confidence=0.2,
            proof_summary="Controlled remote canary content was not included in the target response.",
            observations=observations,
            negative_control_passed=True,
            stop_reason="NO_REMOTE_FILE_INCLUSION_SIGNAL",
        )


# ---------------------------------------------------------------------------
# Collector Adapters
# ---------------------------------------------------------------------------


async def collect_ssti_validation(
    target: str,
    settings: Any = None,
    *,
    context: dict[str, Any] | None = None,
    http_client: Any = None,
    timeout_seconds: float = 30.0,
    parameters: list[InputParameter] | None = None,
    request_executor: Any | None = None,
) -> CollectorOutcome:
    clean_target = target.strip()
    if not clean_target.startswith(("http://", "https://")):
        clean_target = f"https://{clean_target}"

    validator = SstiValidator(request_executor=request_executor)
    ctx = context or {}
    params = parameters or ctx.get("parameters", [])
    findings: list[dict[str, Any]] = []
    verdicts: list[dict[str, Any]] = []

    for param in params:
        ev = validator.validate_parameter(clean_target, param, auth_context_id=ctx.get("auth_context_id"))
        verdicts.append(ev.model_dump())
        if ev.verdict == ExploitabilityVerdict.CONFIRMED:
            findings.append({
                "title": f"SSTI in parameter '{param.name}'",
                "severity": "CRITICAL",
                "verdict": str(ev.verdict),
                "parameter": param.name,
                "proof_summary": ev.proof_summary,
                "confidence": ev.confidence,
                "evidence_id": ev.evidence_id,
                "target": clean_target,
            })

    return CollectorOutcome(
        name="SstiValidator",
        layer=8,
        status="ok",
        data_origin="LIVE",
        findings=findings,
        details={"target": clean_target, "parameters_evaluated": len(params), "verdicts": verdicts, "findings_count": len(findings)},
    )


async def collect_ssrf_validation(
    target: str,
    settings: Any = None,
    *,
    context: dict[str, Any] | None = None,
    http_client: Any = None,
    timeout_seconds: float = 30.0,
    parameters: list[InputParameter] | None = None,
    request_executor: Any | None = None,
) -> CollectorOutcome:
    clean_target = target.strip()
    if not clean_target.startswith(("http://", "https://")):
        clean_target = f"https://{clean_target}"

    validator = SsrfValidator(request_executor=request_executor)
    ctx = context or {}
    params = parameters or ctx.get("parameters", [])
    findings: list[dict[str, Any]] = []
    verdicts: list[dict[str, Any]] = []

    for param in params:
        ev = validator.validate_parameter(clean_target, param, auth_context_id=ctx.get("auth_context_id"))
        verdicts.append(ev.model_dump())
        if ev.verdict == ExploitabilityVerdict.CONFIRMED:
            findings.append({
                "title": f"SSRF in parameter '{param.name}'",
                "severity": "HIGH",
                "verdict": str(ev.verdict),
                "parameter": param.name,
                "proof_summary": ev.proof_summary,
                "confidence": ev.confidence,
                "evidence_id": ev.evidence_id,
                "target": clean_target,
            })

    return CollectorOutcome(
        name="SsrfValidator",
        layer=8,
        status="ok",
        data_origin="LIVE",
        findings=findings,
        details={"target": clean_target, "parameters_evaluated": len(params), "verdicts": verdicts, "findings_count": len(findings)},
    )


async def collect_lfi_validation(
    target: str,
    settings: Any = None,
    *,
    context: dict[str, Any] | None = None,
    http_client: Any = None,
    timeout_seconds: float = 30.0,
    parameters: list[InputParameter] | None = None,
    request_executor: Any | None = None,
) -> CollectorOutcome:
    clean_target = target.strip()
    if not clean_target.startswith(("http://", "https://")):
        clean_target = f"https://{clean_target}"

    validator = LfiValidator(request_executor=request_executor)
    ctx = context or {}
    params = parameters or ctx.get("parameters", [])
    findings: list[dict[str, Any]] = []
    verdicts: list[dict[str, Any]] = []

    for param in params:
        ev = validator.validate_parameter(clean_target, param, auth_context_id=ctx.get("auth_context_id"))
        verdicts.append(ev.model_dump())
        if ev.verdict == ExploitabilityVerdict.CONFIRMED:
            findings.append({
                "title": f"LFI in parameter '{param.name}'",
                "severity": "HIGH",
                "verdict": str(ev.verdict),
                "parameter": param.name,
                "proof_summary": ev.proof_summary,
                "confidence": ev.confidence,
                "evidence_id": ev.evidence_id,
                "target": clean_target,
            })

    return CollectorOutcome(
        name="LfiValidator",
        layer=8,
        status="ok",
        data_origin="LIVE",
        findings=findings,
        details={"target": clean_target, "parameters_evaluated": len(params), "verdicts": verdicts, "findings_count": len(findings)},
    )


async def collect_rfi_validation(
    target: str,
    settings: Any = None,
    *,
    context: dict[str, Any] | None = None,
    http_client: Any = None,
    timeout_seconds: float = 30.0,
    parameters: list[InputParameter] | None = None,
    request_executor: Any | None = None,
    rfi_probe_url: str | None = None,
    rfi_canary_marker: str | None = None,
) -> CollectorOutcome:
    """Validate true remote inclusion using only an explicitly configured operator canary."""
    del settings, http_client, timeout_seconds
    clean_target = target.strip()
    if not clean_target.startswith(("http://", "https://")):
        clean_target = f"https://{clean_target}"

    ctx = context or {}
    params = parameters or ctx.get("parameters", [])
    probe_url = str(rfi_probe_url or ctx.get("rfi_probe_url") or "").strip()
    marker = str(rfi_canary_marker or ctx.get("rfi_canary_marker") or "").strip()
    if not probe_url or not marker:
        return CollectorOutcome(
            name="RfiValidator",
            layer=8,
            status="skipped",
            data_origin="NONE",
            notes="RFI requires an explicit operator-controlled canary URL and marker.",
            details={"target": clean_target, "reason": "RFI_CANARY_CONTEXT_MISSING"},
        )

    validator = RfiValidator(request_executor=request_executor)
    findings: list[dict[str, Any]] = []
    verdicts: list[dict[str, Any]] = []
    for param in params:
        ev = validator.validate_parameter(
            clean_target,
            param,
            rfi_probe_url=probe_url,
            rfi_canary_marker=marker,
            auth_context_id=ctx.get("auth_context_id"),
        )
        verdicts.append(ev.model_dump())
        if ev.verdict == ExploitabilityVerdict.CONFIRMED:
            findings.append(
                {
                    "title": f"RFI in parameter '{param.name}'",
                    "severity": "HIGH",
                    "verdict": str(ev.verdict),
                    "parameter": param.name,
                    "proof_summary": ev.proof_summary,
                    "confidence": ev.confidence,
                    "evidence_id": ev.evidence_id,
                    "target": clean_target,
                    "metadata": {
                        "mode": "CONTROLLED_REMOTE_CANARY",
                        "remote_origin": urlparse(probe_url).netloc,
                    },
                }
            )

    return CollectorOutcome(
        name="RfiValidator",
        layer=8,
        status="ok",
        data_origin="LIVE",
        findings=findings,
        details={
            "target": clean_target,
            "parameters_evaluated": len(params),
            "verdicts": verdicts,
            "findings_count": len(findings),
            "rfi_mode": "CONTROLLED_REMOTE_CANARY",
        },
    )
