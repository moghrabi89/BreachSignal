"""Bounded SQL Injection Validator for BreachSignal DAST v1.

Phase 3 implements bounded, non-destructive SQL Injection validation using:
1. Baseline/control request
2. Safe error-signal detection
3. Controlled boolean-differential analysis
4. Stop-on-first-proof guarantee
5. Negative controls to eliminate false positives
6. Strict request budget (max 4 requests per input)
"""

from __future__ import annotations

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

NAME = "SqlInjectionValidator"

# Known database error signatures across major engines
SQL_ERROR_PATTERNS = [
    # SQLite
    re.compile(r"sqlite3\.OperationalError", re.IGNORECASE),
    re.compile(r"syntax error", re.IGNORECASE),
    re.compile(r"unrecognized token", re.IGNORECASE),
    re.compile(r"incomplete input", re.IGNORECASE),
    # PostgreSQL
    re.compile(r"syntax error at or near", re.IGNORECASE),
    re.compile(r"psycopg2\.errors", re.IGNORECASE),
    re.compile(r"PG::SyntaxError", re.IGNORECASE),
    # MySQL / MariaDB
    re.compile(r"You have an error in your SQL syntax", re.IGNORECASE),
    re.compile(r"Warning:\s*mysql_", re.IGNORECASE),
    re.compile(r"MySQLSyntaxErrorException", re.IGNORECASE),
    # MSSQL
    re.compile(r"Unclosed quotation mark before the character string", re.IGNORECASE),
    re.compile(r"Microsoft OLE DB Provider for SQL Server", re.IGNORECASE),
    re.compile(r"Driver.*SQL[\-\_\ ]*Server", re.IGNORECASE),
    # Oracle
    re.compile(r"ORA-01756", re.IGNORECASE),
    re.compile(r"ORA-00933", re.IGNORECASE),
]


class SqlInjectionValidator:
    """Bounded, safe SQL injection validation worker."""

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

    def _detect_sql_error(self, body: str) -> str | None:
        for pattern in SQL_ERROR_PATTERNS:
            match = pattern.search(body)
            if match:
                return match.group(0)
        return None

    def validate_parameter(
        self,
        base_url: str,
        param: InputParameter,
        http_method: str = "GET",
        headers: dict[str, str] | None = None,
        auth_context_id: str | None = None,
    ) -> InjectionEvidence:
        """Execute bounded SQL injection validation against a single parameter.

        Follows strict budget (max 4 requests):
        1. Negative control / baseline
        2. Safe error probe
        3. Boolean TRUE probe (if needed)
        4. Boolean FALSE probe (if needed)
        """
        observations: list[ValidationObservation] = []
        hdrs = headers or {}

        # -------------------------------------------------------------------
        # Step 1: Negative Control (Baseline)
        # -------------------------------------------------------------------
        control_payload = PayloadCandidate.create(
            family=InjectionFamily.SQLI,
            safety_class=PayloadSafetyClass.NON_MUTATING,
            payload_text="bs_safe_ctrl_9128",
            description="Safe control baseline probe",
            expected_signal="clean_response",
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
            status, resp_hdrs, body, elapsed = self.request_executor(
                ctrl_url, method=http_method, headers=hdrs
            )
        except Exception as e:
            return InjectionEvidence.create(
                family=InjectionFamily.SQLI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.0,
                proof_summary=f"Baseline control request failed: {e}",
                stop_reason="BASELINE_FAILED",
            )

        baseline_has_error = self._detect_sql_error(body)
        ctrl_obs = ValidationObservation.create(
            request_id=req_ctrl.request_id,
            status_code=status,
            elapsed_ms=elapsed,
            response_headers=resp_hdrs,
            body_snippet=body[:500],
            error_detected=bool(baseline_has_error),
        )
        observations.append(ctrl_obs)

        # If baseline itself exhibits SQL errors, it's not a reliable injection signal
        if baseline_has_error:
            return InjectionEvidence.create(
                family=InjectionFamily.SQLI,
                verdict=ExploitabilityVerdict.REJECTED,
                confidence=0.1,
                proof_summary="Target emits SQL errors on baseline control input; signal rejected as false positive.",
                observations=observations,
                negative_control_passed=False,
                stop_reason="BASELINE_UNSTABLE",
            )

        # -------------------------------------------------------------------
        # Step 2: Safe Error Probe
        # -------------------------------------------------------------------
        error_payload = PayloadCandidate.create(
            family=InjectionFamily.SQLI,
            safety_class=PayloadSafetyClass.LOW_IMPACT_PROBE,
            payload_text="'",
            description="Bounded single-quote syntax anomaly probe",
            expected_signal="sql_syntax_error",
        )
        err_url = self._inject_param(base_url, param, error_payload.payload_text)
        req_err = ValidationRequest.create(
            target_url=err_url,
            input_location=param.location,
            parameter_name=param.name,
            payload=error_payload,
            method=http_method,
            headers=hdrs,
            auth_context_id=auth_context_id,
        )

        try:
            status_err, resp_hdrs_err, body_err, elapsed_err = self.request_executor(
                err_url, method=http_method, headers=hdrs
            )
        except Exception as e:
            return InjectionEvidence.create(
                family=InjectionFamily.SQLI,
                verdict=ExploitabilityVerdict.INSUFFICIENT_EVIDENCE,
                confidence=0.2,
                proof_summary=f"Error probe request failed: {e}",
                observations=observations,
                stop_reason="REQUEST_FAILED",
            )

        error_match = self._detect_sql_error(body_err)
        err_obs = ValidationObservation.create(
            request_id=req_err.request_id,
            status_code=status_err,
            elapsed_ms=elapsed_err,
            response_headers=resp_hdrs_err,
            body_snippet=body_err[:500],
            error_detected=bool(error_match),
        )
        observations.append(err_obs)

        # Stop-on-first-proof: If distinctive SQL error matches with high confidence
        if error_match:
            return InjectionEvidence.create(
                family=InjectionFamily.SQLI,
                verdict=ExploitabilityVerdict.SQL_ERROR_SIGNAL,
                confidence=0.85,
                proof_summary=f"Deterministic SQL syntax error signal detected: '{error_match}' in response to bounded quote probe.",
                observations=observations,
                negative_control_passed=True,
                stop_reason="STOP_ON_PROOF_SQL_ERROR",
            )

        # -------------------------------------------------------------------
        # Step 3 & 4: Controlled Boolean Differential Probes
        # -------------------------------------------------------------------
        bool_true_payload = PayloadCandidate.create(
            family=InjectionFamily.SQLI,
            safety_class=PayloadSafetyClass.LOW_IMPACT_PROBE,
            payload_text="' OR '1'='1",
            description="Bounded boolean TRUE condition probe",
            expected_signal="boolean_true_match",
        )
        bool_false_payload = PayloadCandidate.create(
            family=InjectionFamily.SQLI,
            safety_class=PayloadSafetyClass.LOW_IMPACT_PROBE,
            payload_text="' AND '1'='2",
            description="Bounded boolean FALSE condition probe",
            expected_signal="boolean_false_mismatch",
        )

        url_true = self._inject_param(base_url, param, bool_true_payload.payload_text)
        url_false = self._inject_param(base_url, param, bool_false_payload.payload_text)

        try:
            status_true, _, body_true, el_t = self.request_executor(url_true, method=http_method, headers=hdrs)
            status_false, _, body_false, el_f = self.request_executor(url_false, method=http_method, headers=hdrs)
        except Exception:
            return InjectionEvidence.create(
                family=InjectionFamily.SQLI,
                verdict=ExploitabilityVerdict.REJECTED,
                confidence=0.1,
                proof_summary="Boolean probe execution interrupted; insufficient evidence.",
                observations=observations,
                stop_reason="PROBE_FAILED",
            )

        obs_true = ValidationObservation.create(
            request_id="bool-true",
            status_code=status_true,
            elapsed_ms=el_t,
            body_snippet=body_true[:500],
        )
        obs_false = ValidationObservation.create(
            request_id="bool-false",
            status_code=status_false,
            elapsed_ms=el_f,
            body_snippet=body_false[:500],
        )
        observations.extend([obs_true, obs_false])

        # Differential evaluation: TRUE condition matches baseline (or returns data)
        # while FALSE condition causes empty/404/distinct length difference > 20%
        true_len = len(body_true)
        false_len = len(body_false)
        if status_true == 200 and status_false in (200, 404) and true_len > 0:
            diff_ratio = abs(true_len - false_len) / max(true_len, 1)
            if diff_ratio > 0.25 and (status_false == 404 or true_len > false_len):
                return InjectionEvidence.create(
                    family=InjectionFamily.SQLI,
                    verdict=ExploitabilityVerdict.CONTROL_DIFFERENTIAL_OBSERVED,
                    confidence=0.90,
                    proof_summary=f"Controlled boolean differential confirmed: TRUE response length {true_len} vs FALSE response length {false_len} (delta {round(diff_ratio*100, 1)}%).",
                    observations=observations,
                    negative_control_passed=True,
                    stop_reason="STOP_ON_PROOF_BOOLEAN_DIFFERENTIAL",
                )

        return InjectionEvidence.create(
            family=InjectionFamily.SQLI,
            verdict=ExploitabilityVerdict.REJECTED,
            confidence=0.1,
            proof_summary="Bounded probes yielded no SQL errors or boolean differentials; parameter appears resilient.",
            observations=observations,
            negative_control_passed=True,
            stop_reason="EXHAUSTED_BUDGET_CLEAN",
        )

    def _inject_param(self, url: str, param: InputParameter, payload: str) -> str:
        """Inject payload into target URL at the specified parameter location."""
        parsed = urlparse(url)
        if param.location == InputLocation.QUERY:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            qs[param.name] = [payload]
            new_query = urlencode(qs, doseq=True)
            return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
        # Default fallback for query
        sep = "&" if "?" in url else "?"
        return f"{url}{sep}{param.name}={payload}"


async def collect_sqli_validation(
    target: str,
    settings: Any = None,
    *,
    context: dict[str, Any] | None = None,
    http_client: Any = None,
    timeout_seconds: float = 30.0,
    parameters: list[InputParameter] | None = None,
    request_executor: Any | None = None,
) -> CollectorOutcome:
    """Collector orchestration entrypoint for SQL Injection validation."""
    clean_target = target.strip()
    if not clean_target.startswith(("http://", "https://")):
        clean_target = f"https://{clean_target}"

    validator = SqlInjectionValidator(request_executor=request_executor)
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
        if evidence.verdict in (
            ExploitabilityVerdict.CONFIRMED,
            ExploitabilityVerdict.SQL_ERROR_SIGNAL,
            ExploitabilityVerdict.CONTROL_DIFFERENTIAL_OBSERVED,
        ):
            findings.append({
                "title": f"SQL Injection Signal in parameter '{param.name}'",
                "severity": "CRITICAL" if evidence.verdict == ExploitabilityVerdict.CONFIRMED else "HIGH",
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
