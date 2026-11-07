"""Tests for BreachSignal DAST & Injection Validation contracts (Phase 1)."""

from __future__ import annotations

import unittest

from backend.adaptive.dast_contracts import (
    DastObservationType,
    ExploitabilityVerdict,
    InjectionEvidence,
    InjectionFamily,
    InputLocation,
    PayloadCandidate,
    PayloadSafetyClass,
    ValidationObservation,
    ValidationRequest,
    is_payload_safety_class_allowed,
)


class TestDastContracts(unittest.TestCase):
    def test_enums(self) -> None:
        self.assertEqual(InjectionFamily.SQLI, "SQLI")
        self.assertEqual(InjectionFamily.XSS, "XSS")
        self.assertEqual(InjectionFamily.SSTI, "SSTI")
        self.assertEqual(InjectionFamily.SSRF, "SSRF")
        self.assertEqual(InjectionFamily.LFI_RFI, "LFI_RFI")
        self.assertEqual(InjectionFamily.COMMAND_INJECTION, "COMMAND_INJECTION")
        self.assertEqual(InjectionFamily.API_SCHEMA, "API_SCHEMA")
        self.assertEqual(InjectionFamily.GRAPHQL, "GRAPHQL")

        self.assertEqual(InputLocation.QUERY, "QUERY")
        self.assertEqual(InputLocation.JSON_BODY, "JSON_BODY")
        self.assertEqual(InputLocation.GRAPHQL_ARGUMENT, "GRAPHQL_ARGUMENT")

        self.assertEqual(PayloadSafetyClass.LOW_IMPACT_PROBE, "LOW_IMPACT_PROBE")
        self.assertEqual(PayloadSafetyClass.DESTRUCTIVE, "DESTRUCTIVE")

        self.assertEqual(ExploitabilityVerdict.CONFIRMED, "CONFIRMED")
        self.assertEqual(ExploitabilityVerdict.REJECTED, "REJECTED")

        self.assertEqual(DastObservationType.DAST_PROBE_OBSERVED, "DAST_PROBE_OBSERVED")

    def test_payload_safety_evaluation(self) -> None:
        self.assertTrue(is_payload_safety_class_allowed(PayloadSafetyClass.OBSERVATIONAL))
        self.assertTrue(is_payload_safety_class_allowed(PayloadSafetyClass.NON_MUTATING))
        self.assertTrue(is_payload_safety_class_allowed(PayloadSafetyClass.LOW_IMPACT_PROBE))

        # Controlled side effects require explicit authorization
        self.assertFalse(is_payload_safety_class_allowed(PayloadSafetyClass.CONTROLLED_SIDE_EFFECT, allow_side_effects=False))
        self.assertTrue(is_payload_safety_class_allowed(PayloadSafetyClass.CONTROLLED_SIDE_EFFECT, allow_side_effects=True))

        # High risk, destructive, and unknown are always blocked
        self.assertFalse(is_payload_safety_class_allowed(PayloadSafetyClass.HIGH_RISK))
        self.assertFalse(is_payload_safety_class_allowed(PayloadSafetyClass.DESTRUCTIVE))
        self.assertFalse(is_payload_safety_class_allowed(PayloadSafetyClass.UNKNOWN))

    def test_payload_candidate_creation(self) -> None:
        payload = PayloadCandidate.create(
            family=InjectionFamily.SQLI,
            safety_class=PayloadSafetyClass.LOW_IMPACT_PROBE,
            payload_text="' OR 1=1 --",
            description="Safe boolean probe",
            expected_signal="boolean_diff",
            negative_control=False,
        )
        self.assertTrue(payload.id.startswith("payload-"))
        self.assertEqual(payload.family, InjectionFamily.SQLI)
        self.assertEqual(payload.safety_class, PayloadSafetyClass.LOW_IMPACT_PROBE)
        self.assertFalse(payload.negative_control)
        self.assertEqual(payload.side_effect_risk, "NONE")

    def test_validation_request_creation(self) -> None:
        payload = PayloadCandidate.create(
            family=InjectionFamily.XSS,
            safety_class=PayloadSafetyClass.LOW_IMPACT_PROBE,
            payload_text="bs_probe_1234",
            description="Harmless canary probe",
            expected_signal="reflection",
        )
        req = ValidationRequest.create(
            target_url="https://app.local/search",
            input_location=InputLocation.QUERY,
            parameter_name="q",
            payload=payload,
            method="GET",
        )
        self.assertTrue(req.request_id.startswith("val-req-"))
        self.assertEqual(req.target_url, "https://app.local/search")
        self.assertEqual(req.parameter_name, "q")
        self.assertEqual(req.payload.id, payload.id)

    def test_validation_observation_creation_and_redaction(self) -> None:
        huge_snippet = "A" * 1000
        obs = ValidationObservation.create(
            request_id="val-req-12345",
            status_code=200,
            elapsed_ms=45.2,
            response_headers={"Content-Type": "text/html"},
            body_snippet=huge_snippet,
            reflected=True,
            execution_marker_found=False,
            error_detected=False,
        )
        self.assertTrue(obs.observation_id.startswith("val-obs-"))
        self.assertEqual(len(obs.body_snippet), 500)
        self.assertTrue(obs.reflected)
        self.assertFalse(obs.execution_marker_found)

    def test_injection_evidence_creation(self) -> None:
        obs = ValidationObservation.create(
            request_id="val-req-12345",
            status_code=500,
            elapsed_ms=120.0,
            error_detected=True,
        )
        ev = InjectionEvidence.create(
            family=InjectionFamily.SQLI,
            verdict=ExploitabilityVerdict.SQL_ERROR_SIGNAL,
            confidence=0.75,
            proof_summary="Deterministic SQL syntax error observed with probe quote",
            observations=[obs],
            negative_control_passed=True,
        )
        self.assertTrue(ev.evidence_id.startswith("inj-ev-"))
        self.assertEqual(ev.verdict, ExploitabilityVerdict.SQL_ERROR_SIGNAL)
        self.assertEqual(ev.confidence, 0.75)
        self.assertEqual(len(ev.observations), 1)
        self.assertTrue(ev.negative_control_passed)


if __name__ == "__main__":
    unittest.main()

