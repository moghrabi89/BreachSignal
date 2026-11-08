"""Production-entrypoint tests for memory-only authorized runtime context."""

from __future__ import annotations

import unittest

from backend.adaptive.auth_context import AuthContextType, PersonaRole
from backend.models import ScanRequest
from backend.services.scan_service import _build_ephemeral_runtime_context


class RuntimeContextHandoffTests(unittest.TestCase):
    def test_scan_request_never_serializes_runtime_credentials(self) -> None:
        secret = "session-secret-never-persist-me"
        request = ScanRequest(
            domain="example.com",
            policy_profile="AUTHORIZED_VALIDATION",
            execution_grant_id="grant-1",
            runtime_context={
                "owner_context": {
                    "name": "Owner",
                    "credential_type": "SESSION_COOKIE",
                    "credential": secret,
                    "persona_role": "STANDARD_USER",
                    "cookie_name": "sessionid",
                },
                "challenger_contexts": [
                    {
                        "name": "Challenger",
                        "credential_type": "BEARER_TOKEN",
                        "credential": "bearer-secret",
                        "persona_role": "PRIVILEGED_USER",
                    }
                ],
            },
        )

        dumped = request.model_dump(mode="json")
        self.assertNotIn("runtime_context", dumped)
        self.assertNotIn(secret, str(dumped))
        self.assertNotIn(secret, repr(request))

        runtime = _build_ephemeral_runtime_context(request)
        owner = runtime["owner_context"]
        challenger = runtime["challenger_contexts"][0]
        self.assertEqual(owner.context_type, AuthContextType.SESSION_COOKIE)
        self.assertEqual(owner.persona_role, PersonaRole.STANDARD_USER)
        self.assertEqual(
            owner.build_request_headers("https://example.com/account"),
            {"Cookie": f"sessionid={secret}"},
        )
        self.assertEqual(challenger.context_type, AuthContextType.BEARER_TOKEN)
        self.assertEqual(
            challenger.build_request_headers("https://example.com/admin"),
            {"Authorization": "Bearer bearer-secret"},
        )
        self.assertNotIn(secret, str(owner.model_dump()))

    def test_rfi_canary_is_ephemeral_runtime_material(self) -> None:
        marker = "RFI_MARKER_RUNTIME_ONLY"
        request = ScanRequest(
            domain="example.com",
            runtime_context={
                "rfi_probe_url": "https://canary.operator.test/rfi.txt",
                "rfi_canary_marker": marker,
            },
        )
        runtime = _build_ephemeral_runtime_context(request)
        self.assertEqual(runtime["rfi_probe_url"], "https://canary.operator.test/rfi.txt")
        self.assertEqual(runtime["rfi_canary_marker"], marker)
        self.assertNotIn("runtime_context", request.model_dump(mode="json"))

    def test_partial_rfi_canary_configuration_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ScanRequest(
                domain="example.com",
                runtime_context={"rfi_probe_url": "https://canary.operator.test/rfi.txt"},
            )


if __name__ == "__main__":
    unittest.main()
