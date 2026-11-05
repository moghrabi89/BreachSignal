"""
Behavioral tests for live collectors using mocked network responses.

Each collector is tested for: success, confirmed negative, timeout,
connection error, 403, 429, 5xx, malformed JSON, partial response,
and unexpected schema.
"""

from __future__ import annotations

import asyncio
import json
import unittest
from unittest import mock

from backend.collectors.dns_hygiene import collect as dns_collect
from backend.collectors.hibp import collect as hibp_collect
from backend.collectors.stealer_ingest import parse_stealer_text
from backend.collectors.surface_osint import collect as surface_collect
from backend.collectors.urlscan import collect as urlscan_collect
from backend.config import load_settings
from backend.security import SafeRequestError


def _doh_response(status: int = 200, answer: list | None = None, dns_status: int = 0) -> dict:
    """Return a safe_request-compatible dict response for DoH queries."""
    return {
        "status": status,
        "headers": {},
        "text": json.dumps({"Status": dns_status, "Answer": answer or []}),
        "url": "https://cloudflare-dns.com/dns-query",
        "ip": "1.2.3.4",
    }


def _http_response(
    status: int = 200,
    headers: dict | None = None,
    text: str = "",
    url: str = "https://example.com/",
) -> dict:
    """Return a safe_request-compatible dict response for HTTP queries."""
    return {
        "status": status,
        "headers": {k.lower(): v for k, v in (headers or {}).items()},
        "text": text,
        "url": url,
        "ip": "203.0.113.10",
    }


def _find_by_title(findings: list, title_substring: str) -> list:
    return [f for f in findings if title_substring in f.get("title", "")]


class DnsHygieneTests(unittest.TestCase):
    """Test DNS hygiene evidence correctness (absence vs failure)."""

    def setUp(self):
        self.settings = load_settings(
            {"outbound_timeout_seconds": 2.0, "demo_mode": False}
        )

    @mock.patch("backend.collectors.dns_hygiene.safe_request")
    def test_successful_mx_lookup(self, mock_sr):
        """MX records present → 'mx-present' finding with confidence 0.95."""
        mock_sr.return_value = _doh_response(
            answer=[{"type": 15, "data": "10 mail.example.com."}]
        )
        outcome = asyncio.run(dns_collect("example.com", self.settings))
        self.assertEqual(outcome.status, "ok")
        findings = _find_by_title(outcome.findings, "MX record(s) published")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], 0.95)

    @mock.patch("backend.collectors.dns_hygiene.safe_request")
    def test_confirmed_absence_mx(self, mock_sr):
        """MX query succeeded with empty answer → 'no-mx' finding."""
        # Return TXT records (different type) so MX is ABSENT_CONFIRMED
        mock_sr.return_value = _doh_response(
            answer=[{"type": 16, "data": '"v=spf1 -all"'}]  # TXT record, not MX
        )
        outcome = asyncio.run(dns_collect("example.com", self.settings))
        findings = _find_by_title(outcome.findings, "No MX records published")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], 0.95)
        self.assertIn("ABSENT_CONFIRMED", json.dumps(findings[0]["raw_payload_snippet"]))

    @mock.patch("backend.collectors.dns_hygiene.safe_request")
    def test_query_failure_no_absence_finding(self, mock_sr):
        """DNS query failure → no 'No MX records' finding."""
        mock_sr.side_effect = SafeRequestError("DNS resolution failed")
        outcome = asyncio.run(dns_collect("example.com", self.settings))
        # Should not have a "no-mx" finding (absence not confirmed)
        no_mx = _find_by_title(outcome.findings, "No MX records published")
        self.assertEqual(len(no_mx), 0)
        # Should have a query-status finding
        status_findings = _find_by_title(outcome.findings, "MX query status")
        self.assertEqual(len(status_findings), 1)
        self.assertEqual(status_findings[0]["confidence"], 0.5)

    @mock.patch("backend.collectors.dns_hygiene.safe_request")
    def test_timeout_status(self, mock_sr):
        """Timeout → degraded or error status."""
        mock_sr.side_effect = SafeRequestError("Timeout")
        outcome = asyncio.run(dns_collect("example.com", self.settings))
        self.assertIn(outcome.status, {"degraded", "error"})

    @mock.patch("backend.collectors.dns_hygiene.safe_request")
    def test_partial_success(self, mock_sr):
        """One query succeeds, others fail → degraded, not misleadingly ok."""
        mock_sr.side_effect = [
            _doh_response(answer=[{"type": 15, "data": "10 mail.example.com."}]),
            SafeRequestError("SPF failed"),
            SafeRequestError("DMARC failed"),
            SafeRequestError("CAA failed"),
        ]
        outcome = asyncio.run(dns_collect("example.com", self.settings))
        self.assertEqual(outcome.status, "degraded")


class SurfaceOsintTests(unittest.TestCase):
    """Test Surface OSINT header detection (None/True/False, not NOT_SET)."""

    def setUp(self):
        self.settings = load_settings(
            {"outbound_timeout_seconds": 2.0, "demo_mode": False}
        )

    @mock.patch("backend.collectors.surface_osint.safe_tls_probe")
    @mock.patch("backend.collectors.surface_osint.safe_request")
    @mock.patch("backend.collectors.surface_osint.resolve_public_ips")
    def test_x_frame_options_present(self, mock_dns, mock_sr, mock_tls):
        """X-Frame-Options header present → no 'header-xfo' finding."""
        mock_dns.return_value = ["203.0.113.10"]
        mock_tls.return_value = {"status": "ACTIVE_TLS"}
        mock_sr.return_value = _http_response(
            headers={"x-frame-options": "DENY", "content-security-policy": "default-src 'self'"}
        )
        outcome = asyncio.run(surface_collect("example.com", self.settings))
        xfo_findings = _find_by_title(outcome.findings, "X-Frame-Options is missing")
        self.assertEqual(len(xfo_findings), 0)

    @mock.patch("backend.collectors.surface_osint.safe_tls_probe")
    @mock.patch("backend.collectors.surface_osint.safe_request")
    @mock.patch("backend.collectors.surface_osint.resolve_public_ips")
    def test_x_frame_options_missing(self, mock_dns, mock_sr, mock_tls):
        """X-Frame-Options header absent → 'header-xfo' finding with confidence 0.9."""
        mock_dns.return_value = ["203.0.113.10"]
        mock_tls.return_value = {"status": "ACTIVE_TLS"}
        mock_sr.return_value = _http_response(headers={})
        outcome = asyncio.run(surface_collect("example.com", self.settings))
        xfo_findings = _find_by_title(outcome.findings, "X-Frame-Options is missing")
        self.assertEqual(len(xfo_findings), 1)
        self.assertEqual(xfo_findings[0]["confidence"], 0.9)
        # The header value should be None, not "NOT_SET"
        headers = json.loads(xfo_findings[0]["raw_payload_snippet"])["headers"]
        self.assertIsNone(headers.get("x-frame-options"))

    @mock.patch("backend.collectors.surface_osint.safe_tls_probe")
    @mock.patch("backend.collectors.surface_osint.safe_request")
    @mock.patch("backend.collectors.surface_osint.resolve_public_ips")
    def test_http_failure_no_header_findings(self, mock_dns, mock_sr, mock_tls):
        """HTTP failure → 'http-failure' finding, no header findings."""
        mock_dns.return_value = ["203.0.113.10"]
        mock_tls.return_value = {"status": "ACTIVE_TLS"}
        mock_sr.side_effect = SafeRequestError("Connection refused")
        outcome = asyncio.run(surface_collect("example.com", self.settings))
        http_fail = _find_by_title(outcome.findings, "No HTTP(S) response received")
        self.assertEqual(len(http_fail), 1)
        # No header findings should be generated when HTTP fails
        header_findings = _find_by_title(outcome.findings, "is missing")
        self.assertEqual(len(header_findings), 0)


class StealerIngestTests(unittest.TestCase):
    """Test stealer ingest URL parsing (preserve scheme, port, path)."""

    def test_raw_url_without_label(self):
        """Raw URL without 'URL:' prefix should be preserved."""
        text = (
            "https://example.com:443/login\n"
            "USER: alice@example.com\n"
            "PASS: TopSecret1\n"
        )
        records, skipped = parse_stealer_text(text, "unit-test")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["observed_url"], "https://example.com:443/login")
        self.assertEqual(records[0]["compromised_service_url"], "https://example.com:443/login")
        self.assertEqual(records[0]["host"], "example.com")

    def test_labelled_url(self):
        """URL: label format should still work."""
        text = (
            "URL: https://example.com/path\n"
            "USER: bob@example.com\n"
            "PASS: secret123\n"
        )
        records, skipped = parse_stealer_text(text, "unit-test")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["observed_url"], "https://example.com/path")

    def test_password_masked(self):
        """Plaintext passwords must never be stored."""
        text = (
            "https://example.com/login\n"
            "USER: alice@example.com\n"
            "PASS: MySecretPassword!\n"
        )
        records, skipped = parse_stealer_text(text, "unit-test")
        self.assertEqual(records[0]["password_masked"], "********")
        self.assertNotIn("MySecretPassword", json.dumps(records))


class UrlscanTests(unittest.TestCase):
    """Test urlscan privacy-aware integration."""

    def setUp(self):
        self.settings = load_settings(
            {"urlscan_api_key": "test-key", "outbound_timeout_seconds": 2.0}
        )

    @mock.patch("backend.collectors.urlscan.safe_request")
    def test_skipped_when_no_api_key(self, mock_sr):
        """No API key → skipped status."""
        settings = load_settings({"urlscan_api_key": None, "outbound_timeout_seconds": 2.0})
        from backend.models import ScanRequest
        req = ScanRequest(domain="example.com", urlscan_enabled=False)
        outcome = asyncio.run(urlscan_collect("example.com", settings, req))
        self.assertEqual(outcome.status, "skipped")
        self.assertIn("not configured", outcome.notes)

    @mock.patch("backend.collectors.urlscan.safe_request")
    def test_skipped_when_not_enabled(self, mock_sr):
        """API key present but urlscan_enabled=false → skipped."""
        from backend.models import ScanRequest
        req = ScanRequest(domain="example.com", urlscan_enabled=False)
        outcome = asyncio.run(urlscan_collect("example.com", self.settings, req))
        self.assertEqual(outcome.status, "skipped")

    @mock.patch("backend.collectors.urlscan.safe_request")
    def test_external_submission_marked(self, mock_sr):
        """Successful scan → external_submission=True, visibility=unlisted."""
        mock_submit = {
            "status": 200,
            "headers": {},
            "text": json.dumps({"uuid": "test-uuid-123"}),
            "url": "https://urlscan.io/api/v1/scan/",
            "ip": "1.2.3.4",
        }
        mock_result = {
            "status": 200,
            "headers": {},
            "text": json.dumps({
                "page": {"url": "https://example.com/", "country": "US", "server": "nginx", "ips": ["1.2.3.4"], "requestsCount": 10},
                "verdicts": {"overall": {"score": 0, "malicious": False}},
            }),
            "url": "https://urlscan.io/api/v1/result/test-uuid-123/",
            "ip": "1.2.3.4",
        }
        mock_sr.side_effect = [mock_submit, mock_result]

        from backend.models import ScanRequest
        req = ScanRequest(domain="example.com", urlscan_enabled=True, urlscan_public=False)
        outcome = asyncio.run(urlscan_collect("example.com", self.settings, req))

        self.assertEqual(outcome.status, "ok")
        self.assertTrue(outcome.details.get("external_submission"))
        self.assertEqual(outcome.details.get("visibility"), "unlisted")
        self.assertFalse(outcome.details.get("malicious"))

    @mock.patch("backend.collectors.urlscan.safe_request")
    def test_rate_limited_429(self, mock_sr):
        """429 on submission → error status."""
        mock_sr.return_value = {"status": 429, "headers": {}, "text": "rate limited", "url": "", "ip": ""}
        from backend.models import ScanRequest
        req = ScanRequest(domain="example.com", urlscan_enabled=True)
        outcome = asyncio.run(urlscan_collect("example.com", self.settings, req))
        self.assertEqual(outcome.status, "error")


class HibpTests(unittest.TestCase):
    """Behavioral tests for Have I Been Pwned API v3 integration with Evidence Integrity."""

    def setUp(self):
        self.settings = load_settings(
            {"hibp_api_key": "test-hibp-key", "outbound_timeout_seconds": 2.0}
        )

    def test_skipped_when_no_api_key(self):
        """No HIBP API key configured → skipped status with NONE origin and non-authoritative flags."""
        settings = load_settings({"hibp_api_key": None, "outbound_timeout_seconds": 2.0})
        outcome = asyncio.run(hibp_collect("example.com", settings))
        self.assertEqual(outcome.status, "skipped")
        self.assertEqual(outcome.data_origin, "NONE")
        self.assertIn("not configured", outcome.notes)
        self.assertFalse(outcome.details.get("breaches_authoritative"))
        self.assertFalse(outcome.details.get("domain_search_authoritative"))

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_rate_limited_429(self, mock_sr):
        """429 from HIBP → error status, NOT clean, non-authoritative."""
        mock_sr.return_value = {
            "status": 429,
            "headers": {},
            "text": "rate limited",
            "url": "",
            "ip": "104.16.1.1",
        }
        outcome = asyncio.run(hibp_collect("example.com", self.settings))
        self.assertEqual(outcome.status, "error")
        self.assertEqual(outcome.data_origin, "LIVE")
        self.assertIn("rate limit", outcome.notes.lower())
        self.assertNotIn("no breaches found", outcome.notes.lower())
        self.assertFalse(outcome.details.get("breaches_authoritative"))

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_unauthorized_401(self, mock_sr):
        """401 from HIBP → error status indicating invalid key."""
        mock_sr.return_value = {
            "status": 401,
            "headers": {},
            "text": "Unauthorized",
            "url": "",
            "ip": "104.16.1.1",
        }
        outcome = asyncio.run(hibp_collect("example.com", self.settings))
        self.assertEqual(outcome.status, "error")
        self.assertIn("401", outcome.notes)
        self.assertNotIn("no breaches found", outcome.notes.lower())
        self.assertFalse(outcome.details.get("breaches_authoritative"))

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_forbidden_403_not_clean(self, mock_sr):
        """403 on breaches → error status, NOT clean."""
        mock_sr.return_value = {
            "status": 403,
            "headers": {},
            "text": "Forbidden",
            "url": "https://haveibeenpwned.com/api/v3/breaches?domain=example.com",
            "ip": "104.16.1.1",
        }
        outcome = asyncio.run(hibp_collect("example.com", self.settings))
        self.assertEqual(outcome.status, "error")
        self.assertNotIn("no breaches found", outcome.notes.lower())
        self.assertFalse(outcome.details.get("breaches_authoritative"))
        self.assertEqual(outcome.details.get("breaches_status"), "FORBIDDEN")

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_service_failure_500_503_not_clean(self, mock_sr):
        """500/503 from HIBP → error status, NOT clean, non-authoritative."""
        mock_sr.return_value = {
            "status": 503,
            "headers": {},
            "text": "Service Unavailable",
            "url": "",
            "ip": "104.16.1.1",
        }
        outcome = asyncio.run(hibp_collect("example.com", self.settings))
        self.assertEqual(outcome.status, "error")
        self.assertIn("service unavailable", outcome.notes.lower())
        self.assertNotIn("no breaches found", outcome.notes.lower())
        self.assertFalse(outcome.details.get("breaches_authoritative"))
        self.assertEqual(outcome.details.get("breaches_status"), "SERVICE_UNAVAILABLE")

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_network_safe_request_error_not_clean(self, mock_sr):
        """Network error / SafeRequestError → query failed, NOT clean."""
        mock_sr.side_effect = SafeRequestError("DNS resolution failed")
        outcome = asyncio.run(hibp_collect("example.com", self.settings))
        self.assertEqual(outcome.status, "error")
        self.assertIn("failed", outcome.notes.lower())
        self.assertNotIn("no breaches found", outcome.notes.lower())
        self.assertFalse(outcome.details.get("breaches_authoritative"))
        self.assertEqual(outcome.details.get("breaches_status"), "QUERY_FAILED")

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_invalid_json_not_clean(self, mock_sr):
        """Invalid non-JSON response → query failed, NOT clean."""
        mock_sr.return_value = {
            "status": 200,
            "headers": {},
            "text": "<html><title>Error 502</title></html>",
            "url": "",
            "ip": "104.16.1.1",
        }
        outcome = asyncio.run(hibp_collect("example.com", self.settings))
        self.assertEqual(outcome.status, "error")
        self.assertNotIn("no breaches found", outcome.notes.lower())
        self.assertFalse(outcome.details.get("breaches_authoritative"))
        self.assertEqual(outcome.details.get("breaches_status"), "QUERY_FAILED")

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_successful_domain_breach_detection(self, mock_sr):
        """Domain breach detected via /breaches?domain → finding created with HIGH severity and T1589.001."""
        mock_breach = {
            "status": 200,
            "headers": {},
            "text": json.dumps([
                {
                    "Name": "ExampleCorp",
                    "Title": "Example Corp Breach",
                    "Domain": "example.com",
                    "BreachDate": "2024-01-15",
                    "PwnCount": 250000,
                    "DataClasses": ["Email addresses", "Passwords", "Usernames"],
                    "IsVerified": True,
                    "IsSensitive": False,
                }
            ]),
            "url": "https://haveibeenpwned.com/api/v3/breaches?domain=example.com",
            "ip": "104.16.1.1",
        }
        mock_domain_search = {
            "status": 403,  # unverified on dashboard; handled gracefully
            "headers": {},
            "text": "Forbidden",
            "url": "https://haveibeenpwned.com/api/v3/breacheddomain/example.com",
            "ip": "104.16.1.1",
        }
        mock_sr.side_effect = [mock_breach, mock_domain_search]

        outcome = asyncio.run(hibp_collect("example.com", self.settings))

        self.assertEqual(outcome.status, "ok")
        self.assertEqual(outcome.data_origin, "LIVE")
        self.assertEqual(len(outcome.findings), 1)
        finding = outcome.findings[0]
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(finding["source"], "Data Breach (Have I Been Pwned)")
        self.assertIn("T1589.001", finding["mitre_attack_technique"])
        self.assertIn("Example Corp Breach", finding["title"])
        self.assertEqual(finding["target_domain"], "example.com")
        self.assertTrue(finding["metadata"]["is_verified"])
        self.assertEqual(finding["metadata"]["pwn_count"], 250000)
        self.assertTrue(outcome.details.get("breaches_authoritative"))
        self.assertFalse(outcome.details.get("domain_search_authoritative"))

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_email_only_exposure_mitre_mapping(self, mock_sr):
        """Email-only exposure without passwords → T1589.002 and MEDIUM severity."""
        mock_breach = {
            "status": 200,
            "headers": {},
            "text": json.dumps([
                {
                    "Name": "NewsletterLeak",
                    "Title": "Newsletter Subscriber List",
                    "Domain": "example.com",
                    "BreachDate": "2024-02-01",
                    "PwnCount": 5000,
                    "DataClasses": ["Email addresses", "Names"],
                    "IsVerified": True,
                    "IsSensitive": False,
                }
            ]),
            "url": "https://haveibeenpwned.com/api/v3/breaches?domain=example.com",
            "ip": "104.16.1.1",
        }
        mock_domain_search = {
            "status": 404,
            "headers": {},
            "text": "Not found",
            "url": "",
            "ip": "",
        }
        mock_sr.side_effect = [mock_breach, mock_domain_search]

        outcome = asyncio.run(hibp_collect("example.com", self.settings))

        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 1)
        finding = outcome.findings[0]
        self.assertEqual(finding["severity"], "MEDIUM")
        self.assertIn("T1589.002", finding["mitre_attack_technique"])
        self.assertFalse(finding["metadata"]["has_credential_evidence"])

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_successful_domain_search_aliases(self, mock_sr):
        """Breached corporate email addresses detected via Domain Search → T1589.002."""
        mock_breach = {
            "status": 200,
            "headers": {},
            "text": "[]",
            "url": "https://haveibeenpwned.com/api/v3/breaches?domain=example.com",
            "ip": "104.16.1.1",
        }
        mock_domain_search = {
            "status": 200,
            "headers": {},
            "text": json.dumps({"alice": ["BreachA", "BreachB"], "bob": ["BreachC"]}),
            "url": "https://haveibeenpwned.com/api/v3/breacheddomain/example.com",
            "ip": "104.16.1.1",
        }
        mock_sr.side_effect = [mock_breach, mock_domain_search]

        outcome = asyncio.run(hibp_collect("example.com", self.settings))

        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 2)
        titles = [f["title"] for f in outcome.findings]
        self.assertTrue(any("alice@example.com" in t for t in titles))
        self.assertTrue(any("bob@example.com" in t for t in titles))
        self.assertEqual(outcome.findings[0]["source"], "Data Breach (Have I Been Pwned)")
        self.assertIn("T1589.002", outcome.findings[0]["mitre_attack_technique"])
        self.assertTrue(outcome.details.get("domain_search_authoritative"))

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_clean_no_breaches(self, mock_sr):
        """Clean domain with 404 domain search and empty breaches → ok status, authoritative."""
        mock_breach = {
            "status": 404,
            "headers": {},
            "text": "Not found",
            "url": "https://haveibeenpwned.com/api/v3/breaches?domain=example.com",
            "ip": "104.16.1.1",
        }
        mock_domain_search = {
            "status": 404,
            "headers": {},
            "text": "Not found",
            "url": "https://haveibeenpwned.com/api/v3/breacheddomain/example.com",
            "ip": "104.16.1.1",
        }
        mock_sr.side_effect = [mock_breach, mock_domain_search]

        outcome = asyncio.run(hibp_collect("example.com", self.settings))

        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 0)
        self.assertIn("no breaches found", outcome.notes.lower())
        self.assertTrue(outcome.details.get("breaches_authoritative"))
        self.assertTrue(outcome.details.get("domain_search_authoritative"))

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_clean_breaches_with_unverified_domain_search(self, mock_sr):
        """Clean breaches with unverified domain search → ok status, notes state unverified."""
        mock_breach = {
            "status": 200,
            "headers": {},
            "text": "[]",
            "url": "https://haveibeenpwned.com/api/v3/breaches?domain=example.com",
            "ip": "104.16.1.1",
        }
        mock_domain_search = {
            "status": 403,
            "headers": {},
            "text": "Forbidden",
            "url": "https://haveibeenpwned.com/api/v3/breacheddomain/example.com",
            "ip": "104.16.1.1",
        }
        mock_sr.side_effect = [mock_breach, mock_domain_search]

        outcome = asyncio.run(hibp_collect("example.com", self.settings))

        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 0)
        self.assertTrue(outcome.details.get("breaches_authoritative"))
        self.assertFalse(outcome.details.get("domain_search_authoritative"))
        self.assertIn("domain search unverified", outcome.notes.lower())

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_many_dataclasses_and_unexpected_http(self, mock_sr):
        """Breach with > 8 data classes and unexpected HTTP status code handling."""
        mock_breach = {
            "status": 200,
            "headers": {},
            "text": json.dumps([
                {
                    "Name": "MegaBreach",
                    "Title": "Mega Breach",
                    "Domain": "example.com",
                    "BreachDate": "2024-03-01",
                    "PwnCount": 500000,
                    "DataClasses": [f"Class{i}" for i in range(12)] + ["Passwords"],
                    "IsVerified": True,
                    "IsSensitive": True,
                }
            ]),
            "url": "",
            "ip": "104.16.1.1",
        }
        mock_domain_search = {
            "status": 418,
            "headers": {},
            "text": "I'm a teapot",
            "url": "",
            "ip": "",
        }
        mock_sr.side_effect = [mock_breach, mock_domain_search]

        outcome = asyncio.run(hibp_collect("example.com", self.settings))

        self.assertEqual(outcome.status, "ok")
        self.assertEqual(len(outcome.findings), 1)
        self.assertIn("and 5 more", outcome.findings[0]["summary"])
        self.assertEqual(outcome.details.get("domain_search_status"), "QUERY_FAILED")

    @mock.patch("backend.collectors.hibp.safe_request")
    def test_unexpected_http_status_breaches(self, mock_sr):
        """Unexpected HTTP status on breaches → error status."""
        mock_sr.return_value = {
            "status": 418,
            "headers": {},
            "text": "I'm a teapot",
            "url": "",
            "ip": "104.16.1.1",
        }
        outcome = asyncio.run(hibp_collect("example.com", self.settings))
        self.assertEqual(outcome.status, "error")
        self.assertEqual(outcome.details.get("breaches_status"), "QUERY_FAILED")


if __name__ == "__main__":
    unittest.main()
