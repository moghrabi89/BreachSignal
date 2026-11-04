# Security Policy — BreachSignal 0.0.1

## Supported versions

| Version | Supported |
|---|---|
| 0.0.1 | Yes |
| < 0.0.1 | No — the prototype is archived under `legacy/` and must not be deployed |

## Reporting a vulnerability

Do **not** open a public issue containing exploit details, live credentials, or
personal data. Use the private security contact provided with your deployment
or delivery channel. If no contact exists, replace this section with a monitored
security mailbox before production use.

Please include:

- affected version and commit/build identifier;
- a minimal reproduction using reserved domains (`example.com`, `.example`,
  `.test`, `.invalid`) only;
- impact and whether authentication is required;
- any suggested fix.

Never test against a real organisation, domain, or person. The project's demo
policy exists specifically to prevent accidental scanning of third parties.

## Security invariants

1. **No secret in source or frontend.** The bootstrap key comes from
   `BREACHSIGNAL_API_KEY`; the browser stores the entered key in
   `sessionStorage` only.
2. **No key in URLs.** Authentication accepts `X-API-Key` or
   `Authorization: Bearer`; query-string keys are ignored.
3. **Hashed keys, explicit roles.** Additional keys are stored as SHA-256
   hashes, returned in plaintext once, and carry one of `admin`, `analyst` or
   `viewer`. Constant-time comparison is used for bootstrap and webhook
   signatures.
4. **Tenant isolation.** Each tenant has a separate SQLite database. A key
   cannot select another tenant through request input; the tenant comes from the
   authenticated principal.
5. **Demo target policy.** In demo mode, only reserved documentation/test
   domains are scanned unless an operator explicitly sets
   `ALLOW_REAL_TARGETS_IN_DEMO=true`.
6. **SSRF defence.** Outbound requests resolve the host, reject any non-global
   IP, pin the validated IP, preserve TLS SNI, limit redirects, and revalidate
   every redirect target. Only `http`/`https` are allowed.
7. **Webhook controls.** Webhooks require HTTPS by default, support a host
   allowlist, use `max_redirects=0`, and can be signed with HMAC-SHA256.
8. **CORS allowlist.** Origins are explicit; wildcard origins are rejected when
   API-key authentication is enabled.
9. **CSP and anti-framing.** Responses carry `default-src 'self'`,
   `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`,
   `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, and HSTS in production.
10. **Request limits.** JSON bodies are capped by `MAX_BODY_BYTES`; requests are
    rate-limited per client IP. The counter is shared through SQLite across
    processes on one node, with a per-process fallback.
11. **Audit integrity.** New audit entries are JSONL records chained with
    SHA-256. `GET /api/audit/verify` detects modified or missing entries.
    Optional external anchoring sends the chain head to an HMAC-signed endpoint;
    the receipt is stored locally. This is not WORM.
12. **No silent simulation.** Simulated rows are labelled `SIMULATED` and
    `[DEMO]`; the scan response separates live and simulated counts.
13. **No false remediation.** Record-only remediation returns
    `external_action_executed: false`. The optional generic SOAR webhook
    requires `confirm=true`, supports `dry_run`, passes the SSRF/allowlist
    controls, and only marks the finding after successful delivery. No EDR or
    IAM action is built in.

## Threat model (summary)

| Threat | Mitigation |
|---|---|
| Stolen API key | Per-key revocation, role separation, tenant isolation, rate limiting, TLS, audit trail; SSO is not included |
| Privilege escalation | Role checks on every write/admin route; tenant comes from the key, not the payload |
| CSRF | Key is sent in a custom header, not a cookie; CORS allowlist |
| XSS | No inline handlers, escaped rendering, strict CSP, no `innerHTML` injection of untrusted data |
| SSRF | Public-IP validation, IP pinning, redirect revalidation, scheme allowlist |
| SQL injection | Parameterised SQLite statements |
| Database lock / corruption | WAL, `BEGIN IMMEDIATE`, busy timeout, retries, additive migrations |
| Audit tampering | Hash chain verification; external anchoring detects divergence but is not WORM |
| Accidental real-target scanning | Demo allowlist and HTTP 403 before outbound calls |
| Fake evidence presented as real | `data_origin`, `[DEMO]`, data-quality block, honest UI labels |
| Webhook forgery | HMAC signature verification with constant-time compare |
| Unsafe remediation | Explicit `confirm`, `dry_run` default, SSRF/allowlist, signed delivery, DLQ, no built-in EDR/IAM action |
| Oversized request | Body-size middleware and Pydantic limits |
| Secret leakage in logs | Structured logging avoids request bodies and keys |

## Deployment hardening checklist

- [ ] `ENVIRONMENT=production`
- [ ] `DEMO_MODE=false`
- [ ] `SEED_DEMO_DATA=false`
- [ ] `BREACHSIGNAL_API_KEY` is at least 24 random characters and stored in a
      secret manager, not in the repository
- [ ] The bootstrap `admin` key is not distributed to analysts; separate
      `analyst` and `viewer` keys are created per person or service
- [ ] Every tenant has its own key and database; tenant IDs are not accepted
      from untrusted request input
- [ ] `ALLOWED_HOSTS` lists only real hostnames
- [ ] `ALLOWED_ORIGINS` lists only the real HTTPS UI origin
- [ ] `WEBHOOK_ALLOWED_HOSTS` is non-empty if webhooks are enabled
- [ ] `WEBHOOK_SIGNING_SECRET` is set and rotated
- [ ] `AUDIT_ANCHOR_URL` and `AUDIT_ANCHOR_SECRET` are configured if external
      notarisation is required; the anchor store is independently immutable
- [ ] `METRICS_PUBLIC=false` unless the metrics endpoint is isolated
- [ ] TLS terminates at a trusted reverse proxy; `TRUST_PROXY_HEADERS=true` only
      when the proxy strips client-supplied forwarding headers
- [ ] Container runs non-root, read-only, with `cap_drop: ALL`
- [ ] Control database, every tenant database, WAL/SHM files and audit logs are
      backed up together and access-controlled
- [ ] Audit chain is exported to a WORM/SIEM system if strong non-repudiation is
      required
- [ ] Legal authorisation exists for every scanned domain
- [ ] Dependency and container images are scanned and patched

## Known limitations

- RBAC is API-key based; there is no OIDC/SAML, MFA, or per-user directory
  integration in the application.
- Tenant isolation is a separate SQLite database per tenant on one node; it is
  not a PostgreSQL cluster and does not provide HA.
- The shared rate limiter and SSE event log use SQLite and are shared only among
  processes on the same node. Multi-node deployments need a broker or gateway.
- SQLite is single-node and not HA.
- Audit hash chain is local; an attacker with full filesystem control can
  rewrite the chain. External anchoring is notarisation, not WORM storage.
- `WEBHOOK_ALLOWED_HOSTS` empty means any public HTTPS destination is allowed;
  always set it in production.
- The generic remediation webhook is not an EDR/IAM connector. The receiving
  SOAR/IdP must implement and authorise the actual action.
- No encryption at rest is provided by the application; use disk/volume
  encryption.
- The collectors marked `SIMULATED` are not real intelligence sources. There is
  no Tor/Telegram/stealer-market/IAB crawling.
- TAXII support is a read-only 2.1-shaped subset, not a full conformance claim.
- The browser E2E suite covers Chromium only.
- The application is not a substitute for legal, privacy, or compliance review.

## Security-relevant test commands

```bash
python -m compileall -q backend tests
python -m unittest discover -s tests -v
```

The 51-test standard-library suite verifies:

- authentication, query-string rejection, roles and revoked keys;
- tenant isolation across separate databases;
- security headers and CORS behaviour;
- SSRF blocking for private addresses and non-HTTP schemes;
- demo target policy and simulated/live separation;
- override audit chain, tamper detection and external anchor receipts;
- STIX validation, TAXII authentication and TAXII filters/pagination;
- stealer password masking;
- rate limiting and body-size limits;
- webhook HMAC, remediation dry-run/execute/failure and dead-letter handling;
- production configuration guards;
- absence of hard-coded frontend keys and real brands.

The optional Playwright/Chromium test is run from `e2e/` and uses only
`example.com` with a temporary database and isolated port.
