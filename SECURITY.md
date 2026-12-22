# Security Policy — BreachSignal 1.11.0

## Supported version

| Version | Status              |
| ------- | ------------------- |
| 1.11.0  | Supported           |
| < 1.11.0 | Upgrade recommended |

## Core security invariants

1. **Single instance:** one company, one local SQLite source of truth; no
   caller-selectable tenants.
2. **Local admin:** first-run setup creates one Argon2id-protected administrator;
   there is no public registration or anonymous-admin fallback.
3. **Sessions:** HttpOnly/SameSite cookies, bounded lifetime, logout/invalidation,
   8-hour idle timeout, password change, login lockout and CSRF protection.
   First-run setup in production requires the admin API key.
4. **API keys:** high-entropy, hash-only storage, role-scoped, revocable and
   rotatable; plaintext is shown only at creation. Outbound sensitive API keys
   (such as `hibp-api-key` and `urlscan-api-key`) are never persisted in findings,
   audit logs, error traces, exceptions, or redirects, and are scrubbed by `SafeSession`.
5. **SSRF defence:** public-IP validation, validated-IP pinning, TLS hostname/SNI
   preservation and redirect revalidation.
6. **Evidence integrity:** access/query failure is never reported as confirmed
   absence (`QUERY_FAILED != NO_BREACHES`, `403 != CLEAN`, `429 != CLEAN`, `5xx != CLEAN`);
   email exposure alone is mapped to `T1589.002` and does not imply password compromise (`T1589.001`);
   simulated evidence is clearly labelled.
7. **Audit integrity:** SHA-256 chain with optional external notarisation.
8. **Database reliability:** WAL, bounded lock acquisition, persistent jobs,
   crash recovery, integrity checks and verified backup/restore.
9. **Supply chain:** blocking `pip-audit`, Bandit SAST, secret checks, SBOM and
   GitHub Actions pinned to reviewed SHAs.
10. **CCI evidence intake:** structured payloads are bounded; raw imported content is never persisted; credential-like values are redacted from safe excerpts; private-key/restricted material is rejected; confidence/freshness are server-derived; open contradictions remain explicit and cannot become clean/parity by normalization.
11. **CCI mapping verdicts:** callers cannot supply verdict/confidence/freshness; capability/evidence identity is validated before mapping; stale/unknown/contradicted state cannot become false GAP/PARITY; Phase 4 enrichment is analysis-only and SUPERIOR is benchmark-gated.
12. **CCI roadmap governance:** candidate generation is evidence-backed, deterministic and analysis-only; policy-blocked or stale candidates cannot be approved, human decisions are audited, and SQLite constraints force `implementation_authorized = 0` even after `APPROVED_FOR_ROADMAP`.
13. **CCI Intelligence UX:** frontend overview/attention state is readback-only; partial/error reads remain explicit; stale/unavailable/contradicted/unverified states are not normalized to clean/absence/parity; raw imported evidence and secrets remain excluded from the DOM.
14. **Adaptive execution:** deterministic `LOCAL_SAFE` planning (including bounded HIBP
    safe collection with novelty and repetition penalties), root/subdomain
    scope enforcement, bounded iteration/execution/retry/time limits, duplicate
    suppression and cancellation. Planner traces store bounded metadata rather
    than raw collector payloads or untrusted evidence text.

## Deployment checklist

- Keep `.env` out of Git and use a strong local admin password.
- Keep the default localhost bind unless a trusted TLS reverse proxy is used.
- Use explicit production host/origin allowlists.
- Encrypt the host/volume at rest.
- Test backup, verification and restore.
- Configure webhook allowlists/HMAC where webhooks are enabled.
- Maintain written authorization for every real target.
- Release only from a green CI run.

## Current limitations

- Single-node SQLite; no built-in HA/distributed worker tier.
- No OIDC/SAML/MFA or directory integration.
- No application-level database encryption; use host/volume encryption.
- External audit anchoring is not WORM by itself.
- No real Tor/Telegram/stealer-market/IAB crawling.
- TAXII is read-only; Chromium is the current browser E2E target.
- Adaptive Intelligence v1 is deterministic; it has no LLM, offensive exploit validation, or external adaptive submission under the default LOCAL_SAFE policy.

## Verification

```bash
python -m compileall -q backend tests
ruff check backend tests
# tooling: pip install -r requirements-dev.txt
mypy --ignore-missing-imports backend
coverage run -m unittest discover -s tests -v
coverage report --fail-under=80
pip-audit -r requirements.txt
bandit -r backend -q -ll
```
