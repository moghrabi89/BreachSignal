# Scale, Trust and External Integrations — BreachSignal 1.1.1

BreachSignal 1.0.1 is intentionally **single-company / single-instance /
single-node**. One SQLite database is the source of truth.

| Area | Implemented | External / future |
|---|---|---|
| Identity | Local Argon2id admin + scoped API keys | OIDC/SAML/MFA |
| Persistence | SQLite WAL, durable jobs, verified backup/restore | PostgreSQL HA |
| Security gates | pip-audit, Bandit, SBOM, secret checks | CodeQL requires an eligible GitHub Code Security plan |
| Events/rate limit | SQLite on the local node | Shared broker/gateway for multi-node |
| Audit | SHA-256 chain + optional signed anchor | Independent WORM/timestamp service |
| CTI | Surface, DNS hygiene, CT, optional GitHub/urlscan, manual intake | Licensed/authorized feeds |
| TAXII | Read-only subset | Full write/status/conformance |
| UI validation | Chromium Playwright smoke | Cross-browser/visual regression |

## Scaling path

Do not horizontally scale the SQLite deployment by simply adding replicas.
Future HA should deliberately move persistent state/jobs to an HA datastore,
introduce a durable worker queue, and use shared rate-limit/event infrastructure.

## Trust boundary

The local audit chain cannot defeat an attacker with unrestricted filesystem
control. External anchoring is notarisation, not WORM. urlscan.io is an
external active submission and must remain opt-in. No live Tor/Telegram/
stealer-market/IAB crawling is claimed.

## Remediation boundary

The generic webhook can hand an authorized action to an external SOAR-like
system, but BreachSignal itself is not an EDR/IAM execution engine.

## At-rest protection

Application-level database encryption is not part of 1.0.1. Use BitLocker,
LUKS, FileVault, or equivalent host/volume encryption.
