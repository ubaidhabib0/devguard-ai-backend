# DevGuard AI backend

**Live application:** [Open DevGuard AI](https://devguard-ai-frontend-seven.vercel.app/) · [API health](https://devguard-ai-backend-ylat.onrender.com/api/v1/health)

FastAPI serves the API and processes queued assessments for project source, website configuration, and suspicious URLs. It writes findings and account data to PostgreSQL.

1. Provision PostgreSQL 18 and run `alembic upgrade head` from `devguard-ai-database` with the migration-owner connection. Release 1.2 requires migration `0003` (owned billing records and payment ledger) before the new API is deployed; migration `0002` preserves session revocation. This candidate requires migrations `0004` for password recovery and reviewed closure, and `0005` for identity verification and MFA.
2. Deploy this service using its Dockerfile or Python 3.12. The container listens on `PORT` when set and otherwise uses port 8000.
3. Set `BACKEND_URL` to this service’s origin in the frontend’s build environment.

| Environment variable | Production value |
| --- | --- |
| `DEVGUARD_ENV` | `production` |
| `PUBLIC_ORIGIN` | Exact HTTPS frontend origin, such as `https://devguard.example.com` |
| `DATABASE_URL` | Private runtime-role URL using `postgresql+psycopg://` and the provider’s TLS settings |
| `JWT_SECRET` | Stable secret generated from at least 32 random bytes |

Use the host’s secrets configuration. Never put database credentials or API keys in Git. Production rejects missing secrets, SQLite, a non-HTTPS origin, and unknown environment names. Use a separate runtime database role with only the required table permissions, and the provider's certificate-verifying TLS option where supported.

For local runs from a PowerShell terminal, first set `$env:DATABASE_URL` to a migrated PostgreSQL development database. With Python 3.12 installed, run:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

The health check is `/api/v1/health` (also `/health`). It checks assessments, session revocation, the billing ledger, and the account lifecycle schema. A missing database migration returns HTTP 503. The backend’s default local `PUBLIC_ORIGIN` is `http://localhost:3000`. The frontend proxies `/api` to the backend, so browser cookies and requests stay on the frontend origin; a public cross-origin API URL is not needed in the browser.

Use a persistent service for the assessment worker and allow DNS plus direct public TCP on ports 80 and 443 for website configuration checks. Configure the hosting network to restrict scanner access to infrastructure addresses. Failed, expired, and completed jobs discard stored ZIP payloads and full URL options; saved reports remain available to their owner.

New phishing assessments retain only the normalized origin (scheme, host and port) in history rather than URL paths, queries or credentials. Without reputation consent, the queued heuristic also receives only the origin and derived URL flags. For an explicitly consented reputation lookup without embedded credentials, a normalized full URL remains in the queue until the worker completes, fails or expires; it can be sent to the configured provider. Existing historical records are not automatically rewritten. Website assessments retain their requested path because it identifies the authorized assessment target.

## Authentication and request protection

Browser authentication uses HttpOnly, SameSite=Lax cookies, with Secure enabled in staging and production. Cookie-authenticated changes require an exact match to `PUBLIC_ORIGIN`. Bearer tokens are available for API clients and expire after eight hours. Sign-out now invalidates **all existing sessions and bearer tokens for that account** in the database, including copied cookies. Tokens issued before release 1.1 are rejected; existing users must sign in again after the deployment. Sign-out with an already expired or revoked session still clears the cookie.

Assessment history and PDF downloads are restricted to the authenticated owner. Account scan quotas are enforced atomically in PostgreSQL. Request bodies, active jobs per user, uploaded archives, scanner responses, and report findings are bounded. Invalid request data returns a generic HTTP 422 detail without reflecting rejected credentials or scan inputs.

Uploads accept standard stored or Deflate ZIP members. Bzip2/LZMA, ZIP64, split archives, links, duplicate names, traversal paths, paths deeper than 32 components, and paths longer than 1,024 UTF-8 bytes are rejected. Source inspection stops at its analysis deadline; Python files above 40,000 tokens skip AST inspection with a coverage note. Reports retain up to 300 individual findings and preserve the full severity totals so truncation is visible.

The built-in request limiter is per API process and uses the client address supplied by Uvicorn. It does not accept a caller's `X-Forwarded-For` as an identity on its own. In a proxy deployment, only trust the actual proxy addresses through `FORWARDED_ALLOW_IPS` and ensure that the proxy overwrites client-supplied forwarding headers. Do not set a wildcard on a backend that also accepts direct untrusted traffic. Configure a shared ingress rate limiter before scaling to multiple replicas or relying on per-client limits across different servers.

### Account password changes

The native-session candidate adds `POST /api/v1/auth/password` for a signed-in
account. Supply `current_password` and a different `new_password` (6–128
characters, including uppercase, lowercase, digit and ASCII punctuation) in the JSON body. The backend verifies the current password, limits
attempts and body size, atomically updates the password hash and session
version, and invalidates all existing sessions on success (HTTP 204). Cookie
requests require the configured exact origin; scoped Shield tokens cannot use
this route. Native clients use an unscoped bearer. Both clients must sign in
again after success; no password or session secret is logged or returned.
This is not email verification, password recovery, or account deletion.
No schema migration is needed. Keep this candidate out of production until
the independent staging and release gates pass.

## Isolated staging and account deletion

See [the staging setup](docs/STAGING_SETUP.md) for the dedicated database and
HTTPS deployment, environment proof, disabled payment configuration, and
synthetic deletion tests. Account deletion is disabled by default and gated
by an explicit operator feature flag. Only eligible unbilled accounts can
self-delete; billing-linked or administrative accounts require a reviewed
closure process. No production deployment is implied.

## Optional services

Optional integrations use `WEB_RISK_API_KEY` for consent-based reputation checks. Billing requires an explicit `BILLING_PROVIDER` selection; its default is `unconfigured`. The recurring prices remain USD $5.99/month and $13.90/year.

The Safepay adapter uses hosted subscription checkout, an opaque checkout reference tied to the signed-in account, and signed v2 webhooks. It validates the provider's actual plan before redirecting, records each event and paid transaction once, and grants access only through the verified absolute paid period. A success URL cannot grant Pro. Cancelling stops future billing while preserving already paid access through its verified end date. The app stores no card or receiving-bank credentials.

See [the billing setup guide](docs/BILLING_SETUP.md) for `SAFEPAY_ENV`, merchant keys, plan IDs, webhook registration, runtime grants, supported events, and the exact sandbox acceptance checks. Live checkout additionally requires `SAFEPAY_LIVE_ENABLED=true`; keep it false until real merchant, sandbox, and settlement checks pass. The adapter's isolated tests do not prove that an account is approved or that money has reached a bank. Sandbox and live use separate databases and secrets.

The legacy Stripe integration remains an optional selection with `BILLING_PROVIDER=stripe`, `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_MONTHLY`, and `STRIPE_PRICE_YEARLY`. Its webhook is `/api/v1/billing/webhook`; Safepay uses `/api/v1/billing/webhook/safepay`. Customer Portal requires a stored Stripe customer and API key. Do not switch providers or test/live keys on a database with existing subscriptions without a migration plan.

Reputation checks remain visibly unavailable without a configured provider. Local phishing heuristics can find suspicious indicators; a low-risk or unmatched result does not certify a URL as safe. Project checks inspect source and supplied coverage reports without executing uploaded code. The candidate implements opt-in email recovery and durable reviewed account closure; see [account lifecycle setup](docs/ACCOUNT_LIFECYCLE.md). Opt-in email verification and authenticator MFA are implemented; actual SMTP delivery, key backup and physical authenticator acceptance remain release gates. See [identity security](docs/IDENTITY_SECURITY.md).

## Validation and dependency updates

Install the hash-locked test-only dependencies with `python -m pip install --require-hashes -r requirements-test.txt`. Run `python -m unittest discover -s tests -v` for isolated tests or `python -m coverage run --source=app -m unittest discover -s tests -v` followed by `python -m coverage report -m`. PDF generation uses a text-only renderer with an independent test parser; unsupported font glyphs are escaped as Unicode code points. The suite covers authentication and session revocation, CSRF checks, owner isolation, quotas, worker payload cleanup, URL and archive restrictions, scanner/report behavior, and billing signature/correlation/replay/paid-period protections. Billing fixtures preserve documented Safepay v2 shapes and explicitly test that an uncorrelated event cannot grant access. To exercise PostgreSQL, apply the database repository migrations to a **disposable** test database and set `DEVGUARD_TEST_DATABASE_URL` to that database before running the suite. Integration tests create and retain test accounts and billing records in that database. Never point that variable at production.

`requirements.in` declares supported dependency ranges. `requirements.txt` locks every runtime package and its distribution hashes for Python 3.12. Install with `--require-hashes` to reproduce the checked environment. To update the lock, review the package changes and run:

```sh
uv pip compile requirements.in --python-version 3.12 --generate-hashes --output-file requirements.txt
python -m pip install --require-hashes -r requirements.txt
python -m pip check
python -m pip install --require-hashes -r requirements-test.txt
python -m unittest discover -s tests -v
python -m pip_audit -r requirements.txt --strict
```

Install `pip-audit` in the development environment before the last command. CI checks the locked dependencies, runs the SQLite tests and a separate mandatory PostgreSQL 18 test job, and audits known advisories on every push, pull request, and weekly schedule. The PostgreSQL job checks out a pinned revision of the database repository, applies its locked Alembic migrations to an ephemeral CI service and verifies the schema is at head before running the backend suite. [Run #16](https://github.com/ubaidhabib0/devguard-ai-backend/actions/runs/50498867614) passed the updated 66-test suite including phishing URL retention regressions, and [run #17](https://github.com/ubaidhabib0/devguard-ai-backend/actions/runs/50498953239) passed both validation jobs at commit `1567eb4`. On 19 December 2026, Render reported this commit deployed and the public [API health endpoint](https://devguard-ai-backend-ylat.onrender.com/api/v1/health) returned `{"status":"ok"}`. This confirms readiness of that deployment at the time of the check, not merchant settlement or independent penetration testing. Provider billing fixtures use stubs; they are not end-to-end Safepay merchant sandbox transactions. A clean audit only means no matching known dependency advisories were reported at the time of that check.
## Target UBIX architecture (planned, not yet deployed)

DevGuard AI is the software security and quality assessment platform under UBIX. Shield AI is the designated future phishing and external threat-intelligence provider. The existing DevGuard phishing endpoints and historical results remain supported until completion of the migration.

```mermaid
flowchart LR
    Web[Next.js web dashboard] --> API[DevGuard FastAPI]
    Flutter[Future Flutter client] --> API
    API --> Worker[Bounded authorized assessment worker]
    API --> Data[(DevGuard PostgreSQL)]
    Worker --> Data
    Worker -. consented threat query .-> Shield[Shield versioned threat API]
    Shield --> ShieldData[(Separate Shield data)]
    Shield -. opt-in reputation .-> Provider[External reputation provider]
```

### Migration acceptance gates

1. Implement and validate Shield's replacement phishing functionality with equivalent explainable indicators, consent, privacy and error semantics. Keep both current clients working until the replacement is verified.
2. Define a versioned Shield threat-report contract. Authenticate server-to-server with a dedicated narrow service credential kept in backend secret settings, never in browser or Flutter bundles; reject revoked or unauthorized access and rate-limit bounded requests. Do not share user bearer tokens or database credentials across services.
3. DevGuard must retain ownership checks, assessment quota accounting, audit-safe metadata and existing historical report retrieval. Add contract and outage tests; a dependency failure is an unavailable assessment, never a safe verdict. The provider receives the minimum needed data only after explicit consent.
4. Switch new assessments only after live integration and compatibility tests. Remove the old duplicate detection engine and legacy Shield-to-DevGuard dependency only after migration verification, with a rollback path. Do not delete historical records, enums, migrations, billing data, or unrelated functionality.
5. Keep dynamic website/API checks scoped to systems the user is authorized to test. Preserve sandbox-only billing validation and all signature, replay and entitlement controls.

The future Flutter client must integrate with the existing DevGuard API, not create a separate identity database. No native stores, signing, service-to-service authentication, or migrated threat functionality are implied by this plan.

### Optional Shield v1 client (staged, not activated)

The worker can use the Shield service contract for **new** phishing jobs by setting
`SHIELD_PHISHING_ENABLED=true` on the backend after both staging deployments are verified.
The default is false and preserves the original scanner. Historical reports, quota,
authorization, queue retention, billing, and the other assessment kinds are unchanged.
Configure `SHIELD_API_ORIGIN` as the trusted HTTPS Shield API origin and provision a
dedicated random `SHIELD_DEVGUARD_SERVICE_KEY` in both backend secret stores only.
The two service keys must match; do not reuse any JWT, account credential, or user
bearer token. Do not expose this key to the frontend or mobile application.

The client transmits only the normalized origin without explicit reputation consent.
An eligible consented URL may include its path/query, with fragments and embedded
credentials removed. The credential-warning flag is preserved independently. The
client checks the v1 contract, returned target, bounded JSON shape, and provider
states; it does not follow redirects, use environment proxies, or retry requests.
When enabled, a remote error fails the assessment and never silently substitutes
a local or safe verdict. The queue retains its existing cleanup behavior.

Before enabling: verify the actual deployed Shield revision and server-side
credential rotation, synthetic parity, PostgreSQL and Redis integration, CORS,
report rendering, failure and rate limits; test the switch on disposable staging
accounts. Rollback is to set `SHIELD_PHISHING_ENABLED=false` and redeploy the backend.
Do not retire the old checker until compatibility and live validation are confirmed.

See [production rollout](docs/PRODUCTION_ROLLOUT.md) for deployment order, backup and disabled payment configuration.
