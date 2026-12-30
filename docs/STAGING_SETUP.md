# Isolated staging setup (candidate, not deployed)

Use a new, dedicated staging service and database. Do not clone a production
database or use production account data. The candidate supports
`DEVGUARD_ENV=staging` with the same transport protections as production but
with billing and external reputation credentials prohibited. This is not a
merchant sandbox; that must be separately provisioned and reviewed.

## Deployment setup

1. Provision an isolated PostgreSQL 18 database named `devguard_staging` (or a
   dedicated name beginning with that prefix). Use separate owner and runtime
   accounts. Apply the pinned database repository migration through 0005
   using the migration role, then grant the documented runtime privileges. The pinned migration revision is `2c200f14b8ec9d82c3fe0acb0c7666fb6e892b43`; verify Alembic head explicitly before starting the API.
2. Deploy the approved backend candidate revision in a new service, using
   the existing Dockerfile and a dedicated HTTPS domain. Do not point the
   production service, web frontend or any production domain to it.
3. Set the following environment variables through the service's secret
   manager. No values in Git.

| Variable | Staging requirement |
| --- | --- |
| DEVGUARD_ENV | staging |
| DATABASE_URL | Dedicated PostgreSQL runtime-role URL; certificate-verified TLS per provider |
| JWT_SECRET | Fresh random secret of at least 32 bytes; not the production secret |
| PUBLIC_ORIGIN | Exact dedicated HTTPS browser origin (API origin if no staging web app) |
| BILLING_PROVIDER | unconfigured |
| SAFEPAY_LIVE_ENABLED | false |
| DEVGUARD_ACCOUNT_DELETION_ENABLED | true for synthetic staging tests only |
| DEVGUARD_CLOSURE_REQUESTS_ENABLED | true for synthetic staging tests only |
| DEVGUARD_MFA_ENROLLMENT_ENABLED | true for staging authenticator acceptance |
| DEVGUARD_MFA_KEY | Fresh protected Fernet key; back up separately from the database |
| DEVGUARD_RECOVERY_ENABLED | false until approved controlled mailbox and verified email delivery |
| DEVGUARD_EMAIL_VERIFICATION_ENABLED | false until approved controlled mailbox and verified email delivery |
| Other payment and external reputation secrets | unset |

Database naming and distinct known origins are guardrails, not a substitute
for verifying that the actual database, credentials and service are separate.
Do not put production secrets in the staging environment even if disabled.

4. Confirm that `/api/v1/health` returns `{"status":"ok"}` and
   `/api/v1/environment` returns
   `{"environment":"staging","payments_disabled":true}` using ordinary
   certificate-verified HTTPS. Do not bypass TLS warnings.
5. Restrict access to authorized testers at the ingress where feasible.
   Confirm the deployed worker and proxy rate limiting. Use synthetic
   accounts and projects only. Destroy the staging database when no longer
   required; preserve only sanitized test evidence.

## Deletion safeguard

The candidate supports `POST /api/v1/auth/delete-account`, with JSON
`{"current_password":"<current password>","confirmation":"DELETE"}`.
It requires a valid unscoped authenticated session, exact cookie origin for
browser requests, and the explicit feature flag. Success is HTTP 204; the
account, owned assessment records and sessions are removed. Local exported
PDFs are not touched. Requests fail if the account has a Stripe customer,
any billing subscription record, Pro history, administrative access or an
active scan. These accounts require reviewed closure with payment cancellation
and retention handling; durable reviewed closure requests and admin review actions are implemented, but actual operator handling, cancellation, support channel and retention policy must be approved. Backups and provider records are not immediately removed.
Do not enable the feature in production until the operator approves these
procedures and the privacy notice.

CI creates a separate disposable staging PostgreSQL database, applies
migrations, generates a temporary local TLS certificate, and uses ordinary
certificate and hostname verification to check readiness, environment proof,
secure session cookie, disabled checkout, reviewed closure, authenticator MFA enrollment and revocation, and eligible deletion. It never deploys to
an external service. The automated suite also tests local certificate-verified SMTP and HTTPS mail submission, rejects redirects and a hostname mismatch, and enforces the staging recipient guard. Native device testing and delivery to a real, controlled mailbox remain separate release gates. See [identity security](IDENTITY_SECURITY.md).

## Render free staging candidate

The staging-only `render.yaml` references the existing dedicated
`devguard-ai-staging-db` in Singapore, not a production database.
`Dockerfile.staging` checks out the exact migration commit above, installs its
hash-locked dependencies in a separate virtual environment, and uses a
non-root startup script. Render generates independent random credentials for
the JWT, MFA and restricted database role. The staging launcher derives a stable,
domain-separated Fernet key from the independent generated MFA seed; retain that
seed securely across deployments. The application still validates the Fernet key. The bootstrap validates the
provider-internal hostname, database and owner name, migrates to head, grants
only explicit table privileges to the runtime role, checks its restrictions,
and execs the API with the runtime URL, not the migration owner's credentials.
The owner credential remains in Render's service configuration for migration
on restart; this is a disposable staging convenience, not the production
separate migration-job architecture.

The service uses same-region private database networking and ordinary HTTPS
for client traffic. Disable external database access via the new database's
networking settings with the operator's authorization. No production network
settings are involved. No secrets or actual payment configuration belong in
Git. Keep auto-deploy off; advance staging deliberately after CI passes.

Render free Postgres is temporary and expires after 30 days, with no managed
backups. Free web services may sleep and block SMTP ports. Select the optional Resend HTTPS
transport for free staging after verified sender, sending-only key and controlled
recipient approval; see [identity security](IDENTITY_SECURITY.md). Use synthetic
accounts, keep email delivery disabled until verified, and never treat this
free staging environment as a production deployment.
