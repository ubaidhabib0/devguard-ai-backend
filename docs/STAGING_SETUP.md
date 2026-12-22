# Isolated staging setup (candidate, not deployed)

Use a new, dedicated staging service and database. Do not clone a production
database or use production account data. The candidate supports
`DEVGUARD_ENV=staging` with the same transport protections as production but
with billing and external reputation credentials prohibited. This is not a
merchant sandbox; that must be separately provisioned and reviewed.

## Deployment setup

1. Provision an isolated PostgreSQL 18 database named `devguard_staging` (or a
   dedicated name beginning with that prefix). Use separate owner and runtime
   accounts. Apply the pinned database repository migration through 0003
   using the migration role, then grant the documented runtime privileges.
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
and retention handling; that process, support channel and policy are not
implemented. Backups and provider records are not immediately removed.
Do not enable the feature in production until the operator approves these
procedures and the privacy notice.

CI creates a separate disposable staging PostgreSQL database, applies
migrations, generates a temporary local TLS certificate, and uses ordinary
certificate and hostname verification to check readiness, environment proof,
secure session cookie, disabled checkout and deletion. It never deploys to
an external service. Native device testing remains a separate release gate.
