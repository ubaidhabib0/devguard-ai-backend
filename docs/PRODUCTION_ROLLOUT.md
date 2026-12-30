# DevGuard-AI production rollout plan

## Deployment order and evidence

The currently deployed production API and the approved staging API are distinct. Staging uses the draft backend branch and a disposable PostgreSQL database. Do not merge or turn on Shield routing in production as part of payment preparation. The production service currently tracks main with automatic deployment; a merge can therefore affect the live API.

1. Review the draft database, backend and frontend changes and pinned commits. Run all current CI checks, including the isolated restore test in the database repository. Compare the live staging revision to the candidate.
2. Obtain a protected backup of the actual production database, record the existing schema revision and verify a restore into a separate restricted instance. Protect the MFA encryption key independently. Obtain the operator's approved retention schedule, reviewed closure procedure and support channel.
3. Apply additive migrations through 0005 serially using the migration role. Confirm the revision with the migration owner. Run `python verify_runtime.py` from the database repository with the protected runtime URL before switching traffic. Never run CI fixture tests against actual production accounts.
4. Deploy the approved backend only after the migrated schema is healthy. Keep Shield routing disabled pending separate review. Keep payment provider unconfigured, live checkout disabled, and public email flags disabled until the verified sender and delivery gate pass.
5. Check public HTTPS health and the release readiness endpoint. Exercise a controlled account's sign-in, logout, password change, account verification, recovery, MFA, assessments and PDF export; use only synthetic data and an authorized test identity. Preview the matching frontend, then approve public deployment. Apply the same API compatibility checks on physical native devices.
6. Roll back the application to the pre-change deployment if health, isolation or core workflows fail. Keep the additive schema by default; dropping lifecycle or ledger tables risks destroying data. Never change provider records, paid access or live credentials to make a test pass.

## Saved payment settings

On 30 December 2026 the existing Render production API's Environment page saved the following nonsecret values with **Save only**. This prepares the next deployment and does not restart the currently live instance.

| Setting | Saved value |
| --- | --- |
| BILLING_PROVIDER | unconfigured |
| SAFEPAY_ENV | production |
| SAFEPAY_LIVE_ENABLED | false |

Production Safepay keys, webhook signing secret and monthly/yearly plan identifiers remain absent until the merchant approves and supplies them. Keep billing sandbox and production separate. Customers cannot be charged by this configuration. Do not create a real purchase to verify it. The tests use synthetic provider fixtures and assert that all provider actions return unavailable with this setting. See [billing setup](BILLING_SETUP.md).

## Email and distribution

The Resend account has no custom sending domain as of 30 December 2026. Staging's limited onboarding sender delivery does not establish general-purpose sending. Verify an owned domain via its DNS provider, use a domain-restricted production sending key, set the production sender address, verify message delivery privately, and enable each identity flag only when its acceptance checks pass.

Package and platform signing gates belong to the frontend repository. Current development artifacts cannot be promoted as signed production packages. Actual payment activation and merchant settlement are outside this rollout.

## CodeQL review

The initial default-branch CodeQL run reported three backend alerts. The candidate explicitly requires TLS 1.2 or later with normal certificate and hostname verification in the website transport. The loopback HTTP test now records the Host request header in memory and uses a fixed response header, preserving the transport assertion without reflecting input.

The password alert points to the fixed-length SHA-256 encoding that precedes salted, cost-12 bcrypt. The application stores the bcrypt result, never the SHA-256 digest. The encoding avoids bcrypt's input-length limit and changing it independently would break existing accounts. A new registration regression checks the actual stored bcrypt format, random salt and distinct long password suffixes. Keep the alert open for maintainer review of the complete hash construction; a passing test is not proof that every password is strong. Do not dismiss findings or remove password compatibility to make a dashboard green.


## Checkout isolation

The production configuration stays at `BILLING_PROVIDER=unconfigured`,
`SAFEPAY_ENV=production` and `SAFEPAY_LIVE_ENABLED=false`. The legacy Stripe
adapter now also requires separate explicit approval via `STRIPE_LIVE_ENABLED`
in production. Leave it unset or false. Test keys are restricted to isolated
non-production Stripe deployments. Use a separate non-production deployment
and database for Safepay sandbox tests. The shared DevGuard staging service
rejects all payment credentials.

For a release smoke test, check `GET /api/v1/environment` for
`payments_disabled: true` and check `GET /api/v1/billing/plans` for two disabled
plans. The environment marker checks local checkout configuration without
calling a provider. The authenticated catalog separately checks specific
plans. Neither response confirms bank settlement or changes subscriptions.
