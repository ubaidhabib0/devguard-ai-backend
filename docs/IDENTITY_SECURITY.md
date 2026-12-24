# Email verification and two-factor account security

Apply migration 0005 after 0004 in a disposable staging database before deployment.
Both email verification and new MFA enrollment are opt-in; no existing account
is silently marked verified. The project does not require a paid MFA provider.

## Identity email

Set DEVGUARD_EMAIL_VERIFICATION_ENABLED=true only after approval of a real
verified sender and actual delivery testing. Both features use
RECOVERY_MAIL_FROM and the selected protected transport. No codes are returned
by the API.

### Email delivery transports

- `DEVGUARD_IDENTITY_MAIL_PROVIDER=smtp` (default): existing certificate-verified
  implicit SMTP TLS on port 465 with RECOVERY_SMTP_HOST, RECOVERY_SMTP_USERNAME,
  RECOVERY_SMTP_PASSWORD. Requires infrastructure allowing outbound SMTPS.
- `DEVGUARD_IDENTITY_MAIL_PROVIDER=resend`: fixed `https://api.resend.com/emails`
  via HTTPS 443, with `IDENTITY_RESEND_API_KEY`. Compatible with Render free
  web services, which block SMTP. No external SDK or dependency was added.
  Use a sending-only domain-restricted API key and a verified owned sender;
  follow [provider domain verification](https://resend.com/docs/dashboard/domains/introduction)
  and [key permissions](https://resend.com/docs/dashboard/api-keys/permissions).
  Do not enable tracking of transactional identity messages. No redirects,
  ambient proxies or automatic retries; certificate and hostname checks
  remain on. Provider errors and response bodies are never logged.

Set `IDENTITY_STAGING_RECIPIENT` to a single explicitly approved controlled
mailbox before enabling either flag in staging. The sender silently suppresses
every other recipient, including synthetic CI accounts. No code, API key,
email content or address belongs in source, logs or issue comments.
The operator must explicitly approve a test send to the controlled mailbox;
use the app to request a code, retrieve it privately, verify single use and
expiration, then reset the dummy account password and confirm token revocation.
A provider HTTP acknowledgment alone is not evidence of inbox delivery.
Keep both feature flags false until the configuration is ready.

Authenticated users request POST /api/v1/auth/email/start and confirm via POST
/api/v1/auth/email/finish with code. Challenges are purpose-specific, account
and session-version-bound, SHA-256 hashed, single-use, 15-minute expiry and
two-minute request cooldown. A generic 202 is acceptance, not delivery proof.
The profile exposes email_verified. Verification is voluntary in this candidate;
mandatory email verification for protected actions is a separate rollout policy
requiring verified delivery and review of existing customer accounts.

## Authenticator MFA

Generate a unique Fernet key in the service's secure environment using the
cryptography library. Never paste the key into a repository, build argument,
logs or a public issue. Keep an encrypted backup separate from database backups.
Configure DEVGUARD_MFA_KEY and DEVGUARD_MFA_ENROLLMENT_ENABLED=true only on the
approved environment. Do not casually rotate or discard the key: active factors
would become unreadable and login fails closed. Rehearse a safe key migration
before changing it. No external authenticator API is required.

GET /api/v1/auth/identity returns statuses/counts, never secrets. Authenticated
POST /api/v1/auth/mfa/start with current_password creates a 10-minute encrypted
pending enrollment. Enter the returned base32 setup key in a trusted time-based
6-digit authenticator app. POST /api/v1/auth/mfa/confirm with current_password
and code enables the factor, revokes sessions and returns exactly eight one-time
random backup codes. Save privately; only digests are stored. A 30-second TOTP
time step with at most one adjacent step of clock tolerance and persistent
last-used step blocks replay, including across processes. Five invalid factor
attempts lock that account's factor checks for five minutes. Use accurate clocks.
An active factor is enforced even when new enrollment is disabled.

All DevGuard login routes return 428 after a correct password if an active factor
is missing. Resubmit email/password with mfa_code. No session is issued until
the factor is valid. Backup codes are consumed atomically. Disable with
POST /api/v1/auth/mfa/disable, current_password and a fresh authenticator or
unused backup code, then sign in again. Password recovery does not remove MFA.
If all factors are lost, use a separately approved support identity-verification
process; no automatic bypass exists. Shield API enforces MFA when applicable;
its separate client integration remains unmerged and may not support this
challenge until separately reviewed.

## Acceptance

CI uses generated synthetic keys and disposable databases. Local certificate-
verified SMTP and HTTPS fixtures exercise full code delivery and recovery, deny
redirects and certificate hostname mismatch, and verify staging recipient
restriction. Real inbox delivery must still be verified separately.
Verify actual authenticator setup on a physical device, backup storage/reuse
rejection, password recovery without MFA bypass, and operator key backup.
Do not enable live payments. No production migration, configuration or
deployment is authorized by these changes.

## Staging inbox acceptance and rollback

The Render blueprint selects HTTPS delivery and leaves both features off.
Set the verified sender, restricted key and one authorized recipient in the
staging service's protected environment. Do not share a production key. Enable
both flags only for the approved staging test and deploy. Keep payments disabled.
Set the backend Actions variable EXPECT_STAGING_IDENTITY_MAIL to enabled when
both features are on. The current workflow defaults to enabled. Explicit disabled mode requires both routes to return
503. Enabled CI checks generic responses and invalid-code rejection with
synthetic addresses outside the recipient allowlist. It cannot prove delivery.

From a private interactive terminal with the backend runtime dependencies,
run python tests/staging_inbox.py. Use an unused mailbox matching the staging
allowlist. The runner targets only the fixed staging origin, checks the
environment and disabled payments, creates a disposable account and requests
two messages. Enter each code at its own hidden prompt. Never paste codes into
chat, logs or Actions. The runner checks replay rejection, previous password
and bearer invalidation, new login and test-account deletion. An existing
account stops the run before any change. If interrupted during registration
or reset, check for an orphaned test account before retrying.

Before production approval, separately verify the owned sender, privacy
settings and delivery to a controlled mailbox. If delivery fails, turn both
flags off, set EXPECT_STAGING_IDENTITY_MAIL to disabled, redeploy, and verify the 503
checks. Revoke superseded credentials at the provider.

## Staging delivery evidence

The temporary browser acceptance page was retired after a successful live
test. Resend reported delivery of a reset and a verification message to the
approved account mailbox. The provider preview supplied both codes. The test
verified reset, login with the replacement password, email verification,
rejection of both replays and deletion of the temporary account. Inbox versus
spam placement was not checked. Use the private terminal runner for repeats.

Staging uses the Resend onboarding sender and a sending-only key. There was
no verified custom domain at setup. Before enabling any additional recipient,
verify an owned domain and replace the staging key with a domain-restricted
key. Keep production credentials separate. Render dashboard overrides enable
both flags on the current service. New blueprint deployments default to off.
Recheck both flags, the allowlist and Shield routing after blueprint sync.
