# Email verification and two-factor account security

Apply migration 0005 after 0004 in a disposable staging database before deployment.
Both email verification and new MFA enrollment are opt-in; no existing account
is silently marked verified. The project does not require a paid MFA provider.

## Identity email

Set DEVGUARD_EMAIL_VERIFICATION_ENABLED=true only after approval of a real
verified sender and isolated SMTPS delivery. Uses the same protected
RECOVERY_SMTP_HOST, RECOVERY_SMTP_USERNAME, RECOVERY_SMTP_PASSWORD and
RECOVERY_MAIL_FROM configuration as recovery. No codes are returned by the API.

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

CI uses generated synthetic keys, simulated mail delivery and disposable
databases; production email delivery must be verified using a controlled inbox.
Verify actual authenticator setup on a physical device, backup storage/reuse
rejection, password recovery without MFA bypass, and operator key backup.
Do not enable live payments. No production migration, configuration or
deployment is authorized by these changes.
