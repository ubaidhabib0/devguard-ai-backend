# Account lifecycle (development candidate)

Apply database migration 0004 using a migration owner on a disposable database first. Grant the runtime role only required table privileges as documented in the database repository. Health checks enforce the new schema. Both new features default to disabled.

## Recovery setup and acceptance

Set DEVGUARD_RECOVERY_ENABLED=true only after explicit approval of a verified email service and sender. Configure RECOVERY_SMTP_HOST, RECOVERY_SMTP_USERNAME, RECOVERY_SMTP_PASSWORD and RECOVERY_MAIL_FROM using the host's encrypted environment variables. SMTPS uses port 465, certificate/hostname validation and a bounded timeout. Never commit service credentials, codes or email bodies. Reserve a dedicated staging mailbox and use a separate staging SMTP configuration; do not send real user messages during CI.

POST /api/v1/auth/password/recovery/start with an email returns a generic 202 (not evidence of delivery). Eligible ordinary users may receive a 43-character random recovery code. Only its SHA-256 digest, account/version binding and expiry are stored. Codes expire after 15 minutes, issuance is limited to once per two minutes per account and reset is single-use. POST /api/v1/auth/password/recovery/finish with email, code and new_password consumes the code and revokes previous sessions. Admin accounts require separately verified operator recovery. API limits supplement the per-account cooldown; response-body uniformity is tested, not timing side-channel resistance across a real email provider. Monitor delivery failures without recording sensitive details, and implement operator-approved retention/purge of expired challenges.

## Reviewed closure

Set DEVGUARD_CLOSURE_REQUESTS_ENABLED=true after support and retention review. GET /api/v1/auth/closure-request returns only the authenticated user's state. POST with current_password and confirmation REQUEST or WITHDRAW creates or withdraws a pending request; account and billing remain unchanged.

Authorized admins can list requests via GET /api/v1/auth/admin/closure-requests and transition pending to in_review, then resolved via POST /api/v1/auth/admin/closure-requests/{user_id} with current_password and action review or resolve. Resolution marks the review complete only; it is not proof of deletion or subscription cancellation. Follow a documented support process for identity, applicable retention, settlement, cancellation, backups, and operator audit requirements. Do not grant administrative roles through public registration, and do not activate live payments. Direct eligible unbilled deletion remains separately gated.

CI verifies behavior with synthetic accounts and mocked email transport. Real SMTP delivery, support processes, provider cancellation, production retention, identity email delivery, authenticator-device acceptance and secure key operations need separate approval and evidence. See IDENTITY_SECURITY.md. No production migration is implied.
