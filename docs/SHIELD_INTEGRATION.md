# Shield phishing service consumer (candidate)

DevGuard's existing phishing assessment endpoint, queue, reports and historical
records remain intact. The new server-side `app/shield_client.py` adapter is not
called by existing routes or workers yet. It is disabled by default.

## Contract and privacy

- Endpoint: `POST https://ubix-shield-api-h2b6.onrender.com/api/v1/service/phishing/scan`.
- Configure the backend-only `DEVGUARD_SHIELD_ENABLED=true` and
  `DEVGUARD_SHIELD_SERVICE_TOKEN` only after deployment and authorization.
  The credential is scoped to the Shield phishing route; never commit it.
  Shield stores the corresponding SHA-256 digest, not the credential itself.
- Caller must verify authentication and authorization, collect specific
  affirmative consent for submitting the origin to Shield, and independently
  collect opt-in consent for optional external reputation of that origin.
- Send only a canonical HTTP(S) origin. Never transmit private paths, queries,
  fragments, credentials, local/private addresses, account tokens or IDs.
  An original URL containing credentials must stay with the legacy detector
  until its high-risk signal can be represented without disclosing credentials.
- Fixed HTTPS destination, normal TLS verification, no environment proxy,
  no redirects, no retries. Response JSON is capped at 64 KiB, with connection
  and read timeouts and a checked elapsed-time budget. Unexpected schema,
  origin/host mismatch, inconsistent verdict or provider status fails closed.
- A successful heuristic assessment is not a safety guarantee. Origin
  reputation cannot establish the reputation of the original full URL path.
- An unavailable or rate-limited service is reported as an error, not a
  successful clean report. Existing local functionality remains available.

## Test and cutover gates

Run `python -m unittest discover -s tests -p test_shield_client.py -v`.
The mocked HTTP tests check the fixed destination, consent, credential scope
format, data minimization, bounded responses, error mapping and report validation.
They do not test live hosting, production credentials or user-facing integration.

Before processing real user assessments through Shield:

1. Validate and merge the Shield service and DevGuard client branches.
2. Design the separate opt-in and clear origin-only disclosure in DevGuard's
   existing authenticated submission route and frontend; preserve legacy behavior
   for existing requests, URLs needing full-URL reputation, and credential signals.
3. Implement queue dispatch, cancellation/error handling and report compatibility.
4. Test against the real Shield ASGI API, then verify synthetic live requests with
   credentials provisioned in approved backend secret stores; verify account-route
   isolation and Redis rate limiting.
5. Measure parity and independent accuracy; preserve records and the existing
   detector until demonstrated. Do not delete it based on origin-only tests.
6. Document security/privacy review and rollback before enabling the integration.

No live cutover, provider activation or production deployment is represented by
this adapter.
