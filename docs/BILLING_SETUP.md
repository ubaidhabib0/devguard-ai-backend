# Billing setup and bank settlement

DevGuard AI's existing prices are **USD 5.99 per month** and **USD 13.90 per year**. The intended settlement bank is **HBL in Pakistan**. Safepay must approve the merchant and the specific HBL account before live billing is enabled; the bank's name alone does not establish eligibility. A payment gateway processes customer payments and settles the proceeds into the merchant's approved bank account; entering an account number in DevGuard AI cannot establish that arrangement.

**Activation remains an operator task.** Automated tests and configured environment variables do not establish merchant approval, successful payment collection, or bank settlement. Keep checkout unavailable until the merchant account, sandbox contract checks, and deployment requirements below have been verified. There is no simulated payment fallback that grants a paid plan.

## 1. Merchant and bank approval

The verified signup entry point is [https://getsafepay.pk/signup](https://getsafepay.pk/signup), linked from [Safepay's official homepage](https://getsafepay.pk/). Complete these steps as the merchant owner:

1. Choose **Create Sandbox Account**, which opens [the sandbox signup](https://sandbox.api.getsafepay.com/dashboard/signup). This is development access with no real money, not permission to receive live payments.
2. Test the integration in the isolated environment described below. Keep `SAFEPAY_LIVE_ENABLED=false`.
3. Choose **Create Production Account** on the same official signup page, which opens [the production signup](https://getsafepay.com/dashboard/signup). Follow the page's contact instructions to begin merchant onboarding. Creating this account alone does not enable real payments.
4. Submit the requested merchant and identity documents through Safepay's secure process. Supply the HBL account maintenance certificate there, and ask Safepay to approve the account holder name, account type, recurring USD payments, and PKR settlement to that account.
5. Wait for live approval and confirmation of settlement terms. Then configure the approved production credentials and plans and complete the live activation checklist below. Never copy sandbox objects or secrets into live configuration.

Apply through Safepay's own website and complete its merchant review. Safepay documents applications from individuals, sole proprietors, and freelancers, but approval and the permitted payment methods depend on the applicant. Its published requirements include identification, an NTN, and a bank maintenance certificate in the proprietor or business name. The current document list specifies a certificate issued within three months. [Account eligibility](https://safepay-docs.netlify.app/faq/accounts-and-onboarding/) · [Required documents](https://safepay-docs.netlify.app/setup-safepay/create-account/required-documents/)

Confirm the exact account type with Safepay. Its bank-linking article requires an active current account and matching business/proprietor ownership; do not assume that a personal savings account will qualify. The older bank-linking article gives a shorter certificate age than the current document list, so obtain Safepay's current requirement during onboarding. [Bank account requirements](https://safepay.helpscoutdocs.com/article/83-what-bank-account-to-link-to-safepay)

Safepay documents USD payment acceptance with settlement in PKR. Confirm the approved currency, conversion basis, settlement timing, fees, refund handling, and any reserves in the merchant agreement. USD customer pricing does not mean USD reaches the linked bank account. [Currencies and settlement](https://safepay-docs.netlify.app/faq/pricing-and-settlements/) · [Published pricing](https://getsafepay.pk/pricing)

Upload identity and bank documents only through the provider's secure onboarding process. Enter API secrets only in the hosting provider's protected environment settings. Do not put card numbers, CVV, OTPs, bank passwords, identity documents, or secret keys in chat, Git, screenshots, frontend variables, or support logs.

## 2. Isolate sandbox from production

Use a separate Safepay sandbox account configuration, backend environment, frontend origin, and disposable database. Test customers, plan IDs, subscriptions, webhook secrets, and event records must remain separate from live objects. Never switch an existing production users database to sandbox credentials, clear customer IDs, or reset paid users to make a test pass.

The application also has historical Stripe customer references. They are not Safepay customer identities. Existing subscriptions, if any, require an explicit migration plan; changing `BILLING_PROVIDER` must not silently transfer or cancel them.

Use Safepay's documented sandbox payment methods only in the sandbox. Real charges require the payer's authorization for the merchant and amount. [Subscription testing and environments](https://safepay-docs.netlify.app/build-your-integration/subscriptions/)

## 3. Create the approved recurring plans

Create separate sandbox and production plans in the corresponding Safepay merchant dashboard. Store the resulting IDs; the application must validate the provider objects before offering checkout.

| Setting | Monthly plan | Yearly plan |
| --- | --- | --- |
| Customer price | USD 5.99 | USD 13.90 |
| `amount`, in minor units | `599` | `1390` |
| `currency` | `USD` | `USD` |
| `interval` | `MONTH` | `YEAR` |
| `interval_count` | `1` | `1` |
| `type` | `RECURRING` | `RECURRING` |
| `active` / `archived` | `true` / `false` | `true` / `false` |
| `trial_period_days` | `0` | `0` |
| `number_of_billing_cycles` | `0`, indefinite | `0`, indefinite |

These settings preserve the advertised prices and billing periods. A different currency, trial, limited cycle count, or amount requires a deliberate product change before checkout is enabled. The documented plan lookup is `GET /client/plans/v1/{plan_id}/` with a `data.plan` response. Preserve the trailing slash shown by the API collection's **Find Plan** request. [Official API collection (Find Plan)](https://apidocs.getsafepay.com/api/collections/3342320/2s9YJaXPJe?environment=3342320-b9353cb3-1d0c-4396-b46a-3e34f03b485f&segregateAuth=true&versionTag=latest) · [Official API reference](https://apidocs.getsafepay.com/)

## 4. Configure the deployment securely

| Backend environment variable | Required setting |
| --- | --- |
| `BILLING_PROVIDER` | `safepay` when this provider is approved and selected |
| `SAFEPAY_ENV` | `sandbox` for the isolated test deployment; `production` for live |
| `SAFEPAY_SECRET_KEY` | Merchant secret for the selected environment; secret setting only |
| `SAFEPAY_WEBHOOK_SECRET` | Signing secret for the registered endpoint in that environment; secret setting only |
| `SAFEPAY_PLAN_MONTHLY` | The validated monthly plan ID in that environment |
| `SAFEPAY_PLAN_YEARLY` | The validated yearly plan ID in that environment |
| `SAFEPAY_LIVE_ENABLED` | Keep `false` until merchant approval and real sandbox validation are complete; `true` enables live checkout when the other requirements pass |
| `PUBLIC_ORIGIN` | Exact HTTPS frontend origin for that deployment |

The current production frontend origin is `https://devguard-ai-frontend-seven.vercel.app`. The current production API origin is `https://devguard-ai-backend-ylat.onrender.com`. Use separate origins for a sandbox deployment. Apply the release's database migrations before enabling its billing routes.

Migration `0003` requires runtime `SELECT`, `INSERT`, and `UPDATE` on `billing_subscriptions`, and only `SELECT` and `INSERT` on `billing_events`. Revoke inherited `DELETE` on both tables and inherited `UPDATE` on `billing_events`; default database privileges can otherwise grant them automatically. Keep the runtime role unable to write `alembic_version`. See [the database repository's migration and grant instructions](https://github.com/ubaidhabib0/devguard-ai-database#payment-ledger-migration).

Never send `SAFEPAY_SECRET_KEY` or the webhook secret to the browser. Customer card details belong on Safepay's hosted checkout. The backend creates the short-lived checkout authorization and an opaque reference bound to the signed-in DevGuard user. The success redirect displays payment status; it does not prove that a payment succeeded.

Register the production Safepay webhook as **`https://devguard-ai-backend-ylat.onrender.com/api/v1/billing/webhook/safepay`**. The legacy `/api/v1/billing/webhook` route belongs to Stripe and must not receive Safepay events. Register a separate sandbox endpoint against the isolated test deployment, and keep each signing secret with its endpoint and environment.

Select these version 2 events: `subscription.created`, `subscription.updated`, `subscription.payment.succeeded`, `subscription.payment.failed`, `subscription.canceled`, `subscription.paused`, `subscription.resumed`, `subscription.unpaid`, and `subscription.ended`. Generic `payment.*` events are not subscription entitlement signals for this adapter. Refunds and disputes therefore require their own merchant reconciliation process and access policy.

The authenticated billing routes are `GET /api/v1/billing/configuration`, `POST /api/v1/billing/checkout?term=monthly|yearly`, `POST /api/v1/billing/sync`, `GET /api/v1/billing/history`, and `POST /api/v1/billing/cancel`. Sync accepts the checkout `reference`; cancellation requires the owned reference. Use the application's billing interface for customer actions. These routes do not establish provider approval or bank ownership.

### Read-only plan verification

Run `python -m app.safepay_check` from the backend root in an isolated one-off process with the backend dependencies and the protected settings above. Use `BILLING_PROVIDER=safepay` **only in that process** and leave `SAFEPAY_LIVE_ENABLED=false`. Keep the deployed production provider unconfigured. Do not use the shared staging service. Development and test processes can use only the sandbox. Production catalog checks require the production configuration, including the existing PostgreSQL and origin settings.

The command performs authenticated GET requests for the two plans. It never opens checkout, changes a subscription, writes the database or prints provider responses or IDs. Exit code 0 means that the catalog matches. Exit code 1 indicates missing configuration, a plan mismatch or a failed read. The check requires the webhook secret to be present, but only a signed delivery can verify it. It cannot establish merchant approval or settlement.

## 5. Verify the provider contract in the sandbox

Public Safepay examples differ in several details. Resolve these checks using a real sandbox checkout and authenticated provider reads before live activation. Preserve only sanitized test evidence.

| Contract check | Evidence to obtain |
| --- | --- |
| Checkout path and reference | The current integration guide uses `/checkout/auth/login`; the official Node and PHP SDKs construct `/checkout/subscribe`. Confirm the deployed path works and preserves the server-generated `reference` through completion. The guide's sample URL builder omits `reference`, while both SDKs include it. |
| Webhook signature | Confirm the endpoint sends `X-SFPY-SIGNATURE` as the expected HMAC-SHA512 of the exact raw request bytes. The current PHP SDK and guide use the raw body; the older Node verifier signs a serialized legacy outer `data` envelope. Do not weaken verification to accept unrelated formats. |
| Event schema | Documented version 2 uses top-level `token` as the event ID, `data.id` as the subscription ID, and `data.transaction_id` / `data.transaction_status` for a subscription payment. The examples do not contain `reference`; confirm it through a signed event or authenticated subscription response. |
| Ownership | Bind a subscription to the checkout reference already recorded for the authenticated user, or to an established verified binding. A payer email or a browser-supplied subscription ID is insufficient. Missing or mismatched ownership must leave access unchanged. |
| Current provider state | During sandbox validation, retrieve the subscription and payment using the merchant API and compare them with the received event and DevGuard state. Verify subscription, transaction, plan, currency, price, paid state, and access period agree. The documented response envelopes are `data.subscription` and `data.transaction`. |

Sources: [Subscription guide](https://safepay-docs.netlify.app/build-your-integration/subscriptions/) · [Node checkout implementation](https://github.com/getsafepay/safepay-node/blob/master/src/resources/checkout.ts) · [Node checkout paths](https://github.com/getsafepay/safepay-node/blob/master/src/utils/builder.ts) · [PHP checkout implementation](https://github.com/getsafepay/sfpy-php/blob/main/lib/SubscriptionsCheckout.php) · [PHP raw-body verifier](https://github.com/getsafepay/sfpy-php/blob/main/lib/WebhookSignature.php) · [Legacy Node verifier](https://github.com/getsafepay/safepay-node/blob/master/src/resources/verify.ts) · [Version 2 event examples](https://safepay-docs.netlify.app/developers/webhooks/webhook-types/) · [Subscription schema](https://github.com/getsafepay/safepay-node/blob/master/src/types/subscription.ts) · [Official API reference](https://apidocs.getsafepay.com/)

A verified event with no reference first uses an existing subscription binding in the same environment. On first delivery without a binding, the backend makes an authenticated `GET /client/subscriptions/v1/{subscription_id}` (Find Subscription in the official collection). The read occurs outside the ledger transaction. The returned subscription token, plan and price must match the signed event. Its reference must match a stored checkout. A missing reference in both sources leaves access unchanged. Check this behavior with the actual merchant account because the published example response omits the optional reference. A failed provider read returns a non-success response so the event can be retried. Never use email or a redirect as a fallback.

The subscription read can establish ownership only. The signed successful payment event still supplies the transaction and paid period. The adapter processes verified events synchronously in a short database transaction. The event record and entitlement changes commit together before the success acknowledgment. This avoids acknowledging a delivery before its result is durable. Both event IDs and payment transaction IDs are deduplicated; retries must not create another paid period.

Safepay cancellation stops future renewals immediately. DevGuard preserves all already verified paid access through `paid_until`, including after cancellation, an ended subscription, failed renewal, or pause. Lifecycle events change the renewal status; they never remove paid days or extend the paid-through date. Only a verified successful payment can add a paid period. The implementation does not invent an unsupported provider cancellation-at-period-end parameter. A pending request retains the last verified billing state until the signed cancellation arrives, and stale events must not reactivate the provider subscription. Cancellation does not automatically issue a refund. Refunds and disputes need a separate merchant process and validated access policy before live activation. Explain these terms to customers before they cancel.

## 6. Acceptance and live activation

- Verify successful sandbox payment, declined payment, abandoned checkout, and delayed webhook delivery. Paid access must follow verified payment state; refreshing or editing a success URL must not activate it.
- Complete or revisit the same checkout from two browser tabs and confirm the provider does not create two chargeable subscriptions for the same merchant reference. The signed reference establishes ownership; it is not, by itself, proof of provider-side checkout idempotency.
- Verify duplicate and out-of-order deliveries do not grant extra access or restore an obsolete subscription state. Invalid signatures, missing references, unknown plans, mismatched amounts/currencies, and events belonging to another user must fail closed.
- Verify renewal extends the correct access period once. Verify payment failure, cancellation, pause, and expiration follow the application's documented access rules. Cancellation must actually stop future provider billing before the interface reports success.
- Verify the frontend's signed-in configuration and displayed plan state match the backend. Unconfigured or unverified billing must remain unavailable with a clear message.
- Confirm the live merchant account is approved for the intended business, currency, and recurring payments; the linked bank account is approved; and the live plan IDs and endpoint signing secret belong to that environment.
- Register the exact public webhook endpoint above and this release's supported subscription events. Ensure HTTPS reachability, signature verification, persistent processing, duplicate handling, and retries work in the deployed environment.
- Set `SAFEPAY_LIVE_ENABLED=true` only after the prerequisites pass. Its default is `false`; adding production keys alone must not open live checkout.
- After the payer authorizes an agreed live purchase, reconcile the provider receipt, DevGuard entitlement, and eventual bank settlement. Record completion separately from automated test results. Do not label bank settlement verified before the deposit is observed.

If a prerequisite is unresolved, keep paid checkout disabled and complete that prerequisite. Do not grant plans manually as a substitute for payment verification or claim the payment integration is live because unit tests passed.
