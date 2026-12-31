"""Billing regressions use documented Safepay v2 examples and isolated provider stubs.

These tests are not a merchant sandbox payment or a bank-settlement verification.
"""
import copy
import hashlib
import hmac
import json
import os
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx

from test_app import app, engine
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app import billing, safepay, safepay_check
from app.auth import COOKIE, issue_token
from app.db import Base, BillingEvent, BillingSubscription, Session, User, utc, utc_now
from app.main import requests_by_route

FIXTURES = json.loads((Path(__file__).parent / "fixtures/safepay_v2.json").read_text())["fixtures"]
SECRET = "test-only-safepay-hmac-secret"
PLAN_IDS = {"monthly": "plan_monthlyfixture", "yearly": "plan_yearlyfixture"}
PLAN_PATH = FIXTURES["plan_retrieve"]["path"]


class SafepayBillingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DEVGUARD_TEST_DATABASE_URL"):
            Base.metadata.create_all(engine)

    def setUp(self):
        requests_by_route.clear()
        safepay._plan_cache.clear()
        self.addCleanup(safepay._plan_cache.clear)
        for target, values in ((safepay, {"BILLING_PROVIDER": "safepay", "SAFEPAY_ENV": "sandbox",
                              "SAFEPAY_SECRET_KEY": "test-only-merchant-secret", "SAFEPAY_WEBHOOK_SECRET": SECRET,
                              "SAFEPAY_PLANS": PLAN_IDS, "SAFEPAY_LIVE_ENABLED": False}),
                               (billing, {"BILLING_PROVIDER": "safepay", "SAFEPAY_ENV": "sandbox"})):
            context = patch.multiple(target, **values)
            context.start()
            self.addCleanup(context.stop)
        self.provider = patch("app.safepay.fetch_json", side_effect=self.provider_response).start()
        self.addCleanup(patch.stopall)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        self.user_id, self.token = self.make_user()
        self.client.cookies.set(COOKIE, self.token)
        self.origin = {"Origin": "http://testserver"}
        self.now = int(utc_now().timestamp()) - 5

    def make_user(self):
        with Session.begin() as db:
            user = User(name="Billing Reviewer", email=f"billing-{uuid4().hex}@example.test", password_hash="unused-test-hash")
            db.add(user)
            db.flush()
            return user.id, issue_token(user)

    def provider_response(self, method, url, **kwargs):
        parts = urlsplit(url)
        term = next((term for term, identifier in PLAN_IDS.items()
                     if parts.path == PLAN_PATH.format(plan_id=identifier)), None)
        if method == FIXTURES["plan_retrieve"]["method"] and term and not parts.query and not parts.fragment:
            response = copy.deepcopy(FIXTURES["plan_retrieve"]["payload"])
            plan = response["data"]["plan"]
            plan.update(token=PLAN_IDS[term], amount=str(safepay.PLANS[term][0]), currency="USD", interval=safepay.PLANS[term][1])
            plan["price_money"] = {"amount": plan["amount"], "currency": "USD"}
            return response
        if method == "POST" and url.endswith("/client/passport/v1/token"):
            return {"data": "opaque-test-hosted-checkout-token"}
        if method == "POST" and "/client/subscriptions/v1/" in url and url.endswith("/cancel"):
            return {"data": {}}
        raise AssertionError(f"Unexpected provider operation: {method} {url}")

    def checkout(self, term="monthly"):
        response = self.client.post(f"/api/v1/billing/checkout?term={term}", headers=self.origin)
        self.assertEqual(response.status_code, 200, response.text)
        query = parse_qs(urlsplit(response.json()["url"]).query)
        return query["reference"][0], response.json()["url"]

    def event(self, reference, kind="subscription.payment.succeeded", offset=0, **overrides):
        source = kind if kind in FIXTURES else "subscription.created"
        event = copy.deepcopy(FIXTURES[source]["payload"])
        event.update(token="evt_" + uuid4().hex, type=kind, created_at={"seconds": self.now + offset, "nanos": 123})
        data = event["data"]
        data.update(id="sub_" + reference.replace("-", ""), reference=reference,
                    plan_id=PLAN_IDS["monthly"], amount=599, currency="USD")
        states = {"subscription.created": "INCOMPLETE", "subscription.payment.succeeded": "ACTIVE",
                  "subscription.canceled": "CANCELED", "subscription.ended": "ENDED", "subscription.paused": "PAUSED",
                  "subscription.resumed": "ACTIVE", "subscription.payment.failed": "UNPAID", "subscription.unpaid": "UNPAID"}
        data["status"] = states.get(kind, "ACTIVE")
        if kind == "subscription.payment.succeeded":
            data.update(transaction_id="txn_" + uuid4().hex,
                        current_period_start_date={"seconds": self.now},
                        current_period_end_date={"seconds": self.now + 30 * 86400})
        data.update(overrides)
        return event

    def send(self, event, *, raw=None, signature=None):
        raw = raw if raw is not None else json.dumps(event, separators=(",", ":")).encode()
        signature = signature if signature is not None else hmac.new(SECRET.encode(), raw, hashlib.sha512).hexdigest()
        return self.client.post("/api/v1/billing/webhook/safepay", content=raw,
                                headers={"Content-Type": "application/json", "X-SFPY-SIGNATURE": signature})

    def sync(self, reference=None):
        response = self.client.post("/api/v1/billing/sync", headers=self.origin,
                                    json={"reference": reference} if reference else {})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_public_prices_exclude_account_and_credentials(self):
        self.client.cookies.clear()
        result = self.client.get("/api/v1/billing/plans")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(set(result.json()), {"provider", "provider_name", "mode", "plans"})
        self.assertEqual(result.json()["plans"]["monthly"]["unit_amount"], 599)
        self.assertEqual(result.json()["plans"]["yearly"]["unit_amount"], 1390)
        self.assertNotIn("merchant", result.text)
        self.assertEqual(self.client.get("/api/v1/billing/configuration").status_code, 401)

    def test_environment_reports_checkout_lock_without_provider_calls(self):
        def disabled():
            return self.client.get("/api/v1/environment").json()["payments_disabled"]

        self.assertFalse(disabled())
        with patch.object(safepay, "SAFEPAY_PLANS", {"monthly": "", "yearly": ""}):
            self.assertTrue(disabled())
        with patch.object(safepay, "SAFEPAY_ENV", "production"):
            self.assertTrue(disabled())
        self.provider.assert_not_called()

    def test_readiness_is_per_plan_and_live_requires_activation(self):
        with patch.object(safepay, "SAFEPAY_PLANS", {"monthly": PLAN_IDS["monthly"], "yearly": ""}):
            config = self.client.get("/api/v1/billing/configuration").json()
        self.assertTrue(config["checkout_enabled"])
        self.assertTrue(config["plans"]["monthly"]["enabled"])
        self.assertFalse(config["plans"]["yearly"]["enabled"])
        self.assertFalse(config["portal_enabled"])
        with patch.object(safepay, "SAFEPAY_ENV", "production"), patch.object(billing, "SAFEPAY_ENV", "production"):
            config = self.client.get("/api/v1/billing/configuration").json()
            self.assertEqual(config["mode"], "live")
            self.assertFalse(config["checkout_enabled"])
            self.assertEqual(self.client.post("/api/v1/billing/checkout?term=monthly", headers=self.origin).status_code, 503)

    def test_prepared_production_environment_keeps_all_payment_actions_closed(self):
        # This mirrors the production host's saved, disabled provider selection.
        # Even test credentials present in memory must not enable provider operations.
        with (patch.multiple(safepay, BILLING_PROVIDER="unconfigured", SAFEPAY_ENV="production",
                             SAFEPAY_LIVE_ENABLED=False),
              patch.multiple(billing, BILLING_PROVIDER="unconfigured", SAFEPAY_ENV="production")):
            self.assertTrue(self.client.get("/api/v1/environment").json()["payments_disabled"])
            config = self.client.get("/api/v1/billing/configuration")
            self.assertEqual(config.status_code, 200)
            payload = config.json()
            self.assertEqual(payload["provider"], "unconfigured")
            for flag in ("billing_enabled", "checkout_enabled", "portal_enabled", "cancel_enabled"):
                self.assertFalse(payload[flag], flag)
            for term in ("monthly", "yearly"):
                self.assertFalse(payload["plans"][term]["enabled"])
                self.assertEqual(self.client.post(
                    f"/api/v1/billing/checkout?term={term}", headers=self.origin).status_code, 503)
            self.assertEqual(self.client.post("/api/v1/billing/portal", headers=self.origin).status_code, 503)
            self.assertEqual(self.client.post("/api/v1/billing/sync", headers=self.origin, json={}).status_code, 503)
            self.assertEqual(self.client.post("/api/v1/billing/cancel", headers=self.origin,
                                              json={"reference": str(uuid4())}).status_code, 503)
            self.assertEqual(self.send(self.event(str(uuid4()))).status_code, 503)
            self.assertEqual(self.client.post("/api/v1/billing/webhook", content=b"{}").status_code, 503)
            self.provider.assert_not_called()

    def test_legacy_portal_does_not_depend_on_checkout_plan_configuration(self):
        with Session.begin() as db:
            db.get(User, self.user_id).stripe_customer = "cus_" + uuid4().hex
        with (patch.object(billing, "BILLING_PROVIDER", "stripe"), patch.object(safepay, "BILLING_PROVIDER", "stripe"),
              patch.object(billing, "STRIPE_SECRET_KEY", "sk_test_fixture"), patch.object(billing, "STRIPE_WEBHOOK_SECRET", ""),
              patch.object(billing, "STRIPE_PRICES", {"monthly": "", "yearly": ""}),
              patch("app.billing.stripe.billing_portal.Session.create", return_value=SimpleNamespace(url="https://billing.stripe.com/test")) as portal):
            config = self.client.get("/api/v1/billing/configuration").json()
            self.assertFalse(config["checkout_enabled"])
            self.assertTrue(config["portal_enabled"])
            self.assertEqual(self.client.post("/api/v1/billing/portal", headers=self.origin).status_code, 200)
            self.assertEqual(portal.call_args.kwargs["return_url"], "http://testserver/?billing=portal#plans")

    def test_legacy_free_account_sync_is_not_an_error_or_payment_proof(self):
        with (patch.object(billing, "BILLING_PROVIDER", "stripe"), patch.object(billing, "STRIPE_SECRET_KEY", "sk_test_fixture"),
              patch("app.billing.stripe.Subscription.list") as subscriptions):
            state = self.sync()
            self.assertEqual(state["subscription_status"], "none")
            self.assertFalse(state["verified"])
            self.assertEqual(state["user"]["subscription_tier"], "free")
            subscriptions.assert_not_called()

    def test_hosted_checkout_persists_reference_and_uses_owned_return(self):
        reference, url = self.checkout()
        parts, query = urlsplit(url), parse_qs(urlsplit(url).query)
        self.assertEqual(parts.hostname, "sandbox.api.getsafepay.com")
        self.assertEqual(parts.path, "/checkout/auth/login")
        self.assertEqual(query["redirect_url"], [f"http://testserver/?billing=success&reference={reference}#plans"])
        with Session() as db:
            record = db.get(BillingSubscription, reference)
            self.assertEqual((record.user_id, record.unit_amount, record.currency, record.status), (self.user_id, 599, "USD", "pending"))
        self.assertEqual(self.checkout()[0], reference)
        self.assertEqual(self.client.post("/api/v1/billing/checkout?term=yearly", headers=self.origin).status_code, 409)
        result = self.sync(reference)
        self.assertFalse(result["verified"])
        self.assertEqual(result["user"]["subscription_tier"], "free")

    def test_plan_lookup_uses_documented_path_and_merchant_authentication(self):
        self.checkout()
        request = self.provider.call_args_list[0]
        expected_path = PLAN_PATH.format(plan_id=PLAN_IDS["monthly"])
        self.assertEqual(request.args, ("GET", "https://sandbox.api.getsafepay.com" + expected_path))
        self.assertEqual(request.kwargs["headers"], {"X-SFPY-MERCHANT-SECRET": "test-only-merchant-secret"})

    def test_catalog_check_uses_only_get_and_leaves_checkout_locked(self):
        with patch.object(safepay, "SAFEPAY_ENV", "production"), patch("builtins.print") as output:
            self.assertEqual(safepay_check.main(), 0)
            self.assertFalse(safepay.checkout_ready())
        report = json.loads(output.call_args.args[0])
        self.assertEqual(report, {"environment": "production", "catalog_verified": True,
                                  "plans": {"monthly": "verified", "yearly": "verified"}})
        self.assertEqual([call.args for call in self.provider.call_args_list], [
            ("GET", "https://api.getsafepay.com" + PLAN_PATH.format(plan_id=value))
            for value in PLAN_IDS.values()])

    def test_catalog_check_refuses_live_or_incomplete_configuration(self):
        for change in ({"SAFEPAY_LIVE_ENABLED": True}, {"BILLING_PROVIDER": "unconfigured"},
                       {"SAFEPAY_WEBHOOK_SECRET": ""}, {"SAFEPAY_PLANS": {}},
                       {"SAFEPAY_PLANS": dict.fromkeys(PLAN_IDS, "plan_same")}):
            with patch.multiple(safepay, **change), patch("builtins.print"):
                self.assertEqual(safepay_check.main(), 1)
        self.provider.assert_not_called()

    def test_catalog_check_reports_both_failures_without_private_values(self):
        self.provider.side_effect = [httpx.ReadTimeout("private"), {"data": {"plan": {}}}]
        with patch("builtins.print") as output, self.assertLogs("app.safepay", level="WARNING"):
            self.assertEqual(safepay_check.main(), 1)
        self.assertEqual(json.loads(output.call_args.args[0]), {
            "environment": "sandbox", "catalog_verified": False,
            "plans": {"monthly": "provider_unavailable", "yearly": "invalid_plan"}})

    def test_bad_provider_plan_is_blocked_before_checkout_token(self):
        base = self.provider_response("GET", "https://example.test" + PLAN_PATH.format(plan_id=PLAN_IDS["monthly"]))
        for change in ({"amount": "1"}, {"currency": "PKR"}, {"interval": "YEAR"}, {"interval_count": 2},
                       {"active": False}, {"archived": True}, {"trial_period_days": 7}, {"number_of_billing_cycles": 2},
                       {"type": "ONE_TIME"}, {"token": "plan_wrong"}):
            with self.subTest(change=change):
                response = copy.deepcopy(base)
                response["data"]["plan"].update(change)
                self.provider.side_effect = None
                self.provider.return_value = response
                self.provider.reset_mock()
                rejected = self.client.post("/api/v1/billing/checkout?term=monthly", headers=self.origin)
                self.assertEqual(rejected.status_code, 503, rejected.text)
                self.assertEqual(self.provider.call_count, 1)
                self.assertEqual(self.provider.call_args.args[0], "GET")

    def test_http_diagnostics_report_status_without_private_provider_details(self):
        private = "private-provider-detail-do-not-log"
        request = httpx.Request("GET", f"https://example.test/{private}?auth_token={private}",
                                headers={"X-SFPY-MERCHANT-SECRET": private})
        response = httpx.Response(401, request=request, json={"errors": [private], "email": private})
        self.provider.side_effect = httpx.HTTPStatusError(private, request=request, response=response)
        with self.assertLogs(safepay.logger, level="WARNING") as captured:
            rejected = self.client.post("/api/v1/billing/checkout?term=monthly", headers=self.origin)
        self.assertEqual(rejected.status_code, 502)
        self.assertEqual(rejected.json()["detail"], "The payment service is temporarily unavailable.")
        output = "\n".join(captured.output)
        for expected in ("operation=plan_lookup", "reason=http_status", "http_status=401", "exception=HTTPStatusError"):
            self.assertIn(expected, output)
        self.assertNotIn(private, output + rejected.text)
        self.assertTrue(all(record.exc_info is None and record.exc_text is None for record in captured.records))

    def test_response_failure_diagnostics_use_only_fixed_reason_codes(self):
        private = "private-provider-payload-do-not-log"
        failures = [
            (httpx.ConnectTimeout(private), "transport_error"),
            (ValueError("Compressed provider responses are unsupported."), "unsupported_content_encoding"),
            (ValueError("Provider response exceeds the size limit."), "response_too_large"),
            (ValueError("Provider response exceeded the scan limits."), "response_budget_exceeded"),
            (ValueError(private), "invalid_response"),
            (json.JSONDecodeError(private, private, 0), "invalid_json"),
        ]
        for error, reason in failures:
            with self.subTest(reason=reason):
                self.provider.side_effect = error
                with self.assertLogs(safepay.logger, level="WARNING") as captured:
                    rejected = self.client.post("/api/v1/billing/checkout?term=monthly", headers=self.origin)
                self.assertEqual(rejected.status_code, 502)
                self.assertIn(f"reason={reason}", "\n".join(captured.output))
                self.assertNotIn(private, "\n".join(captured.output) + rejected.text)
        self.provider.side_effect = None
        for response, reason in (([private], "response_not_object"), ({"unexpected": private}, "response_data_missing"),
                                 ({"data": {}, "status": private}, "response_status_not_object"),
                                 ({"data": {}, "status": {"errors": [private]}}, "provider_errors")):
            with self.subTest(reason=reason):
                self.provider.return_value = response
                with self.assertLogs(safepay.logger, level="WARNING") as captured:
                    rejected = self.client.post("/api/v1/billing/checkout?term=monthly", headers=self.origin)
                self.assertEqual(rejected.status_code, 502)
                self.assertIn(f"reason={reason}", "\n".join(captured.output))
                self.assertNotIn(private, "\n".join(captured.output) + rejected.text)

    def test_plan_diagnostics_identify_field_types_without_provider_values_or_ids(self):
        private = "private-plan-value-do-not-log"
        response = self.provider_response("GET", "https://example.test" + PLAN_PATH.format(plan_id=PLAN_IDS["monthly"]))
        plan = response["data"]["plan"]
        plan.update(token="plan_" + private, amount=599, currency=private)
        plan.pop("trial_period_days")
        self.provider.side_effect = None
        self.provider.return_value = response
        with self.assertLogs(safepay.logger, level="WARNING") as captured:
            rejected = self.client.post("/api/v1/billing/checkout?term=monthly", headers=self.origin)
        self.assertEqual(rejected.status_code, 503)
        self.assertEqual(rejected.json()["detail"], "This payment plan is not available yet.")
        output = "\n".join(captured.output)
        self.assertIn("reason=plan_field_mismatch", output)
        fields = {item["field"]: item for item in json.loads(captured.records[0].getMessage().split(" fields=", 1)[1])}
        self.assertEqual(fields["amount"], {"field": "amount", "actual_type": "integer", "expected_type": "string", "expected": "599"})
        self.assertEqual(fields["trial_period_days"]["actual_type"], "missing")
        self.assertEqual(fields["currency"]["expected"], "USD")
        self.assertEqual(fields["token"]["expected"], "configured_plan_id")
        for hidden in (private, PLAN_IDS["monthly"], "test-only-merchant-secret", SECRET):
            self.assertNotIn(hidden, output + rejected.text)

    def test_plan_shape_and_money_diagnostics_remain_fail_closed(self):
        private = "private-plan-shape-do-not-log"
        base = self.provider_response("GET", "https://example.test" + PLAN_PATH.format(plan_id=PLAN_IDS["monthly"]))
        cases = [({"data": private}, "field=data actual_type=string"),
                 ({"data": {"unexpected": private}}, "field=data.plan actual_type=missing")]
        malformed_money = copy.deepcopy(base)
        malformed_money["data"]["plan"]["price_money"] = private
        cases.append((malformed_money, "field=price_money actual_type=string"))
        wrong_amount = copy.deepcopy(base)
        wrong_amount["data"]["plan"]["price_money"]["amount"] = 599
        cases.append((wrong_amount, '"field": "price_money.amount"'))
        self.provider.side_effect = None
        for response, expected in cases:
            with self.subTest(expected=expected):
                self.provider.return_value = response
                with self.assertLogs(safepay.logger, level="WARNING") as captured:
                    rejected = self.client.post("/api/v1/billing/checkout?term=monthly", headers=self.origin)
                self.assertEqual(rejected.status_code, 503)
                self.assertIn(expected, "\n".join(captured.output))
                self.assertNotIn(private, "\n".join(captured.output) + rejected.text)

    def test_signature_covers_raw_body_type_and_whitespace(self):
        reference, _ = self.checkout()
        event = self.event(reference)
        raw = json.dumps(event).encode()
        valid = hmac.new(SECRET.encode(), raw, hashlib.sha512).hexdigest()
        for body, signature in ((raw, "invalid"), (raw + b" ", valid),
                                (raw, hmac.new(SECRET.encode(), json.dumps(event["data"]).encode(), hashlib.sha512).hexdigest())):
            with self.subTest(signature=signature[:10]):
                self.assertEqual(self.send(event, raw=body, signature=signature).status_code, 401)
        self.assertEqual(self.sync(reference)["user"]["subscription_tier"], "free")

    def test_original_missing_reference_cannot_bind_by_email(self):
        reference, _ = self.checkout()
        event = self.event(reference)
        event["data"].pop("reference")
        with Session() as db:
            event["data"]["customer_email"] = db.get(User, self.user_id).email
        sub = self.subscription_response(event, reference)
        del sub["data"]["subscription"]["reference"]
        self.provider.side_effect = [sub]
        self.assertEqual(self.send(event).status_code, 409)
        self.assertFalse(self.sync(reference)["verified"])

    @staticmethod
    def subscription_response(event, reference):
        data = event["data"]
        return {"data": {"subscription": {
            "token": data["id"], "reference": reference, "plan_id": data["plan_id"],
            "price_amount": str(data["amount"]), "price_currency": data["currency"],
            "price_money": {"amount": str(data["amount"]), "currency": data["currency"]},
            "status": "ACTIVE",
        }}}

    def test_first_reference_less_payment_resolves_once_and_replays_offline(self):
        reference, _ = self.checkout("yearly")
        event = self.event(reference, plan_id=PLAN_IDS["yearly"], amount=1390,
                           current_period_end_date={"seconds": self.now + 365 * 86400})
        data = event["data"]
        del data["reference"]
        self.provider.reset_mock()
        self.provider.side_effect = [self.subscription_response(event, reference)]
        self.assertEqual(self.send(event).status_code, 200)
        self.assertEqual(self.send(event).status_code, 200)
        self.assertEqual(self.provider.call_count, 1)
        request = self.provider.call_args
        self.assertEqual(request.args, ("GET", "https://sandbox.api.getsafepay.com/client/subscriptions/v1/" + data["id"]))
        self.assertEqual(request.kwargs["headers"], {"X-SFPY-MERCHANT-SECRET": "test-only-merchant-secret"})
        self.assertEqual(self.sync(reference)["user"]["subscription_tier"], "pro")
        with Session() as db:
            self.assertEqual(db.scalar(select(func.count()).select_from(BillingEvent).where(
                BillingEvent.subscription_id == reference)), 1)

    def test_subscription_read_cannot_grant_or_replace_signed_payment(self):
        reference, _ = self.checkout()
        created = self.event(reference, "subscription.created")
        del created["data"]["reference"]
        self.provider.side_effect = [self.subscription_response(created, reference)]
        self.assertEqual(self.send(created).status_code, 200)
        state = self.sync(reference)
        self.assertTrue(state["verified"])
        self.assertEqual(state["user"]["subscription_tier"], "free")
        paid = self.event(reference, offset=1)
        del paid["data"]["reference"]
        self.assertEqual(self.send(paid).status_code, 200)
        self.assertEqual(self.sync(reference)["user"]["subscription_tier"], "pro")

    def test_untrusted_events_do_not_trigger_a_lookup(self):
        reference, _ = self.checkout()
        event = self.event(reference)
        del event["data"]["reference"]
        self.provider.reset_mock()
        self.assertEqual(self.send(event, signature="0" * 128).status_code, 401)
        for change in ({"id": "sub_bad/path"}, {"reference": ""}, {"reference": None}, {"status": []}):
            invalid = copy.deepcopy(event)
            invalid["data"].update(change)
            self.assertEqual(self.send(invalid).status_code, 400)
        self.provider.assert_not_called()

    def test_subscription_mismatch_cannot_bind_or_grant(self):
        reference, _ = self.checkout()
        event = self.event(reference)
        del event["data"]["reference"]
        for change in ({"token": "sub_other"}, {"plan_id": "plan_other"}, {"price_amount": "1"},
                       {"price_currency": "PKR"}, {"price_money": {"amount": "1", "currency": "USD"}},
                       {"reference": str(uuid4())}, {"reference": None}):
            with self.subTest(change=change):
                response = self.subscription_response(event, reference)
                response["data"]["subscription"].update(change)
                self.provider.side_effect = [response]
                self.assertEqual(self.send(event).status_code, 409)
        with Session() as db:
            self.assertIsNone(db.get(BillingSubscription, reference).provider_subscription_id)
        self.assertFalse(self.sync(reference)["verified"])
        self.assertEqual(self.sync(reference)["user"]["subscription_tier"], "free")

    def test_failed_subscription_read_allows_clean_retry(self):
        reference, _ = self.checkout()
        event = self.event(reference)
        del event["data"]["reference"]
        self.provider.side_effect = [httpx.ReadTimeout("private detail"), self.subscription_response(event, reference)]
        with self.assertLogs("app.safepay", level="WARNING") as logs:
            response = self.send(event)
        self.assertEqual(response.status_code, 502)
        self.assertNotIn("private detail", response.text + str(logs.output))
        self.assertFalse(self.sync(reference)["verified"])
        self.assertEqual(self.send(event).status_code, 200)
        self.assertEqual(self.sync(reference)["user"]["subscription_tier"], "pro")

    def test_late_bound_subscription_takes_priority_over_newer_checkout(self):
        first, _ = self.checkout()
        with Session.begin() as db:
            db.get(BillingSubscription, first).created_at = utc_now() - timedelta(hours=2)
        second, _ = self.checkout()
        self.assertNotEqual(first, second)
        self.assertEqual(self.send(self.event(first, "subscription.created")).status_code, 200)
        self.assertEqual(self.sync()["reference"], first)
        self.assertEqual(self.client.post("/api/v1/billing/checkout?term=monthly", headers=self.origin).status_code, 409)

    def test_created_event_binds_once_without_granting_and_next_event_can_use_sub_id(self):
        reference, _ = self.checkout()
        created = self.event(reference, "subscription.created")
        self.assertEqual(self.send(created).status_code, 200)
        state = self.sync(reference)
        self.assertTrue(state["verified"])
        self.assertEqual(state["user"]["subscription_tier"], "free")
        self.assertTrue(state["can_cancel"])
        paid = self.event(reference, offset=1)
        paid["data"].pop("reference")
        self.assertEqual(self.send(paid).status_code, 200)
        state = self.sync(reference)
        self.assertEqual((state["user"]["subscription_tier"], state["payment_status"]), ("pro", "paid"))
        self.assertEqual(self.client.post("/api/v1/billing/checkout?term=monthly", headers=self.origin).status_code, 409)

    def test_signed_amount_currency_plan_and_alias_mismatch_fail_closed(self):
        reference, _ = self.checkout()
        for change in ({"amount": 1}, {"amount": "599"}, {"currency": "PKR"}, {"plan_id": "plan_wrong"},
                       {"transaction_status": "FAILED"}, {"subscription_id": "sub_another"}, {"status": "CANCELED"}):
            with self.subTest(change=change):
                self.assertIn(self.send(self.event(reference, **change)).status_code, (400, 409))
        self.assertEqual(self.sync(reference)["user"]["subscription_tier"], "free")

    def test_duplicate_events_and_transactions_never_double_extend(self):
        reference, _ = self.checkout()
        paid = self.event(reference)
        for event in (paid, paid, {**paid, "delivery_attempts": 2}, {**paid, "token": "evt_" + uuid4().hex}):
            self.assertEqual(self.send(event).status_code, 200)
        with Session() as db:
            self.assertEqual(db.scalar(select(func.count()).select_from(BillingEvent).where(BillingEvent.subscription_id == reference)), 1)
            self.assertEqual(int(utc(db.get(BillingSubscription, reference).paid_until).timestamp()), self.now + 30 * 86400)
        changed = copy.deepcopy(paid)
        changed["data"]["current_period_end_date"]["seconds"] += 86400
        self.assertEqual(self.send(changed).status_code, 409)
        changed["token"] = "evt_" + uuid4().hex
        self.assertEqual(self.send(changed).status_code, 409)

    def test_out_of_order_creation_and_cancellation_preserve_only_paid_period(self):
        reference, _ = self.checkout()
        paid = self.event(reference, offset=2)
        self.assertEqual(self.send(paid).status_code, 200)
        self.assertEqual(self.send(self.event(reference, "subscription.created", offset=-2)).status_code, 200)
        self.assertEqual(self.sync(reference)["subscription_status"], "active")
        self.assertEqual(self.send(self.event(reference, "subscription.canceled", offset=3)).status_code, 200)
        older = self.event(reference, offset=1)
        self.assertEqual(self.send(older).status_code, 200)
        state = self.sync(reference)
        self.assertEqual(state["subscription_status"], "cancelled")
        self.assertEqual(state["user"]["subscription_tier"], "pro")
        self.assertFalse(state["can_cancel"])
        with patch("app.db.utc_now", return_value=utc_now() + timedelta(days=31)):
            self.assertEqual(self.sync(reference)["user"]["subscription_tier"], "free")

    def test_pause_resume_and_failed_renewal_do_not_add_paid_days(self):
        reference, _ = self.checkout()
        self.assertEqual(self.send(self.event(reference)).status_code, 200)
        original = self.sync(reference)["current_period_end"]
        for kind, offset, tier in (("subscription.paused", 1, "pro"), ("subscription.resumed", 2, "pro"),
                                   ("subscription.payment.failed", 3, "pro")):
            self.assertEqual(self.send(self.event(reference, kind, offset=offset)).status_code, 200)
            state = self.sync(reference)
            self.assertEqual(state["current_period_end"], original)
            self.assertEqual(state["user"]["subscription_tier"], tier)

    def test_pending_and_lifecycle_events_preserve_legacy_paid_entitlement(self):
        reference, _ = self.checkout()
        legacy_end = utc_now() + timedelta(days=60)
        with Session.begin() as db:
            user = db.get(User, self.user_id)
            user.subscription_tier, user.pro_until = "pro", legacy_end
            user.stripe_customer = "cus_" + uuid4().hex
        for kind, offset in (("subscription.created", 0), ("subscription.paused", 1),
                             ("subscription.payment.failed", 2), ("subscription.canceled", 3)):
            self.assertEqual(self.send(self.event(reference, kind, offset=offset)).status_code, 200)
            with Session() as db:
                user = db.get(User, self.user_id)
                self.assertEqual(utc(user.pro_until), legacy_end)
                self.assertEqual(user.subscription_tier, "pro")
        self.assertEqual(self.send(self.event(reference, offset=1)).status_code, 200)
        with Session() as db:
            self.assertEqual(utc(db.get(User, self.user_id).pro_until), legacy_end)

    def test_nanosecond_ordering_controls_status_without_extending_paid_time(self):
        reference, _ = self.checkout()
        paid = self.event(reference)
        paid["created_at"]["nanos"] = 100
        self.assertEqual(self.send(paid).status_code, 200)
        original_end = self.sync(reference)["current_period_end"]
        for kind, nanos, expected in (("subscription.paused", 300, "paused"),
                                      ("subscription.resumed", 200, "paused"),
                                      ("subscription.resumed", 400, "active")):
            event = self.event(reference, kind)
            event["created_at"]["nanos"] = nanos
            self.assertEqual(self.send(event).status_code, 200)
            state = self.sync(reference)
            self.assertEqual(state["subscription_status"], expected)
            self.assertEqual(state["current_period_end"], original_end)

    def test_late_delivery_of_an_expired_period_cannot_grant_access(self):
        reference, _ = self.checkout()
        event = self.event(reference, offset=-31 * 86400,
                           current_period_start_date={"seconds": self.now - 60 * 86400},
                           current_period_end_date={"seconds": self.now - 30 * 86400})
        self.assertEqual(self.send(event).status_code, 200)
        state = self.sync(reference)
        self.assertTrue(state["verified"])
        self.assertEqual(state["payment_status"], "paid")
        self.assertEqual(state["user"]["subscription_tier"], "free")

    def test_future_or_overlong_period_cannot_buy_years_for_one_month(self):
        reference, _ = self.checkout()
        for start, end in ((self.now + 3650 * 86400, self.now + 3680 * 86400),
                           (self.now, self.now + 365 * 86400), (self.now + 120, self.now + 30 * 86400),
                           (self.now, self.now - 1)):
            with self.subTest(start=start, end=end):
                event = self.event(reference, current_period_start_date={"seconds": start}, current_period_end_date={"seconds": end})
                self.assertEqual(self.send(event).status_code, 409)
        self.assertEqual(self.sync(reference)["user"]["subscription_tier"], "free")

    def test_owner_isolation_for_status_history_and_cancellation(self):
        reference, _ = self.checkout()
        self.assertEqual(self.send(self.event(reference)).status_code, 200)
        self.assertEqual(len(self.client.get("/api/v1/billing/history").json()["payments"]), 1)
        _, other_token = self.make_user()
        self.client.cookies.set(COOKIE, other_token)
        self.assertEqual(self.client.post("/api/v1/billing/sync", headers=self.origin, json={"reference": reference}).status_code, 404)
        self.assertEqual(self.client.post("/api/v1/billing/cancel", headers=self.origin, json={"reference": reference}).status_code, 404)
        self.assertEqual(self.client.get("/api/v1/billing/history").json(), {"payments": []})

    def test_cancel_is_owner_bound_idempotent_and_waits_for_webhook(self):
        reference, _ = self.checkout()
        self.assertEqual(self.send(self.event(reference)).status_code, 200)
        self.provider.reset_mock()
        for _ in range(2):
            result = self.client.post("/api/v1/billing/cancel", headers=self.origin, json={"reference": reference})
            self.assertEqual(result.status_code, 200, result.text)
            self.assertTrue(result.json()["cancellation_pending"])
            self.assertEqual(result.json()["subscription_status"], "active")
            self.assertEqual(result.json()["user"]["subscription_tier"], "pro")
        self.assertEqual(self.provider.call_count, 1)
        self.assertEqual(self.provider.call_args.args[:2], ("POST", f"https://sandbox.api.getsafepay.com/client/subscriptions/v1/sub_{reference.replace('-', '')}/cancel"))
        self.assertEqual(self.send(self.event(reference, "subscription.canceled", offset=1)).status_code, 200)
        self.assertFalse(self.sync(reference)["cancellation_pending"])

    def test_sub_id_and_transaction_cannot_be_rebound_to_another_user(self):
        first, _ = self.checkout()
        event = self.event(first)
        self.assertEqual(self.send(event).status_code, 200)
        _, other_token = self.make_user()
        self.client.cookies.set(COOKIE, other_token)
        second, _ = self.checkout()
        conflicting = self.event(second, id=event["data"]["id"])
        self.assertEqual(self.send(conflicting).status_code, 409)
        conflicting = self.event(second, transaction_id=event["data"]["transaction_id"])
        self.assertEqual(self.send(conflicting).status_code, 409)
        self.assertEqual(self.sync(second)["user"]["subscription_tier"], "free")

    def test_generic_payment_and_unknown_event_cannot_grant_access(self):
        reference, _ = self.checkout()
        for kind in ("payment.succeeded", "subscription.unknown"):
            event = self.event(reference)
            event["type"] = kind
            self.assertEqual(self.send(event).status_code, 200)
        self.assertEqual(self.sync(reference)["user"]["subscription_tier"], "free")

    def test_sync_and_cancel_have_origin_body_and_rate_guards(self):
        for endpoint in ("sync", "cancel"):
            path = "/api/v1/billing/" + endpoint
            self.assertEqual(self.client.post(path, headers={"Origin": "https://foreign.example"}, json={}).status_code, 403)
            self.assertEqual(self.client.post(path, headers=self.origin, content=b"x" * 32769).status_code, 413)
            requests_by_route.clear()
            for _ in range(25):
                self.client.post(path, headers=self.origin, json={})
            self.assertEqual(self.client.post(path, headers=self.origin, json={}).status_code, 429)
            requests_by_route.clear()

    def test_webhook_size_and_duplicate_json_fields_are_rejected(self):
        self.assertEqual(self.send({}, raw=b"x" * (256 * 1024 + 1)).status_code, 413)
        raw = b'{"type":"payment.succeeded","type":"subscription.payment.succeeded"}'
        self.assertEqual(self.send({}, raw=raw).status_code, 400)


if __name__ == "__main__":
    unittest.main()
