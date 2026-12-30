"""Offline regressions for registry metadata and the optional legacy Stripe adapter.

Every provider operation is intercepted: no credentials, transactions or external requests.
"""
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4
import os
import unittest

import httpx
from fastapi.testclient import TestClient

from test_app import app, engine
from app import billing, packages
from app.auth import issue_token
from app.db import Base, Session, User, utc_now, effective_tier
from app.main import requests_by_route


class PackageMetadataTests(unittest.TestCase):
    @patch("app.packages.fetch_json")
    def test_fixed_registry_origins_and_license_shapes(self, fetch):
        fetch.side_effect = [
            {"version": "2.1.0", "license": {"type": "MIT"}},
            {"info": {"version": "1.4.2", "license_expression": "Apache-2.0"}},
        ]
        self.assertEqual(packages.fetch_metadata(("npm", "@scope/pkg"))[1],
                         {"status": "checked", "latest": "2.1.0", "latest_license": "MIT"})
        self.assertEqual(packages.fetch_metadata(("PyPI", "sample"))[1],
                         {"status": "checked", "latest": "1.4.2", "latest_license": "Apache-2.0"})
        self.assertEqual([call.args for call in fetch.call_args_list], [
            ("GET", "https://registry.npmjs.org/%40scope%2Fpkg/latest"),
            ("GET", "https://pypi.org/pypi/sample/json")])

    @patch("app.packages.fetch_json")
    def test_provider_errors_and_malformed_version_fail_closed(self, fetch):
        for response in [httpx.ConnectError("fixture"), {}, {"info": {"version": 1}}, {"info": {"version": "x"*71}},
                         ValueError("invalid JSON")]:
            with self.subTest(response=type(response)):
                fetch.side_effect = response if isinstance(response, Exception) else None
                if not isinstance(response, Exception):
                    fetch.return_value = response
                self.assertEqual(packages.fetch_metadata(("PyPI", "fixture"))[1], {"status": "unavailable"})

    def test_exact_version_comparison_and_ranges(self):
        for args, expected in [
            (("npm", True, "1.0.0", "2.0.0"), "outdated"),
            (("npm", True, "1.0.0", "1.0.0"), "current"),
            (("npm", True, "2.0.0", "1.0.0"), "ahead"),
            (("npm", True, "1.0.0-beta", "2.0.0"), "uncompared"),
            (("npm", False, "^1.0", "2.0.0"), "range"),
            (("PyPI", True, "bad", "2.0.0"), "uncompared"),
        ]:
            self.assertEqual(packages.compare_version(*args), expected)

    @patch("app.packages.fetch_metadata")
    def test_deduplicates_bounds_metadata_and_rejects_unsafe_names(self, fetch):
        def metadata(package):
            return package, {"status": "checked", "latest": "2.0.0", "latest_license": "MIT"}
        fetch.side_effect = metadata
        def item(name, ecosystem="npm"):
            return {"name": name, "ecosystem": ecosystem, "exact": True, "version": "1.0.0"}
        data = [item(f"pkg{i:02d}") for i in range(20)]
        data += [item("pkg00"), item("https://example.org/a"), item("unsupported", "Other")]
        result = packages.dependency_metadata(data)
        self.assertEqual((result["checked"], result["eligible"]), (16, 20))
        self.assertEqual(fetch.call_count, 16)
        self.assertEqual(data[0]["registry"]["comparison"], "outdated")
        self.assertEqual(data[-3]["registry"], data[0]["registry"])
        self.assertNotIn("registry", data[-2])
        self.assertNotIn("registry", data[-1])
        self.assertEqual(packages.dependency_metadata([item("../bad")]), {"checked": 0, "eligible": 0})


def obj(**fields):
    return SimpleNamespace(**fields, to_dict=lambda: fields)


def collection(*entries):
    return SimpleNamespace(auto_paging_iter=lambda: iter(entries))


class LegacyStripeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DEVGUARD_TEST_DATABASE_URL"):
            Base.metadata.create_all(engine)

    def setUp(self):
        requests_by_route.clear()
        client = TestClient(app)
        self.client = client
        self.addCleanup(client.close)
        config = patch.multiple(billing, BILLING_PROVIDER="stripe",
            STRIPE_SECRET_KEY="sk_test_fixture_not_valid", STRIPE_WEBHOOK_SECRET="fixture",
            STRIPE_PRICES={"monthly":"price_fixture_month", "yearly":"price_fixture_year"})
        config.start()
        self.addCleanup(config.stop)
        # Mock the SDK itself, not DevGuard's checkout/reconciliation logic.
        self.stripe = patch.multiple(billing.stripe, Price=unittest.mock.DEFAULT,
            Customer=unittest.mock.DEFAULT, Subscription=unittest.mock.DEFAULT,
            checkout=unittest.mock.DEFAULT, billing_portal=unittest.mock.DEFAULT,
            Webhook=unittest.mock.DEFAULT)
        self.sdk = self.stripe.start()
        self.addCleanup(self.stripe.stop)
        self.customer = "cus_" + uuid4().hex
        with Session.begin() as db:
            user = User(name="Fixture Engineer", email=f"stripe-{uuid4().hex}@example.test",
                password_hash="fixture-unused", stripe_customer=self.customer)
            db.add(user)
            db.flush()
            self.id, self.headers = user.id, {"Authorization":"Bearer "+issue_token(user)}
        self.price = self.sdk["Price"].retrieve
        self.price.return_value = obj(active=True, unit_amount=599, currency="usd",
                                    recurring={"interval":"month", "interval_count":1})
        self.subs = self.sdk["Subscription"].list
        self.subs.return_value = collection()
        self.checkout = self.sdk["checkout"].Session
        self.checkout.list.return_value = collection()
        self.checkout.create.return_value = obj(url="https://checkout.example.org/fixture")

    def post(self, suffix, **kw):
        return self.client.post("/api/v1/billing/"+suffix, headers=self.headers, **kw)

    def test_checkout_price_mismatch_and_duplicate_subscription(self):
        self.price.return_value = obj(active=True, unit_amount=1, currency="usd",
                                    recurring={"interval":"month", "interval_count":1})
        self.assertEqual(self.post("checkout?term=monthly").status_code, 503)
        self.checkout.create.assert_not_called()
        self.price.return_value = obj(active=True, unit_amount=599, currency="usd",
                                    recurring={"interval":"month", "interval_count":1})
        self.subs.return_value = collection(obj(status="active"))
        self.assertEqual(self.post("checkout?term=monthly").status_code, 409)
        self.checkout.create.assert_not_called()
        self.subs.return_value = collection()
        response = self.post("checkout?term=monthly")
        self.assertEqual(response.json(), {"url":"https://checkout.example.org/fixture"})
        fields = self.checkout.create.call_args.kwargs
        self.assertEqual(fields["customer"], self.customer)
        self.assertEqual(fields["client_reference_id"], self.id)
        self.assertEqual(fields["metadata"]["devguard_user"], self.id)
        self.assertEqual(fields["line_items"], [{"price":"price_fixture_month", "quantity":1}])

    def test_existing_checkout_is_reused_only_for_owned_matching_term(self):
        self.checkout.list.return_value = collection(
            obj(mode="subscription", url="https://checkout.example.org/other", id="cs_other",
                metadata=obj(devguard_user="another", devguard_term="monthly")),
            obj(mode="subscription", url="https://checkout.example.org/prior", id="cs_prior",
                metadata=obj(devguard_user=self.id, devguard_term="yearly")),
            obj(mode="subscription", url="https://checkout.example.org/owned", id="cs_owned",
                metadata=obj(devguard_user=self.id, devguard_term="monthly")),
        )
        response = self.post("checkout?term=monthly")
        self.assertEqual(response.json(), {"url":"https://checkout.example.org/owned"})
        self.checkout.expire.assert_called_once_with("cs_prior")
        self.checkout.create.assert_not_called()

    def test_sync_rejects_other_customer_wrong_mode_and_unpaid_subscriptions(self):
        end = int((utc_now()+timedelta(days=30)).timestamp())
        self.checkout.retrieve.return_value = obj(customer="cus_other")
        self.assertEqual(self.post("sync", json={"session_id":"cs_fixture"}).status_code, 404)
        self.subs.assert_not_called()
        data = dict(customer=self.customer, mode="subscription", livemode=True,
                    line_items={"data":[{"price":{"id":"price_fixture_month"}}]},
                    metadata={"devguard_user":self.id}, status="complete", payment_status="paid")
        self.checkout.retrieve.return_value = obj(**data)
        self.assertEqual(self.post("sync", json={"session_id":"cs_fixture"}).status_code, 409)
        data["livemode"] = False
        self.checkout.retrieve.return_value = obj(**data)
        fields = dict(status="active", created=1, items={"data":[{"price":{"id":"price_fixture_month"},
                                                                 "current_period_end":end}]})
        self.subs.return_value = collection(obj(**fields, latest_invoice={"status":"open"}))
        self.assertEqual(self.post("sync", json={"session_id":"cs_fixture"}).status_code, 200)
        with Session() as db:
            self.assertEqual(effective_tier(db.get(User,self.id)), "free")
        self.subs.return_value = collection(obj(**fields, latest_invoice={"status":"paid"}))
        self.assertEqual(self.post("sync", json={"session_id":"cs_fixture"}).status_code, 200)
        with Session() as db:
            self.assertEqual(effective_tier(db.get(User,self.id)), "pro")

    def test_webhook_invalid_signature_and_unknown_customer_cannot_grant(self):
        construct = self.sdk["Webhook"].construct_event
        construct.side_effect = ValueError("fixture invalid signature")
        self.assertEqual(self.client.post("/api/v1/billing/webhook", content=b"{}").status_code, 400)
        self.subs.assert_not_called()
        construct.side_effect = None
        construct.return_value = obj(type="invoice.paid", data=obj(object=obj(customer="cus_unknown")))
        self.assertEqual(self.client.post("/api/v1/billing/webhook", content=b"{}").status_code, 200)
        self.subs.assert_not_called()
        with Session() as db:
            self.assertEqual(effective_tier(db.get(User,self.id)), "free")
