"""Exercise the interactive runner against the real application and synthetic mail."""
import os
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from test_app import app, Base, engine
from app import auth, identity, lifecycle, main
from staging_inbox import exercise


class InboxProofTests(unittest.TestCase):
    def setUp(self):
        if not os.environ.get("DEVGUARD_TEST_DATABASE_URL"):
            Base.metadata.create_all(engine)
        main.requests_by_route.clear()
        self.email = f"inbox-{uuid4().hex}@example.org"
        self.client = TestClient(app, base_url="http://testserver/api/v1/")
        self.addCleanup(self.client.close)

    def test_rejects_non_staging_before_registration(self):
        with self.assertRaisesRegex(RuntimeError, "Staging identity"):
            exercise(self.client, self.email, self.fail)

    @patch.multiple(main, STAGING=True, ENVIRONMENT="staging")
    @patch.object(auth, "ACCOUNT_DELETION_ENABLED", True)
    @patch.object(identity, "EMAIL_VERIFICATION_ENABLED", True)
    @patch.object(lifecycle, "RECOVERY_ENABLED", True)
    def test_inbox_protocol_and_cleanup(self):
        with patch.object(identity, "send_identity_email") as verify, \
             patch.object(lifecycle, "send_recovery_email") as reset:
            def read(purpose):
                if purpose == "verification":
                    return verify.call_args.args[2].splitlines()[1]
                return reset.call_args.args[1]
            exercise(self.client, self.email, read)
            self.assertEqual((verify.call_count, reset.call_count), (1, 1))
            # A second registration proves the original test account was removed.
            exercise(self.client, self.email, read)

    @patch.multiple(main, STAGING=True, ENVIRONMENT="staging")
    def test_existing_account_is_untouched(self):
        data = {"email": self.email, "password": "Aa7!" + uuid4().hex}
        self.assertEqual(self.client.post("auth/register", json={"name":"Existing", **data}).status_code, 201)
        with self.assertRaisesRegex(RuntimeError, "409"):
            exercise(self.client, self.email, self.fail)
        self.assertEqual(self.client.post("auth/login", json=data).status_code, 200)
