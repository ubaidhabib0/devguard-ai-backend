"""Verify the environment of both staging Alembic invocations without a network."""
import os
import subprocess
import unittest
from unittest.mock import patch
from sqlalchemy.engine import make_url
from staging.bootstrap import provision


class MigrationEnvironmentTests(unittest.TestCase):
    def test_migrations_never_inherit_application_secrets(self):
        owner = make_url("postgresql+psycopg://fixture:dummy@127.0.0.1/devguard_staging_ci")
        sensitive = dict.fromkeys((
            "IDENTITY_RESEND_API_KEY", "IDENTITY_STAGING_RECIPIENT", "RECOVERY_SMTP_PASSWORD",
            "SHIELD_DEVGUARD_SERVICE_KEY", "JWT_SECRET", "DEVGUARD_MFA_KEY",
            "STAGING_RUNTIME_PASSWORD", "STAGING_OWNER_DATABASE_URL", "FUTURE_APP_KEY",
        ), "synthetic")
        with patch.dict(os.environ, sensitive), patch("staging.bootstrap.subprocess.run") as run, \
                patch("staging.bootstrap.psycopg.connect", side_effect=ConnectionError):
            with self.assertRaises(ConnectionError):
                provision(owner, "x" * 48, "/migration-source", "/migration-venv/bin/python")
            self.assertEqual(run.call_count, 2)
            for invocation in run.call_args_list:
                opts = invocation.kwargs
                self.assertEqual(set(opts["env"]), {"DATABASE_URL", "PYTHONDONTWRITEBYTECODE"})
                self.assertEqual(make_url(opts["env"]["DATABASE_URL"]), owner)
                self.assertEqual(opts["stdout"], subprocess.DEVNULL)
                self.assertEqual(opts["stderr"], subprocess.DEVNULL)
                self.assertTrue(opts["check"])
            self.assertEqual(os.environ["IDENTITY_RESEND_API_KEY"], "synthetic")
