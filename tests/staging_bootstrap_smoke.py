"""CI-only restricted-role bootstrap test; never connects to a remote database."""
import os
from pathlib import Path
import secrets
import subprocess
import sys

from sqlalchemy.engine import make_url

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from staging.bootstrap import provision, staging_owner, staging_fernet_key
from cryptography.fernet import Fernet


def main():
    owner = make_url(os.environ["DEVGUARD_STAGING_TEST_DATABASE_URL"])
    if owner.host != "127.0.0.1" or owner.database != "devguard_staging_ci":
        raise SystemExit("Disposable loopback staging database required.")
    for invalid in ("postgresql://devguard_stage_owner:fixture@dpg-test-a/production",
                    "postgresql://wrong:fixture@dpg-test-a/devguard_staging",
                    "postgresql://devguard_stage_owner:fixture@example.org/devguard_staging"):
        try:
            staging_owner(invalid)
        except ValueError:
            pass
        else:
            raise AssertionError("Unsafe migration endpoint accepted.")
    valid = staging_owner("postgresql://devguard_stage_owner:fixture@dpg-test-a/devguard_staging")
    assert valid.drivername == "postgresql+psycopg"
    seed, jwt = secrets.token_hex(32), secrets.token_hex(32)
    key = staging_fernet_key(seed, jwt)
    assert Fernet(key).decrypt(Fernet(key).encrypt(b"staging fixture")) == b"staging fixture"
    assert key == staging_fernet_key(seed, jwt) and key != staging_fernet_key(jwt, seed)
    for invalid in ("short", jwt):
        try:
            staging_fernet_key(invalid, jwt)
        except ValueError:
            pass
        else:
            raise AssertionError("Weak or reused staging MFA seed accepted.")
    password = secrets.token_urlsafe(48)
    for _ in range(2):
        runtime = provision(owner, password, ROOT / "migration-source",
                            Path(os.environ["RUNNER_TEMP"]) / "devguard-migration-venv/bin/python")
    env = dict(os.environ)
    env["DEVGUARD_STAGING_TEST_DATABASE_URL"] = runtime.render_as_string(hide_password=False)
    subprocess.run([sys.executable, str(ROOT / "tests/staging_https_smoke.py")], env=env, check=True)
    print("PASS: repeatable staging migration, restricted runtime role, and real TLS application operations.")


if __name__ == "__main__":
    main()
