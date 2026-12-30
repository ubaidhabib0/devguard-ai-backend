"""Render staging-only startup: migrate the dedicated DB, then drop owner credentials."""
import base64
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

import psycopg
from psycopg import sql
from sqlalchemy.engine import make_url

OWNER = "devguard_stage_owner"
RUNTIME = "devguard_stage_runtime"
GRANTS = {
    "users": "SELECT, INSERT, UPDATE, DELETE",
    "assessments": "SELECT, INSERT, UPDATE, DELETE",
    "billing_subscriptions": "SELECT, INSERT, UPDATE",
    "billing_events": "SELECT, INSERT",
    "password_recovery": "SELECT, INSERT, UPDATE, DELETE",
    "account_closure_requests": "SELECT, INSERT, UPDATE",
    "email_verification": "SELECT, INSERT, UPDATE, DELETE",
    "account_mfa": "SELECT, INSERT, UPDATE, DELETE",
}


def staging_owner(raw):
    url = make_url(raw)
    if (url.drivername not in {"postgres", "postgresql", "postgresql+psycopg"}
            or url.username != OWNER or not url.password
            or url.database != "devguard_staging"
            or not re.fullmatch(r"dpg-[a-z0-9]+-a", url.host or "")
            or url.port not in {None, 5432} or url.query):
        raise ValueError("Expected the isolated Render internal staging owner URL.")
    return url.set(drivername="postgresql+psycopg")


def psycopg_url(url):
    return url.set(drivername="postgresql").render_as_string(hide_password=False)


def provision(owner, password, migration_dir, migration_python):
    if len(password) < 32:
        raise ValueError("Runtime password must be independently generated.")
    # Use the absolute migration interpreter and pass only the DB connection.
    # Alembic must never inherit application, email or Shield credentials.
    environment = {
        "DATABASE_URL": owner.render_as_string(hide_password=False),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    # Suppress subprocess output: failures must never emit connection strings.
    for command in (["upgrade", "head"], ["current", "--check-heads"]):
        subprocess.run([str(migration_python), "-m", "alembic", *command],
                       cwd=migration_dir, env=environment, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    role = sql.Identifier(RUNTIME)
    with psycopg.connect(psycopg_url(owner), connect_timeout=15) as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_database(), current_user")
            if cursor.fetchone() != (owner.database, owner.username):
                raise RuntimeError("Unexpected database identity.")
            cursor.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (RUNTIME,))
            if cursor.fetchone() is None:
                cursor.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(role, sql.Literal(password)))
            else:
                cursor.execute(sql.SQL("ALTER ROLE {} LOGIN PASSWORD {}").format(role, sql.Literal(password)))
            cursor.execute(sql.SQL("REVOKE ALL ON SCHEMA public FROM {}").format(role))
            cursor.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(role))
            cursor.execute(sql.SQL("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {}").format(role))
            for table, privileges in GRANTS.items():
                cursor.execute(sql.SQL("GRANT {} ON TABLE public.{} TO {}").format(
                    sql.SQL(privileges), sql.Identifier(table), role))
    runtime = owner.set(username=RUNTIME, password=password)
    with psycopg.connect(psycopg_url(runtime), connect_timeout=15) as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_user, current_database(), has_schema_privilege(current_user, 'public', 'CREATE'), has_table_privilege(current_user, 'public.alembic_version', 'UPDATE')")
            if cursor.fetchone() != (RUNTIME, owner.database, False, False):
                raise RuntimeError("Runtime role isolation verification failed.")
            cursor.execute("SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            if cursor.fetchone() != (False, False, False, False, False):
                raise RuntimeError("Runtime role has administrative privileges.")
            cursor.execute("SELECT email_verified_at FROM public.users LIMIT 1")
    return runtime


def staging_fernet_key(seed, jwt_secret):
    # Render generates an independent high-entropy opaque string, not a
    # guaranteed Fernet-formatted key. Stable, domain-separated derivation
    # preserves encrypted MFA records across deployments.
    if len(seed) < 32 or seed == jwt_secret:
        raise ValueError("Independent staging MFA seed required.")
    return base64.urlsafe_b64encode(
        hashlib.sha256(b"devguard-render-staging-mfa-v1\0" + seed.encode("utf-8")).digest()
    ).decode("ascii")


def main():
    if os.environ.get("DEVGUARD_ENV") != "staging" or os.environ.get("BILLING_PROVIDER") != "unconfigured":
        raise ValueError("This launcher is strictly staging-only with payments disabled.")
    if os.environ.get("DATABASE_URL"):
        raise ValueError("Do not supply a pre-existing database URL.")
    owner = staging_owner(os.environ["STAGING_OWNER_DATABASE_URL"])
    runtime = provision(owner, os.environ["STAGING_RUNTIME_PASSWORD"],
                        Path("/migration-source"), Path("/migration-venv/bin/python"))
    origin = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
    if not re.fullmatch(r"https://devguard-ai-staging(?:-[a-z0-9]+)?\.onrender\.com", origin):
        raise ValueError("Expected the isolated staging service HTTPS origin.")
    environment = dict(os.environ)
    for key in ("STAGING_OWNER_DATABASE_URL", "STAGING_RUNTIME_PASSWORD"):
        environment.pop(key, None)
    environment["DATABASE_URL"] = runtime.render_as_string(hide_password=False)
    environment["PUBLIC_ORIGIN"] = origin
    environment["DEVGUARD_MFA_KEY"] = staging_fernet_key(environment["DEVGUARD_MFA_KEY"], environment["JWT_SECRET"])
    # The exec'd server does not inherit migration credentials.
    print("Pinned migrations and restricted runtime role verified; starting staging API.", flush=True)
    os.execve(sys.executable, [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0",
                              "--port", os.environ.get("PORT", "8000"), "--no-access-log"], environment)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"Staging startup failed safely: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1)
