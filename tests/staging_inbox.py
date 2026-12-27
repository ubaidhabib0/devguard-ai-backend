"""Interactive delivery proof for a fresh, approved staging mailbox only."""
from getpass import getpass
import re
import secrets
import sys

import httpx

ORIGIN = "https://devguard-ai-staging.onrender.com/api/v1/"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def exercise(client, email, read_code):
    def call(path, data=None, token=None, expected=200):
        client.cookies.clear()
        headers = {"Authorization": "Bearer " + token} if token else {}
        result = client.request("GET" if data is None else "POST", path, json=data, headers=headers)
        check(result.status_code == expected, f"{path} returned HTTP {result.status_code}")
        return result.json() if result.content else {}

    check(call("environment") == {"environment": "staging", "payments_disabled": True},
          "Staging identity check failed")
    credentials = {"email": email, "password": "Az7!" + secrets.token_urlsafe(32)}
    # A conflict must stop here, before entering cleanup for a new account.
    user = call("auth/register", {"name": "Inbox acceptance", **credentials}, expected=201)
    def login():
        token = call("auth/login", credentials)["access_token"]
        check(call("auth/me", token=token)["id"] == user["id"], "Account mismatch")
        return token

    try:
        old = login()
        check(call("auth/identity", token=old)["email_verification_available"],
              "Email verification disabled")
        check(call("auth/email/start", {}, old, 202) == {"status": "accepted"}, "Unexpected reply")
        verify = {"code": read_code("verification")}
        call("auth/email/finish", verify, old, 204)
        call("auth/email/finish", verify, old, 400)
        check(call("auth/identity", token=old)["email_verified"], "Email not verified")
        check(call("auth/password/recovery/start", {"email": email}, expected=202)
              == {"status": "accepted"}, "Unexpected reply")
        reset = {"email": email, "code": read_code("recovery"), "new_password": "Az7!" + secrets.token_urlsafe(32)}
        prior = credentials.copy()
        call("auth/password/recovery/finish", reset, expected=204)
        credentials["password"] = reset["new_password"]
        call("auth/password/recovery/finish", reset, expected=400)
        call("auth/me", token=old, expected=401)
        call("auth/login", prior, expected=401)
    finally:
        current = login()
        call("auth/delete-account", {"current_password": credentials["password"],
                                     "confirmation": "DELETE"}, current, 204)
        call("auth/me", token=current, expected=401)


def prompt(purpose):
    code = getpass(f"Enter {purpose} code privately: ").strip()
    check(re.fullmatch(r"[A-Za-z0-9_-]{43}", code), "Unexpected code format")
    return code


if __name__ == "__main__":
    check(sys.stdin.isatty() and sys.stderr.isatty(), "Private interactive terminal required")
    email = getpass("Approved unused staging mailbox (test account will be deleted): ").strip()
    try:
        with httpx.Client(base_url=ORIGIN, trust_env=False, follow_redirects=False, timeout=75) as client:
            exercise(client, email, prompt)
    except (Exception, KeyboardInterrupt):
        sys.exit("Inbox proof incomplete. Check staging account cleanup before retrying.")
    print("PASS: inbox verification, recovery, replay rejection, revocation and cleanup.")
