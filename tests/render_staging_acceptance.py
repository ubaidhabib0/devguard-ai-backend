"""Bounded live acceptance for the explicitly provisioned disposable staging instance."""
import io
from contextlib import ExitStack
import os
import json
import secrets
import string
import ssl
import time
import zipfile
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, Request

import pyotp

ORIGIN = "https://devguard-ai-staging.onrender.com"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def main():
    opener = build_opener(HTTPSHandler(context=ssl.create_default_context()), NoRedirect())

    def request(path, method="GET", data=None, token=None, expected=200, browser=False, pdf=False, cookie=None, origin=ORIGIN):
        headers = {"Accept": "application/pdf" if pdf else "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if browser:
            headers["Origin"] = origin
        if cookie:
            headers["Cookie"] = cookie
        if isinstance(data, bytes):
            headers["Content-Type"] = "application/zip"
        elif data is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(data).encode()
        try:
            response = opener.open(Request(ORIGIN + "/api/v1" + path, data=data,
                                           headers=headers, method=method), timeout=75)
        except HTTPError as error:
            response = error
        with response:
            assert response.status == expected, f"{method} {path}: expected {expected}, got {response.status}"
            assert response.headers.get("Strict-Transport-Security")
            assert response.headers.get("Cache-Control") == "no-store"
            raw = response.read(8 * 1024 * 1024)
            if pdf:
                assert response.headers.get_content_type() == "application/pdf"
                assert raw.startswith(b"%PDF-") and b"%%EOF" in raw[-1024:]
                return None, response.headers
            return json.loads(raw) if raw else {}, response.headers

    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            if request("/health")[0] == {"status": "ok"}:
                break
        except (URLError, ConnectionError, TimeoutError, AssertionError):
            time.sleep(5)
    else:
        raise RuntimeError("Staging never passed readiness.")
    assert request("/environment")[0] == {"environment": "staging", "payments_disabled": True}
    try:
        with opener.open(ORIGIN + "/staging/inbox-check", timeout=30):
            raise AssertionError("Temporary inbox page still reachable")
    except HTTPError as error:
        with error:
            assert error.code == 404, f"Unexpected inbox route status: {error.code}"
    print("PASS: temporary inbox page absent.", flush=True)
    print("PASS: certificate-verified HTTPS, staging identity and database readiness.", flush=True)
    users = []
    def mixed_minimum():
        random = secrets.SystemRandom()
        groups = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@#%")
        chars = [random.choice(group) for group in groups]
        chars.extend(random.choices(string.ascii_letters + string.digits, k=2))
        random.shuffle(chars)
        return "".join(chars)

    def create():
        account = {"email": f"acceptance-{secrets.token_hex(8)}@example.org",
                   "password": mixed_minimum() if not users else "Az7!" + secrets.token_urlsafe(32)}
        _, headers = request("/auth/register", "POST", {"name": "Staging acceptance", **account}, expected=201, browser=True)
        users.append(account)
        cookie = headers.get("Set-Cookie", "")
        assert all(value in cookie for value in ["HttpOnly", "Secure", "SameSite=lax"])
        account["cookie"] = cookie.split(";", 1)[0]
        account["token"] = request("/auth/login", "POST", {"email":account["email"], "password":account["password"]})[0]["access_token"]
        return account

    def completed(path, data, account):
        token = account["token"]
        item, _ = request(path, "POST", data, token, 202)
        route = "/assessments/" + item["id"]
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            result, _ = request(route, token=token)
            if result["status"] == "completed":
                assert result["progress"] == 100 and result["results"]
                request(route + "/pdf", token=token, pdf=True)
                return route
            if result["status"] == "failed":
                # Server error text might contain private details; report only module.
                raise AssertionError(f"Assessment failed: {path}")
            time.sleep(3)
        raise TimeoutError(f"Assessment timed out: {path}")

    try:
        a, b = create(), create()
        print("PASS: six-character mixed password registration and login.", flush=True)
        token = a["token"]
        assert request("/auth/me", token=token)[0]["email"] == a["email"]
        assert request("/auth/me", cookie=b["cookie"])[0]["email"] == b["email"]
        request("/auth/session/logout", "POST", cookie=b["cookie"], browser=True, origin="https://example.invalid", expected=403)
        request("/auth/session/logout", "POST", cookie=b["cookie"], browser=True, expected=204)
        request("/auth/me", cookie=b["cookie"], expected=401)
        request("/auth/me", token=b["token"], expected=401)
        b["token"] = request("/auth/login", "POST", {"email":b["email"], "password":b["password"]})[0]["access_token"]
        billing, _ = request("/billing/configuration", token=token)
        assert billing["provider"] == "unconfigured" and billing["checkout_enabled"] is False
        assert request("/billing/history", token=token)[0] == {"payments": []}
        assert all(not item["enabled"] for item in request("/billing/plans")[0]["plans"].values())
        print("PASS: registration, login, profile, secure cookies, cross-origin rejection, web logout, inactive billing catalog and history.", flush=True)
        fixture = io.BytesIO()
        with zipfile.ZipFile(fixture, "w") as archive:
            archive.writestr("main.py", "def greet():\n    return 'hello staging'\n")
            archive.writestr("README.md", "# Synthetic acceptance fixture\n")
        request("/assessments/zip?filename=invalid.zip", "POST", b"not a zip", token, 422)
        route = completed("/assessments/zip?filename=fixture.zip", fixture.getvalue(), a)
        request(route, token=b["token"], expected=404)
        request(route + "/pdf", token=b["token"], expected=404)
        print("PASS: ZIP validation, asynchronous code assessment, PDF, account isolation.", flush=True)
        completed("/assessments/github", {"url": "https://github.com/ubaidhabib0/devguard-ai-database"}, a)
        print("PASS: owned GitHub repository assessment and PDF.", flush=True)
        request("/assessments/website", "POST", {"url": ORIGIN, "authorized": False, "checks": ["headers"]}, token, 422)
        completed("/assessments/website", {"url": ORIGIN + "/api/v1/health", "authorized": True,
                  "checks": ["transport", "redirects", "headers"]}, a)
        print("PASS: consent enforcement, owned staging website assessment and PDF.", flush=True)
        phishing_path = completed("/assessments/phishing", {"url": "https://example.invalid/private-path-marker?ref=private-query-marker#private-fragment-marker", "reputation": False}, a)
        assessment = request(phishing_path, token=token)[0]
        assert assessment["source_reference"] == "https://example.invalid"
        for marker in ("private-path-marker", "private-query-marker", "private-fragment-marker"):
            if marker in json.dumps(assessment):
                raise AssertionError("Phishing assessment leaked private URL data")
        report = assessment["results"]
        assert report["host"] == "example.invalid"
        assert report["reputation"]["status"] == "skipped"
        assert report["reputation"]["threat_types"] == []
        assert report.get("engine") == "Shield phishing rules v1", "Expected Shield routing on staging"
        assert report.get("contract_version") == 1
        assert report["origin"] == "https://example.invalid"
        request(phishing_path, token=b["token"], expected=404)
        request(phishing_path + "/pdf", token=b["token"], expected=404)
        print("PASS: Shield v1 response, URL privacy, reputation opt-out and access isolation.", flush=True)
        assert request("/assessments/overview", token=token)[0]["completed"] == 4
        assert len(request("/assessments?status=completed", token=token)[0]["items"]) == 4
        assert request("/assessments/overview", token=b["token"])[0]["total"] == 0
        print("PASS: phishing assessment, PDF, history, filters and dashboard counts.", flush=True)
        assert request("/auth/closure-request", token=token)[0]["status"] == "none"
        assert request("/auth/closure-request", "POST", {"current_password": a["password"], "confirmation": "REQUEST"}, token)[0]["status"] == "pending"
        assert request("/auth/closure-request", "POST", {"current_password": a["password"], "confirmation": "WITHDRAW"}, token)[0]["status"] == "withdrawn"
        identity, _ = request("/auth/identity", token=token)
        assert identity["mfa_enrollment_available"] and not identity["email_verified"]
        mode = os.environ.get("EXPECT_STAGING_IDENTITY_MAIL", "disabled")
        assert mode in {"enabled", "disabled"}
        assert identity["email_verification_available"] is (mode == "enabled")
        if mode == "enabled":
            for path, body, bearer in (
                ("/auth/password/recovery/start", {"email": a["email"]}, None),
                ("/auth/email/start", {}, token),
            ):
                reply, _ = request(path, "POST", body, bearer, 202)
                assert reply == {"status": "accepted"}
            invalid = secrets.token_urlsafe(32)
            request("/auth/email/finish", "POST", {"code": invalid}, token, 400)
            request("/auth/password/recovery/finish", "POST", {
                "email": a["email"], "code": invalid, "new_password": "Az7!" + secrets.token_urlsafe(32)
            }, expected=400)
            print("PASS: mail endpoints accepted requests and rejected invalid codes. Inbox proof separate.", flush=True)
        else:
            request("/auth/password/recovery/start", "POST", {"email": a["email"]}, expected=503)
            request("/auth/email/start", "POST", {}, token, 503)
            print("PASS: disabled identity mail fails closed.", flush=True)
        setup, _ = request("/auth/mfa/start", "POST", {"current_password": a["password"]}, token)
        confirmed, _ = request("/auth/mfa/confirm", "POST", {"current_password": a["password"],
                                 "code": pyotp.TOTP(setup["secret"]).now()}, token)
        a["backup"] = confirmed["backup_codes"]
        request("/auth/me", token=token, expected=401)
        credentials = {"email": a["email"], "password": a["password"]}
        request("/auth/login", "POST", credentials, expected=428)
        a["token"] = request("/auth/login", "POST", {**credentials, "mfa_code": a["backup"][0]})[0]["access_token"]
        request("/auth/mfa/disable", "POST", {"current_password": a["password"], "code": a["backup"][1]}, a["token"], 204)
        a.pop("backup")
        a["token"] = request("/auth/login", "POST", credentials)[0]["access_token"]
        print("PASS: closure, MFA challenge, backup code, revocation, disable.", flush=True)
        for invalid in ("Aa7!b", "missing-uppercase1!"):
            request("/auth/password", "POST", {"current_password": a["password"], "new_password": invalid}, a["token"], 422)
        replacement = mixed_minimum()
        while replacement == a["password"]:
            replacement = mixed_minimum()
        request("/auth/password", "POST", {"current_password": a["password"], "new_password": replacement}, a["token"], 204)
        request("/auth/me", token=a["token"], expected=401)
        a["password"] = replacement
        a["token"] = request("/auth/login", "POST", {"email":a["email"], "password":replacement})[0]["access_token"]
        request("/auth/native/logout-all", "POST", {}, a["token"], 204)
        request("/auth/me", token=a["token"], expected=401)
        print("PASS: password change and all-device session revocation.", flush=True)
    finally:
        def cleanup(account):
            # These are only newly created, ephemeral synthetic accounts.
            credentials = {"email":account["email"], "password":account["password"]}
            if account.get("backup"):
                credentials["mfa_code"] = account["backup"][-1]
            token = request("/auth/login", "POST", credentials)[0]["access_token"]
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                overview, _ = request("/assessments/overview", token=token)
                if not overview["pending"] and not overview["processing"]:
                    break
                time.sleep(5)
            request("/auth/delete-account", "POST", {"current_password":account["password"], "confirmation":"DELETE"}, token, 204)
            request("/auth/me", token=token, expected=401)
        # Attempt every cleanup even if a previous one fails.
        with ExitStack() as pending:
            for account in reversed(users):
                pending.callback(cleanup, account)
        print("PASS: ephemeral synthetic account deletion and token invalidation.", flush=True)


if __name__ == "__main__":
    main()
