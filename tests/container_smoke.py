"""Verify a disposable backend container through actual loopback TCP, never a live service."""
import json
import secrets
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request


class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def main():
    origin = sys.argv[1]
    url = urlsplit(origin)
    if url.scheme != "http" or url.hostname != "127.0.0.1" or url.username or url.password or not url.port or url.path or url.query or url.fragment:
        raise SystemExit("Expected an explicit disposable loopback container origin.")
    opener = build_opener(RejectRedirect(), ProxyHandler({}))

    def request(path, data=None, token=None, expected=200):
        headers = {"Accept": "application/json", "Cache-Control": "no-store"}
        if token:
            headers["Authorization"] = "Bearer " + token
        if data is not None:
            headers["Content-Type"] = "application/json"
        body = None if data is None else json.dumps(data).encode()
        try:
            result = opener.open(Request(origin + "/api/v1" + path, data=body, headers=headers), timeout=10)
        except HTTPError as response:
            result = response
        with result:
            assert result.status == expected, f"{path}: expected {expected}, got {result.status}"
            assert result.headers.get("Cache-Control") == "no-store"
            body = result.read(1024*1024)
            return json.loads(body) if body else {}

    deadline = time.monotonic()+50
    while time.monotonic() < deadline:
        try:
            if request("/health") == {"status":"ok"}:
                break
        except (URLError, ConnectionError, TimeoutError, AssertionError):
            # Docker can accept the mapped port before the application listens.
            time.sleep(.3)
    else:
        raise RuntimeError("Disposable container never became ready.")
    credentials = {"email": f"container-{secrets.token_hex(8)}@example.org",
                   "password": "Az7!" + secrets.token_urlsafe(24)}
    user = request("/auth/register", {"name":"Container fixture", **credentials}, expected=201)
    assert user["email"] == credentials["email"] and not user["email_verified"]
    token = request("/auth/login",credentials)["access_token"]
    assert request("/auth/me",token=token)["email"] == credentials["email"]
    identity = request("/auth/identity",token=token)
    assert not identity["mfa_enrollment_available"] and not identity["email_verification_available"]
    assert not request("/billing/configuration",token=token)["checkout_enabled"]
    request("/auth/native/logout-all",{},token=token,expected=204)
    request("/auth/me",token=token,expected=401)
    print("PASS: non-production container HTTP readiness, registration, login, identity-disabled defaults, payments disabled and revocation.")


if __name__ == "__main__":
    main()
