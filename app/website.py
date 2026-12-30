import http.client
import io
import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import dns.exception
import dns.resolver
import httpx
import idna

from .archive import ScanError
from .config import WEB_RISK_API_KEY
from .packages import fetch_json

CHECKS = {"transport", "redirects", "headers", "cookies"}
REDIRECTS = {301, 302, 303, 307, 308}
DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
BRANDS = {
    "paypal": ("paypal.com",), "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com"),
    "google": ("google.com",), "apple": ("apple.com", "icloud.com"), "github": ("github.com",),
    "netflix": ("netflix.com",), "facebook": ("facebook.com", "meta.com"),
}
SSL_CONTEXT = ssl.create_default_context()
SSL_CONTEXT.minimum_version = ssl.TLSVersion.TLSv1_2


def parse_url(raw, *, allow_credentials=False):
    raw = raw.strip()
    if not raw or len(raw) > 2048 or any(ord(ch) < 33 or ord(ch) == 127 or ch == "\\" for ch in raw):
        raise ScanError("Enter a valid HTTP or HTTPS URL (up to 2,048 characters).")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        port = parts.port
        if not host or parts.scheme not in {"https", "http"} or "%" in host:
            raise ValueError
        has_credentials = parts.username is not None or parts.password is not None
        normal_port = 443 if parts.scheme == "https" else 80
        flags = {"credentials": has_credentials, "unusual_port": port not in (None, normal_port)}
        if not allow_credentials and any(flags.values()):
            raise ValueError
        host = host.rstrip(".")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
            host = idna.encode(host, uts46=True, std3_rules=True).decode("ascii").lower()
            if "." not in host or not all(DOMAIN_LABEL.fullmatch(label) for label in host.split(".")):
                raise ValueError
            if not re.search(r"[a-z]", host.rsplit(".", 1)[-1]):
                raise ValueError
        authority = f"[{host}]" if address and address.version == 6 else host
        if flags["unusual_port"]:
            authority += f":{port}"
        path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
        query = quote(parts.query, safe="/?%:@!$&'()*+,;=-._~")
        return urlunsplit((parts.scheme, authority, path, query, "")), address, flags
    except (ValueError, UnicodeError) as exc:
        raise ScanError("Enter an HTTP(S) URL with a valid host and permitted port.") from exc


def global_ip(address):
    return (
        address.is_global and not address.is_multicast and not address.is_reserved
        and not address.is_unspecified and not address.is_loopback and not address.is_link_local
        and not getattr(address, "ipv4_mapped", None)
        and not getattr(address, "sixtofour", None) and not getattr(address, "teredo", None)
        and not (address.version == 6 and address in ipaddress.ip_network("64:ff9b::/96"))
        and not (address.version == 6 and address in ipaddress.ip_network("64:ff9b:1::/48"))
    )


def validate_target(raw):
    url, address, _ = parse_url(raw)
    parts = urlsplit(url)
    host = parts.hostname
    reserved = ("localhost", "local", "internal", "home", "lan")
    if host.rsplit(".", 1)[-1] in reserved or (address and not global_ip(address)):
        raise ScanError("Only publicly routable destinations are permitted.")
    return url


def resolve_public(host, deadline):
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    addresses = [literal] if literal else []
    if not literal:
        resolver = dns.resolver.Resolver()
        for family in ("A", "AAAA"):
            try:
                answer = resolver.resolve(host, family, search=False, lifetime=min(2.5, remaining(deadline)))
                addresses.extend(ipaddress.ip_address(record.address) for record in answer)
            except dns.resolver.NoAnswer:
                continue
            except (dns.exception.DNSException, OSError) as exc:
                raise ScanError("The site's DNS records could not be verified.") from exc
    if not addresses or any(not global_ip(address) for address in addresses):
        raise ScanError("DNS returned a destination outside the public internet.")
    return addresses


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise ScanError("The website check timed out.")
    return seconds


class PinnedConnection(http.client.HTTPConnection):
    def __init__(self, host, port, address, secure, deadline):
        super().__init__(host, port, timeout=min(4, remaining(deadline)))
        self.address = address
        self.secure = secure
        self.deadline = deadline
        self.tls = {}

    def connect(self):
        network = socket.AF_INET6 if self.address.version == 6 else socket.AF_INET
        sock = socket.socket(network, socket.SOCK_STREAM)
        try:
            sock.settimeout(min(3, remaining(self.deadline)))
            sock.connect((str(self.address), self.port))
            sock.settimeout(min(4, remaining(self.deadline)))
            if self.secure:
                sock = SSL_CONTEXT.wrap_socket(sock, server_hostname=self.host)
                certificate = sock.getpeercert()
                expires = ssl.cert_time_to_seconds(certificate["notAfter"])
                self.tls = {
                    "protocol": sock.version(),
                    "cipher": sock.cipher()[0],
                    "expires": datetime.fromtimestamp(expires, timezone.utc).isoformat(),
                }
            sock.settimeout(min(4, remaining(self.deadline)))
            self.sock = sock
        except BaseException:
            sock.close()
            raise


class DeadlineReader(io.BufferedIOBase):
    """Apply an absolute read deadline even when a server trickles response headers."""

    def __init__(self, sock, deadline):
        super().__init__()
        self.sock = sock
        self.deadline = deadline
        self.buffer = bytearray()
        self.received = 0

    def readline(self, length=-1):
        while True:
            newline = self.buffer.find(b"\n")
            if newline >= 0 or (length >= 0 and len(self.buffer) >= length):
                end = newline + 1 if newline >= 0 else len(self.buffer)
                end = min(end, length) if length >= 0 else end
                line = bytes(self.buffer[:end])
                del self.buffer[:end]
                return line
            self.sock.settimeout(min(4, remaining(self.deadline)))
            chunk = self.sock.recv(4096)
            if not chunk:
                line = bytes(self.buffer)
                self.buffer.clear()
                return line
            self.received += len(chunk)
            if self.received > 65536:
                raise ScanError("The website returned oversized response headers.")
            self.buffer.extend(chunk)

    def close(self):
        self.buffer.clear()
        super().close()


def request_site(url, deadline):
    parts = urlsplit(url)
    addresses = resolve_public(parts.hostname, deadline)
    secure = parts.scheme == "https"
    target = parts.path + (f"?{parts.query}" if parts.query else "")
    for address in addresses[:2]:
        connection = PinnedConnection(parts.hostname, parts.port or (443 if secure else 80), address, secure, deadline)
        response = None
        try:
            connection.request("HEAD", target, headers={"User-Agent": "DevGuardAI/1.0 passive HEAD", "Connection": "close"})
            response = http.client.HTTPResponse(connection.sock, method="HEAD")
            response.fp.close()
            response.fp = DeadlineReader(connection.sock, deadline)
            response.begin()
            return response.status, response.headers, connection.tls
        except ssl.SSLCertVerificationError as exc:
            raise ScanError("TLS certificate verification failed for the destination.") from exc
        except (OSError, http.client.HTTPException):
            continue
        finally:
            try:
                if response:
                    response.close()
            finally:
                connection.close()
    raise ScanError("The public website did not return an HTTP response within the scan limits.")


def finding(module, severity, title, evidence, recommendation, location=""):
    return dict(module=module, severity=severity, title=title, evidence=evidence, recommendation=recommendation, location=location)


def framing_restricted(csp, x_frame_options):
    policies = [directive.strip().split() for directive in csp.lower().split(";")]
    ancestors = next((tokens[1:] for tokens in policies if tokens and tokens[0] == "frame-ancestors"), None)
    if ancestors is not None:
        # An enforced frame-ancestors directive overrides X-Frame-Options.
        # A wildcard still permits arbitrary hostile sites to embed the page.
        return bool(ancestors) and not any(token in {"*", "http:", "https:"} for token in ancestors)
    return x_frame_options.lower().strip() in {"deny", "sameorigin"}


def website_scan(url, checks):
    checks = set(checks)
    deadline = time.monotonic() + 16
    findings, chain = [], []
    tls = {}
    for _ in range(5):
        url = validate_target(url)
        status, headers, tls = request_site(url, deadline)
        parts = urlsplit(url)
        chain.append({"url": urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")), "status": status})
        location = headers.get("Location")
        if status not in REDIRECTS or not location:
            break
        next_url = validate_target(urljoin(url, location))
        if "redirects" in checks and parts.scheme == "https" and urlsplit(next_url).scheme == "http":
            findings.append(finding("Redirects", "high", "HTTPS redirects to HTTP", parts.hostname, "Keep every hop on HTTPS."))
        url = next_url
    else:
        raise ScanError("The website exceeded the four-redirect limit.")

    if "transport" in checks and not tls:
        findings.append(finding("Transport", "high", "Final response uses HTTP", f"HTTP {status}", "Serve the site over HTTPS with a trusted certificate."))
    if "transport" in checks and tls:
        expires = datetime.fromisoformat(tls["expires"])
        if (expires - datetime.now(timezone.utc)).days < 30:
            findings.append(finding("Transport", "medium", "Certificate expires within 30 days", tls["expires"], "Renew the certificate and verify automatic renewal."))
    present = {}
    if "headers" in checks and 200 <= status < 300:
        csp = headers.get("Content-Security-Policy", "")
        policies = {
            "Content-Security-Policy": (bool(csp.strip()), "Define a Content Security Policy scoped to the resources the site uses."),
            "Strict-Transport-Security": (bool(tls and re.search(r"(?:^|;)\s*max-age\s*=\s*[1-9][0-9]*\s*(?:;|$)", headers.get("Strict-Transport-Security", ""), re.I)), "Set an appropriate HSTS max-age after verifying HTTPS deployment."),
            "Frame protection": (framing_restricted(csp, headers.get("X-Frame-Options", "")), "Restrict CSP frame-ancestors to trusted origins or set X-Frame-Options."),
            "X-Content-Type-Options": (headers.get("X-Content-Type-Options", "").lower() == "nosniff", "Set X-Content-Type-Options to nosniff."),
            "Referrer-Policy": (bool(headers.get("Referrer-Policy", "").strip()), "Set a Referrer-Policy appropriate for the data in your URLs."),
        }
        for header, (available, advice) in policies.items():
            present[header] = available
            if not available:
                findings.append(finding("Headers", "medium" if header == "Frame protection" else "low", f"{header} absent or ineffective", f"Observed on HEAD HTTP {status}", advice))

    cookies = []
    if "cookies" in checks:
        for cookie in headers.get_all("Set-Cookie", [])[:30]:
            entry, *attributes = cookie.split(";")
            parsed = {attribute.partition("=")[0].strip().lower(): attribute.partition("=")[2].strip().lower() for attribute in attributes}
            keys = set(parsed)
            missing = [attr for attr in ("secure", "httponly", "samesite") if attr not in keys or (attr == "samesite" and parsed[attr] not in {"strict", "lax", "none"})]
            name = entry.partition("=")[0].strip()[:80]
            cookies.append({"name": name, "attributes": sorted(keys), "missing": missing})
            if missing:
                findings.append(finding("Cookies", "low", "Cookie attributes to review", f"{name}: {', '.join(missing)}", "Apply flags according to the cookie’s purpose, especially for session cookies."))

    return {
        "findings": findings, "checks": sorted(checks), "tls": tls if "transport" in checks else {},
        "redirects": chain if "redirects" in checks else [], "headers": present, "cookies": cookies,
        "final_status": status,
        "notes": [
            "Observations come from bounded, public HEAD responses. Application pages may send different headers.",
            "The TLS connection shows the negotiated version and cipher for this request.",
            *([] if 200 <= status < 300 or "headers" not in checks else ["Header policy evaluation was skipped because the final response was not successful."]),
        ],
    }


def reputation_lookup(url):
    if not WEB_RISK_API_KEY:
        return {"status": "unconfigured", "threat_types": []}
    try:
        data = fetch_json(
            "GET", "https://webrisk.googleapis.com/v1/uris:search",
            params={"threatTypes": "SOCIAL_ENGINEERING", "uri": url},
            headers={"X-Goog-Api-Key": WEB_RISK_API_KEY},
            timeout=5, max_bytes=65536,
        )
        if not isinstance(data, dict):
            raise ValueError
        types = data.get("threat", {}).get("threatTypes", [])
        if not isinstance(types, list) or (data and "SOCIAL_ENGINEERING" not in types):
            raise ValueError
        return {"status": "matched" if types else "no_match", "threat_types": types}
    except (httpx.HTTPError, ValueError, AttributeError, TypeError, RecursionError):
        return {"status": "unavailable", "threat_types": []}


def edit_distance_one(left, right):
    if len(left) == len(right):
        differences = [i for i, pair in enumerate(zip(left, right)) if pair[0] != pair[1]]
        return len(differences) == 1 or (
            len(differences) == 2 and differences[1] == differences[0] + 1
            and left[differences[0]] == right[differences[1]] and left[differences[1]] == right[differences[0]]
        )
    shorter, longer = sorted((left, right), key=len)
    return len(longer) - len(shorter) == 1 and any(longer[:i] + longer[i+1:] == shorter for i in range(len(longer)))


def phishing_scan(url, flags, reputation_consent):
    parts = urlsplit(url)
    host = parts.hostname
    findings = []

    def signal(severity, title, evidence):
        findings.append(finding("Phishing signals", severity, title, evidence, "Verify the destination through an official app or a bookmark before sharing information."))

    if flags.get("credentials"):
        signal("high", "URL contains user information before the host", f"Actual host: {host}")
    if flags.get("unusual_port"):
        signal("low", "Nonstandard web port", str(parts.port))
    if parts.scheme == "http":
        signal("low", "Unencrypted URL", "The link uses HTTP.")
    try:
        address = ipaddress.ip_address(host)
        signal("medium", "IP address used in place of a domain", str(address))
    except ValueError:
        address = None
    labels = host.split(".")
    if any(label.startswith("xn--") for label in labels):
        signal("medium", "Internationalized domain deserves a closer look", host)
    if len(labels) >= 5 and not address:
        signal("low", "Deeply nested hostname", host)
    tokens = re.split(r"[.\-]", host)
    for brand, official in BRANDS.items():
        if any(host == domain or host.endswith("." + domain) for domain in official):
            continue
        if brand in tokens or any(edit_distance_one(brand, token) for token in tokens[:-1]):
            signal("medium", f"Hostname resembles {brand} outside its listed domains", host)
    reputation = reputation_lookup(url) if reputation_consent and not flags.get("credentials") else {"status": "skipped", "threat_types": []}
    if reputation["status"] == "matched":
        signal("high", "Google Web Risk lists this URL for social engineering", "Google Cloud Web Risk Lookup API")
        verdict = "Known phishing listing"
    elif any(item["severity"] in {"high", "medium"} for item in findings) or len(findings) >= 2:
        verdict = "Suspicious indicators"
    elif findings:
        verdict = "Limited warning signs"
    else:
        verdict = "No warning signs detected"
    return {
        "findings": findings, "verdict": verdict, "host": host, "reputation": reputation,
        "notes": [
            "The verdict reflects URL patterns and any available reputation result. It cannot establish who controls the site or guarantee that it is safe.",
            "The destination is never opened by the phishing checker. Reputation lookup sends the URL to Google only when selected.",
        ],
    }
