"""DevGuard's backend-only, opt-in Shield v1 service client."""
import ipaddress
import json
import os
import re
import time
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .archive import ScanError

DEFAULT_ORIGIN = "https://ubix-shield-api-h2b6.onrender.com"
PATH = "/api/v1/integrations/devguard/phishing/scan"
UNAVAILABLE = "Shield threat screening is unavailable. Try again later."
MAX_RESPONSE_BYTES = 65536


class Finding(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    module: Literal["Phishing signals"]
    severity: Literal["low", "medium", "high"]
    title: str = Field(min_length=1, max_length=256)
    evidence: str = Field(max_length=512)
    location: Literal[""]
    recommendation: str = Field(min_length=1, max_length=512)


class Reputation(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    status: Literal["skipped", "unconfigured", "unavailable", "no_match", "matched"]
    threat_types: list[Literal["SOCIAL_ENGINEERING"]] = Field(max_length=1)
    reason: Literal["consent_required", "ineligible_url", "budget_or_limiter_unavailable"] | None = None


class ThreatReport(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    contract_version: int
    engine: Literal["Shield phishing rules v1"]
    host: str = Field(min_length=1, max_length=253)
    origin: str = Field(min_length=1, max_length=512)
    findings: list[Finding] = Field(max_length=30)
    verdict: Literal["Known phishing listing", "Suspicious indicators",
                     "Limited warning signs", "No warning signs detected"]
    reputation: Reputation
    notes: list[str] = Field(min_length=1, max_length=5)


def enabled() -> bool:
    # An explicit true opts in. Unknown values fail instead of silently
    # switching engines or bypassing an intended migration.
    value = os.getenv("SHIELD_PHISHING_ENABLED", "false").strip().lower()
    if value not in {"true", "false"}:
        raise ScanError(UNAVAILABLE)
    return value == "true"


def configuration():
    key = os.getenv("SHIELD_DEVGUARD_SERVICE_KEY", "")
    origin = os.getenv("SHIELD_API_ORIGIN", DEFAULT_ORIGIN).rstrip("/")
    try:
        parts = urlsplit(origin)
        if (not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", key)
                or parts.scheme != "https" or not parts.hostname
                or parts.username is not None or parts.password is not None
                or parts.path or parts.query or parts.fragment
                or parts.port not in (None, 443)
                or not re.fullmatch(r"[A-Za-z0-9.-]+", parts.hostname)):
            raise ValueError
    except ValueError:
        raise ScanError(UNAVAILABLE) from None
    return origin, key


def prepare_payload(source, options):
    """Send only a normalized origin, or an explicitly consented redacted URL."""
    flags = options.get("flags", {})
    credentials = flags.get("credentials", False)
    consent = options.get("reputation", False)
    if type(credentials) is not bool or type(consent) is not bool:
        raise ScanError(UNAVAILABLE)
    try:
        parts = urlsplit(source)
        if (parts.scheme not in {"http", "https"} or not parts.hostname
                or parts.username is not None or parts.password is not None
                or parts.path not in ("", "/") or parts.query or parts.fragment):
            raise ValueError
        host = parts.hostname
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            pass
        authority = f"[{host}]" if ":" in host else host
        if parts.port not in (None, 443 if parts.scheme == "https" else 80):
            authority += f":{parts.port}"
        origin = f"{parts.scheme}://{authority}"
        url = origin
        if consent and not credentials:
            candidate = urlsplit(options.get("analysis_url", origin))
            # The queue's analysis URL must match the saved source authority.
            if (candidate.scheme, candidate.netloc) != (parts.scheme, parts.netloc):
                raise ValueError
            if candidate.username is not None or candidate.password is not None:
                raise ValueError
            url = urlunsplit((parts.scheme, authority, candidate.path, candidate.query, ""))
        if len(url) > 8192:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise ScanError(UNAVAILABLE) from None
    return {"url": url, "credentials_present": credentials, "reputation_consent": consent}, host, origin


def validate_reply(raw, host, origin, payload):
    data = ThreatReport.model_validate_json(raw)
    if (data.contract_version != 1 or data.host != host or data.origin != origin
            or len(data.notes) > 5 or any(len(note) > 1024 for note in data.notes)):
        raise ValueError
    matched = data.reputation.status == "matched"
    if (matched != (data.verdict == "Known phishing listing")
            or data.reputation.threat_types != (["SOCIAL_ENGINEERING"] if matched else [])):
        raise ValueError
    if ((not payload["reputation_consent"] or payload["credentials_present"])
            and data.reputation.status != "skipped"):
        raise ValueError
    if data.verdict == "No warning signs detected" and data.findings:
        raise ValueError
    if payload["credentials_present"] and not any(
        finding.severity == "high" and finding.title == "URL contains user information before the host"
        for finding in data.findings
    ):
        raise ValueError
    return data.model_dump(exclude_none=True)


def scan(source, options):
    origin, key = configuration()
    payload, host, expected_origin = prepare_payload(source, options)
    # Fixed server configuration, HTTPS, normal certificate verification,
    # no environment proxies, redirects, user session or retry.
    deadline = time.monotonic() + 12
    try:
        with httpx.Client(timeout=httpx.Timeout(8, connect=3), follow_redirects=False,
                          trust_env=False) as client:
            with client.stream("POST", origin + PATH,
                               headers={"X-UBIX-DevGuard-Key": key,
                                        "Accept": "application/json",
                                        "Accept-Encoding": "identity"},
                               json=payload) as response:
                if response.status_code != 200:
                    raise ValueError
                if response.headers.get("content-type", "").split(";")[0].lower() != "application/json":
                    raise ValueError
                if response.headers.get("content-encoding", "identity").lower() != "identity":
                    raise ValueError
                body = bytearray()
                for chunk in response.iter_raw():
                    if time.monotonic() > deadline or len(chunk) > MAX_RESPONSE_BYTES - len(body):
                        raise ValueError
                    body.extend(chunk)
            return validate_reply(bytes(body), host, expected_origin, payload)
    except (httpx.HTTPError, ValueError, ValidationError, TypeError, RecursionError):
        # Never echo provider content, URL, credentials, or transport details.
        raise ScanError(UNAVAILABLE) from None
