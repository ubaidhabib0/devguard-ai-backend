"""Disabled-by-default server-side Shield v1 phishing service adapter.

Call only after authenticated user authorization and specific consent. This
adapter accepts canonical origins, never private URL paths or query values.
It does not replace the existing DevGuard queue or detector by itself.
"""
import ipaddress
import os
import re
import time
from typing import Literal
from urllib.parse import urlsplit

import httpx
import idna
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .archive import ScanError

ENDPOINT = "https://ubix-shield-api-h2b6.onrender.com/api/v1/service/phishing/scan"
MAX_RESPONSE_BYTES = 65536


class ShieldAssessmentError(ScanError):
    """Only fixed, user-safe messages; never include responses, URLs or keys."""

    def __init__(self, code: str):
        self.code = code
        messages = {
            "disabled": "Shield integration is disabled.",
            "configuration": "Shield integration is not configured correctly.",
            "consent": "Explicit consent for the Shield assessment is required.",
            "ineligible": "This URL is not eligible for a Shield origin assessment.",
            "rejected": "Shield rejected the assessment.",
            "rate_limited": "Shield is temporarily rate limited. Try again later.",
            "unavailable": "Shield is temporarily unavailable. No Shield assessment was completed.",
            "invalid_response": "Shield returned an invalid assessment. No Shield assessment was completed.",
        }
        super().__init__(messages[code])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Finding(StrictModel):
    module: Literal["Phishing signals"]
    severity: Literal["high", "medium", "low"]
    title: str = Field(min_length=1, max_length=300)
    evidence: str = Field(min_length=1, max_length=512)
    location: Literal[""]
    recommendation: str = Field(min_length=1, max_length=500)


class Reputation(StrictModel):
    status: Literal["matched", "no_match", "unavailable", "unconfigured", "skipped"]
    threat_types: list[Literal["SOCIAL_ENGINEERING"]] = Field(max_length=1)
    reason: Literal["consent_required", "ineligible_url", "budget_or_limiter_unavailable"] | None = None


class ShieldReport(StrictModel):
    engine: Literal["Shield phishing rules v1"]
    host: str = Field(min_length=1, max_length=253)
    origin: str = Field(min_length=1, max_length=300)
    findings: list[Finding] = Field(max_length=30)
    verdict: Literal["Known phishing listing", "Suspicious indicators",
                     "Limited warning signs", "No warning signs detected"]
    reputation: Reputation
    notes: list[str] = Field(min_length=1, max_length=5)


def eligible_origin(origin: str, source_had_credentials: bool) -> tuple[str, str]:
    # Never suppress a legacy credential-in-URL warning by passing a sanitized
    # origin. Such inputs stay with the existing local detector until parity.
    if source_had_credentials is not False or not isinstance(origin, str):
        raise ShieldAssessmentError("ineligible")
    if len(origin) > 300 or "?" in origin or "#" in origin or "@" in origin or any(ch.isspace() or ord(ch) < 33 or ord(ch) == 127 or ch == "\\" for ch in origin):
        raise ShieldAssessmentError("ineligible")
    try:
        parts = urlsplit(origin)
        if parts.path not in ("", "/") or parts.scheme not in ("http", "https"):
            raise ValueError
        host = parts.hostname
        port = parts.port
        if not host or "%" in host:
            raise ValueError
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None:
            if (not address.is_global or address.is_multicast or address.is_reserved
                    or getattr(address, "ipv4_mapped", None)
                    or getattr(address, "sixtofour", None) or getattr(address, "teredo", None)
                    or (address.version == 6 and (address in ipaddress.ip_network("64:ff9b::/96")
                                                   or address in ipaddress.ip_network("64:ff9b:1::/48")))):
                raise ValueError
            host = str(address)
        else:
            host = idna.encode(host, uts46=True, std3_rules=True).decode("ascii").lower()
            if ("." not in host or host.endswith(".") or not re.search(r"[a-z]", host.rsplit(".", 1)[-1])
                    or host.rsplit(".", 1)[-1] in {"localhost", "local", "internal", "home", "lan", "onion"}):
                raise ValueError
        authority = f"[{host}]" if address is not None and address.version == 6 else host
        if port not in (None, 443 if parts.scheme == "https" else 80):
            authority += f":{port}"
        canonical = f"{parts.scheme}://{authority}"
        if origin not in (canonical, canonical + "/"):
            raise ValueError
        return canonical, host
    except (ValueError, UnicodeError):
        raise ShieldAssessmentError("ineligible") from None


def _validate_report(body: bytes, origin: str, host: str, reputation_consent: bool) -> dict:
    try:
        report = ShieldReport.model_validate_json(body)
        reputation = report.reputation
        matched = reputation.status == "matched"
        if report.origin != origin or report.host != host:
            raise ValueError
        if reputation.threat_types != (["SOCIAL_ENGINEERING"] if matched else []):
            raise ValueError
        if not reputation_consent and (reputation.status != "skipped" or reputation.reason != "consent_required"):
            raise ValueError
        if reputation_consent and reputation.reason == "consent_required":
            raise ValueError
        if matched:
            if not any(f.severity == "high" for f in report.findings):
                raise ValueError
            expected = "Known phishing listing"
        elif any(f.severity in {"medium", "high"} for f in report.findings) or len(report.findings) >= 2:
            expected = "Suspicious indicators"
        elif report.findings:
            expected = "Limited warning signs"
        else:
            expected = "No warning signs detected"
        if report.verdict != expected or any(len(note) > 1000 for note in report.notes):
            raise ValueError
        return report.model_dump(exclude_none=True)
    except (ValidationError, ValueError, RecursionError):
        raise ShieldAssessmentError("invalid_response") from None


def service_ready() -> bool:
    """Report configuration presence only, not live reachability or health."""
    return (os.getenv("DEVGUARD_SHIELD_ENABLED") == "true"
            and bool(re.fullmatch(r"ubix_dg1_[A-Za-z0-9_-]{43}",
                                  os.getenv("DEVGUARD_SHIELD_SERVICE_TOKEN", ""))))


def scan_origin(origin: str, *, assessment_consent: bool, source_had_credentials: bool,
                reputation_consent: bool = False, _transport: httpx.BaseTransport | None = None) -> dict:
    """Send a consented origin to the fixed service, with no automatic retry.

    Caller must authenticate the user and verify ownership/authorization before
    calling. User IDs and account sessions must never be passed here. Reputation
    is an independent opt-in for the origin only, not the original full URL.
    Errors are explicit; there is no synthesized clean report or silent fallback.
    The internal transport injection exists solely for deterministic tests.
    """
    if os.getenv("DEVGUARD_SHIELD_ENABLED") != "true":
        raise ShieldAssessmentError("disabled")
    if assessment_consent is not True or type(reputation_consent) is not bool:
        raise ShieldAssessmentError("consent")
    canonical, host = eligible_origin(origin, source_had_credentials)
    token = os.getenv("DEVGUARD_SHIELD_SERVICE_TOKEN", "")
    if not re.fullmatch(r"ubix_dg1_[A-Za-z0-9_-]{43}", token):
        raise ShieldAssessmentError("configuration")
    try:
        deadline = time.monotonic() + 10
        with httpx.Client(timeout=httpx.Timeout(8, connect=3), trust_env=False,
                          follow_redirects=False, transport=_transport) as client:
            with client.stream(
                "POST", ENDPOINT,
                headers={"Authorization": "Bearer " + token, "Accept": "application/json",
                         "Accept-Encoding": "identity"},
                json={"url": canonical, "assessment_consent": True,
                      "reputation_consent": reputation_consent},
            ) as response:
                if response.status_code != 200:
                    code = {401: "configuration", 403: "consent", 422: "rejected",
                            429: "rate_limited"}.get(response.status_code, "unavailable")
                    raise ShieldAssessmentError(code)
                if (response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                        != "application/json" or response.headers.get("content-encoding", "identity").lower() != "identity"):
                    raise ShieldAssessmentError("invalid_response")
                length = response.headers.get("content-length", "")
                if length.isdecimal() and int(length) > MAX_RESPONSE_BYTES:
                    raise ShieldAssessmentError("invalid_response")
                body = bytearray()
                for chunk in response.iter_bytes(chunk_size=4096):
                    if len(chunk) > MAX_RESPONSE_BYTES - len(body):
                        raise ShieldAssessmentError("invalid_response")
                    if time.monotonic() > deadline:
                        raise ShieldAssessmentError("unavailable")
                    body.extend(chunk)
                if time.monotonic() > deadline:
                    raise ShieldAssessmentError("unavailable")
        return _validate_report(bytes(body), canonical, host, reputation_consent)
    except httpx.HTTPError:
        raise ShieldAssessmentError("unavailable") from None
