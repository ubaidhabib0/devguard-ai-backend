import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import quote

import httpx
from packaging.version import InvalidVersion, Version

MAX_METADATA_PACKAGES = 16
NPM_NAME = re.compile(r"^(?:@[a-z0-9_-][a-z0-9._-]*/)?[a-z0-9_-][a-z0-9._-]{0,213}$")
PYPI_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,130}$", re.I)


def fetch_metadata(package):
    ecosystem, name = package
    if ecosystem == "npm":
        endpoint = f"https://registry.npmjs.org/{quote(name, safe='')}/latest"
    else:
        endpoint = f"https://pypi.org/pypi/{quote(name, safe='')}/json"
    deadline = time.monotonic() + 10
    try:
        with httpx.stream("GET", endpoint, timeout=6, follow_redirects=False) as response:
            response.raise_for_status()
            raw = bytearray()
            for chunk in response.iter_bytes():
                if time.monotonic() > deadline:
                    return package, {"status": "unavailable"}
                if len(raw) + len(chunk) > 2 * 1024 * 1024:
                    return package, {"status": "response_too_large"}
                raw.extend(chunk)
        data = json.loads(raw)
        if ecosystem == "PyPI":
            data = data["info"]
        version = data.get("version")
        license_value = data.get("license_expression") or data.get("license")
        if isinstance(license_value, dict):
            license_value = license_value.get("type")
        if not isinstance(version, str) or len(version) > 70:
            return package, {"status": "unavailable"}
        return package, {"status": "checked", "latest": version, "latest_license": license_value[:120] if isinstance(license_value, str) else None}
    except (httpx.HTTPError, KeyError, ValueError, AttributeError, RecursionError):
        return package, {"status": "unavailable"}


def compare_version(ecosystem, exact, installed, latest):
    if not exact:
        return "range"
    if ecosystem == "npm" and not all(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value) for value in (installed, latest)):
        return "uncompared"
    try:
        current, newest = Version(installed), Version(latest)
    except InvalidVersion:
        return "uncompared"
    if current < newest:
        return "outdated"
    return "current" if current == newest else "ahead"


def dependency_metadata(dependencies):
    eligible = set()
    for item in dependencies:
        ecosystem, name = item["ecosystem"], item["name"]
        if (ecosystem == "npm" and NPM_NAME.fullmatch(name)) or (ecosystem == "PyPI" and PYPI_NAME.fullmatch(name)):
            eligible.add((ecosystem, name))
    selected = sorted(eligible)[:MAX_METADATA_PACKAGES]
    if not selected:
        return {"checked": 0, "eligible": 0}
    with ThreadPoolExecutor(max_workers=8) as pool:
        metadata = dict(pool.map(fetch_metadata, selected))
    for item in dependencies:
        info = metadata.get((item["ecosystem"], item["name"]))
        if info:
            item["registry"] = dict(info)
            if info["status"] == "checked":
                item["registry"]["comparison"] = compare_version(item["ecosystem"], item["exact"], item["version"], info["latest"])
    return {
        "checked": sum(info["status"] == "checked" for info in metadata.values()),
        "eligible": len(eligible),
        "queried_at": datetime.now(timezone.utc).isoformat(),
    }
