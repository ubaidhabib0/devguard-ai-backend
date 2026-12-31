"""Read-only Safepay catalog check for an isolated operator process."""
import json

from fastapi import HTTPException

from . import safepay


def check_plans():
    if safepay.SAFEPAY_LIVE_ENABLED:
        return {"error": "live_checkout_must_be_off"}
    if not safepay.configured():
        return {"error": "missing_provider_or_credentials"}
    ids = [safepay.SAFEPAY_PLANS.get(term) for term in safepay.PLANS]
    if not all(ids) or len(set(ids)) != len(ids):
        return {"error": "two_distinct_plans_required"}
    results = {}
    for term in safepay.PLANS:
        try:
            safepay.validate_plan(term)
        except HTTPException as exc:
            results[term] = "provider_unavailable" if exc.status_code == 502 else "invalid_plan"
        else:
            results[term] = "verified"
    return {"environment": safepay.SAFEPAY_ENV, "plans": results,
            "catalog_verified": all(value == "verified" for value in results.values())}


def main():
    report = check_plans()
    print(json.dumps(report, sort_keys=True))
    return 0 if report.get("catalog_verified") else 1


if __name__ == "__main__":
    raise SystemExit(main())
