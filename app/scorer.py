"""Combine rule, API, domain, and brand signals into a 0-100 score."""

from typing import Dict, Iterable
from urllib.parse import urlsplit

try:
    from . import config
except ImportError:
    import config


def get_domain(url: str) -> str:
    try:
        parsed = urlsplit(url if "://" in url else "http://" + url)
        return (parsed.hostname or "").lower().rstrip(".")
    except (TypeError, ValueError):
        return ""


def is_official_domain(domain: str, official_domains: Iterable[str]) -> bool:
    return any(domain == official or domain.endswith("." + official) for official in official_domains)


def brand_impersonation(url: str) -> Dict[str, object]:
    """Detect known brand text in a domain that is not an official domain."""
    domain = get_domain(url)
    matched = []
    for brand, official_domains in config.OFFICIAL_BRAND_DOMAINS.items():
        if brand in domain and not is_official_domain(domain, official_domains):
            matched.append(brand)
    return {"detected": bool(matched), "brands": matched}


def score_url(
    rule_result: Dict[str, object],
    api_result: Dict[str, object],
    domain_result: Dict[str, object],
    url: str,
) -> Dict[str, object]:
    """Calculate a bounded score and its user-facing label."""
    score = int(rule_result.get("score", 0))
    reasons = list(rule_result.get("reasons", []))

    if api_result.get("status") == "threat_found":
        score += config.RULE_WEIGHTS["google_safe_browsing_threat"]
        reasons.append("Google Safe Browsing found a threat match.")

    age = domain_result.get("age", {})
    if age.get("available") and isinstance(age.get("days"), int):
        if age["days"] < config.RECENT_DOMAIN_DAYS:
            score += config.RULE_WEIGHTS["domain_recent"]
            reasons.append("The domain is relatively recently registered.")

    ssl_result = domain_result.get("ssl", {})
    if (
        ssl_result.get("checked")
        and not ssl_result.get("valid")
        and not ssl_result.get("indeterminate")
    ):
        score += config.RULE_WEIGHTS["invalid_or_missing_ssl"]
        reasons.append("The domain has no usable/retrieved SSL certificate.")

    brand = brand_impersonation(url)
    if brand["detected"]:
        score += config.RULE_WEIGHTS["brand_impersonation"]
        reasons.append(
            "The domain mentions known brand name(s) but is not on an official domain: "
            + ", ".join(brand["brands"])
            + "."
        )

    score = max(0, min(100, score))
    if score <= config.THRESHOLDS["safe_max"]:
        label = "Safe"
    elif score <= config.THRESHOLDS["suspicious_max"]:
        label = "Suspicious"
    else:
        label = "Dangerous"

    return {"score": score, "label": label, "reasons": reasons, "brand": brand}
