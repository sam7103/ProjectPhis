"""Beginner-friendly, rule-based URL checks.

This module does not open or download a URL. It only examines its text.
"""

import ipaddress
import re
from typing import Dict, List
from urllib.parse import urlsplit

try:
    # Supports running modules as "python -m app.rules".
    from . import config
except ImportError:
    # Supports running this file directly or in simple scripts.
    import config


def analyze_url(url: str) -> Dict[str, object]:
    """Analyze a URL and return triggered signals, reasons, and a rule score."""
    signals: Dict[str, bool] = {}
    reasons: List[str] = []
    details: Dict[str, object] = {}

    try:
        parsed = urlsplit(url if re.match(r"^https?://", url, re.I) else "http://" + url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
    except (TypeError, ValueError) as exc:
        return {
            "valid": False,
            "signals": {},
            "reasons": [f"Could not parse URL: {exc}"],
            "details": {},
            "score": 0,
        }

    if not hostname:
        return {
            "valid": False,
            "signals": {},
            "reasons": ["No domain name was found in the URL."],
            "details": {},
            "score": 0,
        }

    details["scheme"] = parsed.scheme.lower()
    details["hostname"] = hostname
    details["url_length"] = len(url)

    # HTTP does not provide encryption for the connection.
    signals["http_not_https"] = parsed.scheme.lower() == "http"
    if signals["http_not_https"]:
        reasons.append("The URL uses HTTP instead of HTTPS.")

    # An IP address in the domain position is uncommon and can be suspicious.
    try:
        ipaddress.ip_address(hostname)
        ip_domain = True
    except ValueError:
        ip_domain = False
    signals["ip_address_domain"] = ip_domain
    if ip_domain:
        reasons.append("An IP address is used instead of a domain name.")

    # @ can make browser address bars misleading.
    signals["at_symbol"] = "@" in url
    if signals["at_symbol"]:
        reasons.append("The URL contains an '@' symbol.")

    signals["very_long_url"] = len(url) > config.VERY_LONG_URL_LENGTH
    if signals["very_long_url"]:
        reasons.append(
            f"The URL is over {config.VERY_LONG_URL_LENGTH} characters long."
        )

    # For example: a.b.c.example.com has 3 subdomain labels (a, b, c).
    labels = hostname.split(".")
    subdomain_count = max(0, len(labels) - 2)
    details["subdomain_count"] = subdomain_count
    signals["too_many_subdomains"] = subdomain_count > config.MAX_SUBDOMAINS
    if signals["too_many_subdomains"]:
        reasons.append("The URL has too many subdomains.")

    text_to_check = (hostname + " " + parsed.path + " " + parsed.query).lower()
    matched_keywords = [
        word for word in config.SUSPICIOUS_KEYWORDS if word.lower() in text_to_check
    ]
    details["matched_keywords"] = matched_keywords
    signals["suspicious_keyword"] = bool(matched_keywords)
    if matched_keywords:
        reasons.append(
            "Suspicious keyword(s) found: " + ", ".join(sorted(set(matched_keywords))) + "."
        )

    matched_tld = next(
        (tld for tld in config.SUSPICIOUS_TLDS if hostname.endswith(tld)),
        None,
    )
    details["tld"] = matched_tld
    signals["suspicious_tld"] = matched_tld is not None
    if matched_tld:
        reasons.append(f"The domain uses a suspicious TLD ({matched_tld}).")

    signals["url_shortener"] = any(
        hostname == shortener or hostname.endswith("." + shortener)
        for shortener in config.URL_SHORTENERS
    )
    if signals["url_shortener"]:
        reasons.append("The domain is a known URL shortener.")

    score = sum(
        config.RULE_WEIGHTS.get(name, 0)
        for name, triggered in signals.items()
        if triggered
    )

    return {
        "valid": True,
        "signals": signals,
        "reasons": reasons,
        "details": details,
        "score": score,
    }


if __name__ == "__main__":
    # A small self-test: no link is opened or contacted.
    test_url = "http://login.example.xyz:8080/account/verify"
    print(analyze_url(test_url))
