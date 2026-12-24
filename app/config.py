"""Configuration for URL checks.

Keep tunable values in this file instead of scattering them through the program.
Weights are used later by the combined scoring engine.
"""

RULE_WEIGHTS = {
    "http_not_https": 35,
    "ip_address_domain": 25,
    "at_symbol": 20,
    "very_long_url": 10,
    "too_many_subdomains": 15,
    "suspicious_keyword": 15,
    "suspicious_tld": 15,
    "url_shortener": 10,
    "google_safe_browsing_threat": 50,
    "domain_recent": 15,
    "invalid_or_missing_ssl": 10,
    "brand_impersonation": 30,
}

THRESHOLDS = {
    "safe_max": 30,
    "suspicious_max": 70,
}

# These checks are intentionally simple. They are warning signs, not proof.
SUSPICIOUS_KEYWORDS = (
    "login",
    "verify",
    "update",
    "secure",
    "bkash",
    "nagad",
    "bank",
    "otp",
)

SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".zip")

URL_SHORTENERS = (
    "bit.ly",
    "tinyurl.com",
)

# URLs longer than this many characters are considered unusually long.
VERY_LONG_URL_LENGTH = 150

# More than this many subdomain labels is considered suspicious.
MAX_SUBDOMAINS = 3

# Domain age younger than this number of days is treated as suspicious.
RECENT_DOMAIN_DAYS = 180

# Add official domains for brands expected to be checked.
OFFICIAL_BRAND_DOMAINS = {
    "bkash": ("bkash.com",),
    "nagad": ("nagad.com.bd",),
    "facebook": ("facebook.com", "fb.com"),
    "google": ("google.com",),
    "bank": (),
}
