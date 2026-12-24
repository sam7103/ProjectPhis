"""Extract web links from plain text."""

import re
from typing import List
from urllib.parse import urlsplit


# Matches http(s) URLs and common bare domains (for example example.com).
LINK_PATTERN = re.compile(
    r"(?:https?://[^\s<>'\"]+|"
    r"\b(?:www\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?"
    r"\.[a-z]{2,}(?:/[^\s<>'\"]*)?\b)",
    re.IGNORECASE,
)

TRAILING_PUNCTUATION = ".,!?;:)]}"


def clean_link(link: str) -> str:
    """Remove surrounding punctuation and ensure a bare domain has a scheme."""
    link = link.strip().rstrip(TRAILING_PUNCTUATION)
    if not re.match(r"^https?://", link, re.IGNORECASE):
        # Users normally paste a domain without a scheme. Assume HTTPS rather
        # than labeling it unsafe solely because we guessed HTTP.
        link = "https://" + link
    return link


def extract_links(text: str) -> List[str]:
    """Return unique links found in text.

    Bare domains are made into http:// links for consistent later processing.
    """
    if not text or not text.strip():
        return []

    links = []
    seen = set()
    for match in LINK_PATTERN.findall(text):
        link = clean_link(match)

        # urlsplit is a lightweight way to reject malformed results.
        try:
            parsed = urlsplit(link)
            if not parsed.hostname:
                continue
        except ValueError:
            continue

        key = link.lower()
        if key not in seen:
            seen.add(key)
            links.append(link)

    return links
