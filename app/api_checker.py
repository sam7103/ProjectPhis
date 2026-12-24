"""Google Safe Browsing API integration.

This module sends the URL text to Google's Threat Lists lookup API.
It does not open or download the URL.
"""

import os
from typing import Dict, List

import requests
from dotenv import load_dotenv


API_URL = (
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
)
DEFAULT_TIMEOUT_SECONDS = 10


def check_url(
    url: str,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> Dict[str, object]:
    """Check one URL with Google Safe Browsing.

    The returned dictionary always includes "status" and "message" so callers
    can handle API problems without separate exception handling.
    """
    load_dotenv()
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()

    if not api_key:
        return {
            "status": "missing_key",
            "message": (
                "Google Safe Browsing API key is missing. Add "
                "GOOGLE_SAFE_BROWSING_API_KEY to the .env file."
            ),
            "matches": [],
        }

    if not url or not url.strip():
        return {
            "status": "invalid_input",
            "message": "A URL is required for the API check.",
            "matches": [],
        }

    payload = {
        "client": {
            "clientId": "beginner-phishing-link-detector",
            "clientVersion": "1.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        response = requests.post(
            API_URL,
            params={"key": api_key},
            json=payload,
            timeout=timeout_seconds,
        )
        response.raise_for_status()
        data = response.json()
    except requests.exceptions.Timeout:
        return {
            "status": "timeout",
            "message": "The Google Safe Browsing request timed out. Please try again.",
            "matches": [],
        }
    except requests.exceptions.HTTPError as exc:
        return {
            "status": "api_error",
            "message": f"The Google Safe Browsing API returned an HTTP error: {exc}",
            "matches": [],
        }
    except requests.exceptions.RequestException as exc:
        return {
            "status": "api_error",
            "message": f"Could not contact Google Safe Browsing: {exc}",
            "matches": [],
        }
    except ValueError:
        return {
            "status": "api_error",
            "message": "Google Safe Browsing returned invalid JSON.",
            "matches": [],
        }

    matches: List[Dict[str, object]] = data.get("matches", [])
    if matches:
        return {
            "status": "threat_found",
            "message": "Google Safe Browsing found a threat match.",
            "matches": matches,
        }

    return {
        "status": "no_match",
        "message": "Google Safe Browsing did not find a listed threat.",
        "matches": [],
    }
