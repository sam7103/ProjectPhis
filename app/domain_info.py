"""Optional WHOIS and SSL certificate checks."""

import socket
import ssl
from datetime import datetime, timezone
from typing import Dict
from urllib.parse import urlsplit

try:
    import whois
except ImportError:
    whois = None


def get_domain(url: str) -> str:
    """Get a lowercase domain name from a URL."""
    try:
        parsed = urlsplit(url if "://" in url else "http://" + url)
        return (parsed.hostname or "").lower().rstrip(".")
    except (TypeError, ValueError):
        return ""


def get_domain_age_days(domain: str) -> Dict[str, object]:
    """Look up WHOIS creation date; errors are reported instead of raised."""
    if not domain:
        return {"available": False, "days": None, "message": "No domain name."}
    if whois is None:
        return {"available": False, "days": None, "message": "python-whois is not installed."}

    try:
        record = whois.whois(domain)
        created = record.creation_date
        if isinstance(created, list):
            created = next((item for item in created if item), None)
        if not created:
            return {"available": False, "days": None, "message": "WHOIS creation date is unavailable."}
        if getattr(created, "tzinfo", None) is not None:
            created = created.astimezone(timezone.utc).replace(tzinfo=None)
        days = max(0, (datetime.utcnow() - created).days)
        return {"available": True, "days": days, "message": f"Domain age is {days} days."}
    except Exception as exc:
        return {"available": False, "days": None, "message": f"WHOIS lookup failed: {exc}"}


def check_ssl(domain: str, timeout: float = 5) -> Dict[str, object]:
    """Check whether a valid TLS certificate can be retrieved."""
    if not domain:
        return {"valid": False, "message": "No domain name."}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain):
                pass
        return {"valid": True, "message": "A valid SSL certificate was retrieved."}
    except ssl.SSLCertVerificationError as exc:
        # A local trust-store/proxy problem does not prove the site's certificate
        # is unusable, so report this as indeterminate rather than invalid.
        return {
            "valid": False,
            "indeterminate": True,
            "message": f"SSL trust could not be verified locally: {exc}",
        }
    except (socket.timeout, socket.gaierror, ssl.SSLError, OSError) as exc:
        return {"valid": False, "message": f"SSL check failed: {exc}"}
