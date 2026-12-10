"""
Optional VirusTotal API v3 URL Lookup
-------------------------------------
If `VIRUSTOTAL_API_KEY` is configured in the environment (or `.env`), this
module checks URLs against VirusTotal and returns how many security engines
flagged each URL.

Design choices:
- Completely optional: if the API key is missing, the user is offline, or the
  API returns an error/rate limit, we return `None` gracefully so ScamShield
  continues working 100% offline.
- In-memory caching (`_CACHE`): VirusTotal's free tier allows ~4 requests per
  minute and 500 per day. Caching avoids duplicate lookups for repeated URLs.
"""

from __future__ import annotations

import base64
import os
from typing import Any

import requests
from dotenv import load_dotenv

# Load `.env` if present (safe no-op if missing)
load_dotenv()

VT_URL_ENDPOINT = "https://www.virustotal.com/api/v3/urls/{url_id}"
REQUEST_TIMEOUT_SECONDS = 8

# Simple module-level cache: url -> result dict (or None on error)
_CACHE: dict[str, dict[str, Any] | None] = {}


def _encode_url_id(url: str) -> str:
    """
    VirusTotal v3 identifies URLs using URL-safe base64 without trailing `=`
    padding.
    """
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def is_virustotal_configured() -> bool:
    """Return True if a non-empty VIRUSTOTAL_API_KEY is available."""
    return bool(os.getenv("VIRUSTOTAL_API_KEY", "").strip())


def lookup_url(url: str) -> dict[str, Any] | None:
    """
    Look up a URL report on VirusTotal API v3.

    Returns:
        {
            "url": str,
            "malicious": int,
            "suspicious": int,
            "harmless": int,
            "undetected": int,
            "total_engines": int,
        }
        or `None` if no API key is set, the URL isn't in VT yet, or any
        network/API error occurs.
    """
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return None

    normalized = url.strip()
    if not normalized:
        return None

    if normalized in _CACHE:
        return _CACHE[normalized]

    url_id = _encode_url_id(normalized)
    headers = {"x-apikey": api_key}

    try:
        resp = requests.get(
            VT_URL_ENDPOINT.format(url_id=url_id),
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        if resp.status_code != 200:
            # Do not cache transient errors (e.g. 429 rate limit) indefinitely;
            # returning None keeps the UI responsive and offline-safe.
            return None

        data = resp.json()
        stats = (
            data.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        total_engines = malicious + suspicious + harmless + undetected

        result = {
            "url": normalized,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total_engines": total_engines,
        }
        _CACHE[normalized] = result
        return result
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return None
