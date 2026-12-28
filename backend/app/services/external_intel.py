"""
Optional External Threat-Intelligence Integrations (Phase 8).

Supported providers (OFF by default — ENABLE_EXTERNAL_APIS=false):
1. Google Safe Browsing API v4 (threatMatches:find)
   - Terms: Free for NON-COMMERCIAL use only (commercial use requires Web Risk API).
   - Quota: Default project quota tracked in Google Developer Console.
2. VirusTotal API v3 (GET /api/v3/urls/{url_id})
   - Terms: Public API is NON-COMMERCIAL only.
   - Rate limits: 4 requests/minute, 500 requests/day (HTTP 429 when exceeded).

Privacy & safety choices:
- Uses Python stdlib urllib.request (no extra dependency needed).
- Never fetches or connects to the submitted URL itself — only queries the API.
- Never sends Wi-Fi credentials or EMVCo/LANKAQR payment payloads externally.
- Caches results in memory with a TTL to conserve quota and handle 429 smoothly.
- Core QRShield functionality remains 100% intact if APIs are off, missing keys,
  timed out, or rate-limited.
"""

from __future__ import annotations

import base64
import json
import threading
import time
import urllib.error
import urllib.request
from typing import Callable

from flask import current_app

DEFAULT_CACHE_TTL_SECONDS = 3600  # 1 hour
REQUEST_TIMEOUT_SECONDS = 5

GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
VT_URL_ENDPOINT = "https://www.virustotal.com/api/v3/urls/"


class _TTLCache:
    """Thread-safe in-memory TTL cache for external API responses."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._store: dict[tuple[str, str], tuple[float, dict]] = {}

    def get(self, provider: str, url: str) -> dict | None:
        key = (provider, url.strip().lower())
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if not entry:
                return None
            expires_at, payload = entry
            if now >= expires_at:
                del self._store[key]
                return None
            cached = dict(payload)
            cached["cached"] = True
            return cached

    def set(self, provider: str, url: str, payload: dict, ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS) -> None:
        key = (provider, url.strip().lower())
        with self._lock:
            self._store[key] = (time.monotonic() + ttl_seconds, dict(payload))

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


cache = _TTLCache()


def _vt_url_id(url: str) -> str:
    """VirusTotal v3 expects URL-safe base64 without trailing '=' padding."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _http_json(req: urllib.request.Request, timeout: int = REQUEST_TIMEOUT_SECONDS) -> dict:
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def query_google_safe_browsing(url: str, api_key: str, fetcher: Callable = _http_json) -> dict:
    """Check one URL against Google Safe Browsing API v4 threat lists."""
    cached = cache.get("google_safe_browsing", url)
    if cached is not None:
        return cached

    body = json.dumps({
        "client": {"clientId": "qrshield-university-project", "clientVersion": "1.0.0"},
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
    }).encode("utf-8")

    req = urllib.request.Request(
        f"{GSB_ENDPOINT}?key={api_key}",
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )

    try:
        data = fetcher(req)
        matches = data.get("matches") or []
        threat_types = sorted({m.get("threatType", "UNKNOWN") for m in matches})
        result = {
            "provider": "Google Safe Browsing",
            "status": "flagged" if matches else "clean",
            "threat_types": threat_types,
            "cached": False,
        }
        cache.set("google_safe_browsing", url, result)
        return result
    except urllib.error.HTTPError as err:
        if err.code == 429:
            return {"provider": "Google Safe Browsing", "status": "rate_limited", "cached": False}
        return {"provider": "Google Safe Browsing", "status": "unavailable", "http_status": err.code, "cached": False}
    except Exception:
        return {"provider": "Google Safe Browsing", "status": "unavailable", "cached": False}


def query_virustotal(url: str, api_key: str, fetcher: Callable = _http_json) -> dict:
    """Look up an existing URL report on VirusTotal API v3 (conserves 4 req/min quota)."""
    cached = cache.get("virustotal", url)
    if cached is not None:
        return cached

    req = urllib.request.Request(
        f"{VT_URL_ENDPOINT}{_vt_url_id(url)}",
        headers={"x-apikey": api_key, "Accept": "application/json"},
        method="GET",
    )

    try:
        data = fetcher(req)
        stats = (data.get("data") or {}).get("attributes", {}).get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        result = {
            "provider": "VirusTotal",
            "status": "flagged" if (malicious > 0 or suspicious > 0) else "clean",
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "harmless_count": int(stats.get("harmless", 0)),
            "cached": False,
        }
        cache.set("virustotal", url, result)
        return result
    except urllib.error.HTTPError as err:
        if err.code == 429:
            return {"provider": "VirusTotal", "status": "rate_limited", "cached": False}
        if err.code == 404:
            result = {"provider": "VirusTotal", "status": "not_indexed", "cached": False}
            cache.set("virustotal", url, result, ttl_seconds=600)
            return result
        return {"provider": "VirusTotal", "status": "unavailable", "http_status": err.code, "cached": False}
    except Exception:
        return {"provider": "VirusTotal", "status": "unavailable", "cached": False}


def check_external_intel(url: str | None) -> dict | None:
    """
    Run configured external checks ONLY when ENABLE_EXTERNAL_APIS is True.
    Returns None when disabled or when no URL is present.
    """
    if not url or not current_app.config.get("ENABLE_EXTERNAL_APIS", False):
        return None

    gsb_key = (current_app.config.get("GOOGLE_SAFE_BROWSING_API_KEY") or "").strip()
    vt_key = (current_app.config.get("VIRUSTOTAL_API_KEY") or "").strip()
    if not gsb_key and not vt_key:
        return None

    providers: list[dict] = []
    if gsb_key:
        providers.append(query_google_safe_browsing(url, gsb_key))
    if vt_key:
        providers.append(query_virustotal(url, vt_key))

    return {
        "enabled": True,
        "providers": providers,
    }
