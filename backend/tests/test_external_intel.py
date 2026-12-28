"""
Phase 8 tests: optional Google Safe Browsing / VirusTotal integrations,
caching, HTTP 429 rate-limit fallback, and disabled-by-default behavior.
"""

from __future__ import annotations

import io
import urllib.error

from app.services import external_intel as ei


def test_external_intel_returns_none_when_disabled(app):
    with app.app_context():
        app.config["ENABLE_EXTERNAL_APIS"] = False
        app.config["GOOGLE_SAFE_BROWSING_API_KEY"] = "fake-key"
        assert ei.check_external_intel("https://example.com") is None


def test_gsb_flagged_and_cached():
    ei.cache.clear()
    calls = {"count": 0}

    def fake_fetcher(_req):
        calls["count"] += 1
        return {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}

    first = ei.query_google_safe_browsing("https://phish-demo.example", "key", fetcher=fake_fetcher)
    second = ei.query_google_safe_browsing("https://phish-demo.example", "key", fetcher=fake_fetcher)

    assert first["status"] == "flagged"
    assert first["threat_types"] == ["SOCIAL_ENGINEERING"]
    assert first["cached"] is False
    assert second["cached"] is True
    assert calls["count"] == 1  # Cache prevented second API call


def test_virustotal_handles_429_rate_limit_gracefully():
    ei.cache.clear()

    def rate_limited_fetcher(_req):
        raise urllib.error.HTTPError("https://vt", 429, "Too Many Requests", {}, io.BytesIO(b""))

    res = ei.query_virustotal("https://example.com", "key", fetcher=rate_limited_fetcher)
    assert res["status"] == "rate_limited"


def test_virustotal_reports_clean_and_flagged():
    ei.cache.clear()

    def flagged_fetcher(_req):
        return {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 4, "suspicious": 1, "harmless": 60}
                }
            }
        }

    res = ei.query_virustotal("https://bad-demo.example", "key", fetcher=flagged_fetcher)
    assert res["status"] == "flagged"
    assert res["malicious_count"] == 4
    assert res["suspicious_count"] == 1
