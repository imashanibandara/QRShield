"""
Phase 4 unit tests: static rule engine, thresholds, and verified_threats toggle.
"""

from __future__ import annotations

from app.rules.engine import analyze_content
from app.rules.thresholds import RISK_HIGH_MIN, RISK_MEDIUM_MIN, score_to_risk_level
from app.services.content_parser import crc16_ccitt_false, parse_qr_content


def _rule_ids(result) -> set[str]:
    return {r["rule_id"] for r in result.triggered_rules}


def _tlv(tag: str, value: str) -> str:
    return f"{tag}{len(value):02d}{value}"


def test_threshold_mapping_matches_config():
    assert score_to_risk_level(0) == "Low"
    assert score_to_risk_level(RISK_MEDIUM_MIN - 1) == "Low"
    assert score_to_risk_level(RISK_MEDIUM_MIN) == "Medium"
    assert score_to_risk_level(RISK_HIGH_MIN - 1) == "Medium"
    assert score_to_risk_level(RISK_HIGH_MIN) == "High"


def test_clean_university_https_url_scores_low():
    parsed = parse_qr_content("https://library.example.ac.lk/catalog")
    result = analyze_content(parsed, check_verified_threats=False)
    assert result.risk_level == "Low"
    assert result.risk_score < RISK_MEDIUM_MIN
    assert result.recommendations


def test_ip_host_http_and_keywords_score_high():
    parsed = parse_qr_content("http://192.168.1.25:8080/login/verify/account")
    result = analyze_content(parsed, check_verified_threats=False)
    ids = _rule_ids(result)
    assert {"URL-02", "URL-06", "URL-08", "URL-10"}.issubset(ids)
    assert result.risk_level == "High"


def test_punycode_at_symbol_and_many_subdomains():
    parsed = parse_qr_content("https://trusted.bank.example@a.b.c.d.xn--p1ai/login")
    result = analyze_content(parsed, check_verified_threats=False)
    ids = _rule_ids(result)
    assert "URL-03" in ids
    assert "URL-04" in ids
    assert "URL-05" in ids
    assert result.risk_level == "High"


def test_url_shortener_detected():
    parsed = parse_qr_content("https://bit.ly/3xyzAbc")
    result = analyze_content(parsed, check_verified_threats=False)
    assert "URL-07" in _rule_ids(result)


def test_long_url_and_brand_lookalike_detected():
    long_path = "a" * 170
    parsed = parse_qr_content(f"https://paypa1-security.example/{long_path}")
    result = analyze_content(parsed, check_verified_threats=False)
    ids = _rule_ids(result)
    assert "URL-09" in ids
    assert "URL-11" in ids


def test_dangerous_javascript_scheme_scores_high():
    parsed = parse_qr_content("javascript:alert(document.cookie)")
    result = analyze_content(parsed, check_verified_threats=False)
    assert "URL-01" in _rule_ids(result)
    assert result.risk_level == "High"


def test_verified_threats_toggle_on_and_off():
    parsed = parse_qr_content("https://innocent-looking.example/home")
    indicators = [
        {
            "indicator_type": "domain",
            "normalized_indicator": "innocent-looking.example",
            "severity": "High",
            "description": "Synthetic test indicator.",
        }
    ]
    off_result = analyze_content(parsed, verified_indicators=indicators, check_verified_threats=False)
    on_result = analyze_content(parsed, verified_indicators=indicators, check_verified_threats=True)

    assert "TI-01" not in _rule_ids(off_result)
    assert off_result.risk_level == "Low"
    assert "TI-01" in _rule_ids(on_result)
    assert on_result.risk_level == "High"


def test_tampered_emvco_crc_triggers_pay_01():
    body = _tlv("00", "01") + _tlv("52", "5411") + _tlv("53", "144") + _tlv("58", "LK") + _tlv("59", "Shop")
    bad_crc = "0000" if crc16_ccitt_false(body + "6304") != "0000" else "FFFF"
    parsed = parse_qr_content(body + "6304" + bad_crc)
    result = analyze_content(parsed, check_verified_threats=False)
    assert "PAY-01" in _rule_ids(result)
    assert result.risk_level in {"Medium", "High"}
    assert any("cannot verify payment recipients" in r.lower() for r in result.recommendations)


def test_open_wifi_and_hidden_wifi_rules():
    parsed = parse_qr_content("WIFI:T:nopass;S:GuestNet;H:true;;")
    result = analyze_content(parsed, check_verified_threats=False)
    ids = _rule_ids(result)
    assert "WIFI-01" in ids
    assert "WIFI-03" in ids
    assert result.risk_level == "Medium"


def test_embedded_url_in_text_is_extracted_and_scored():
    parsed = parse_qr_content("Urgent update: http://10.0.0.5/verify-otp")
    result = analyze_content(parsed, check_verified_threats=False)
    ids = _rule_ids(result)
    assert "TXT-01" in ids
    assert "URL-02" in ids
    assert result.risk_level == "High"
