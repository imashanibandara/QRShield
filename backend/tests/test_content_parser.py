"""
Phase 3 tests: Content classification & static parsing (URL, Wi-Fi, EMVCo/LANKAQR, Text).
"""

from __future__ import annotations

from app.services.content_parser import crc16_ccitt_false, parse_qr_content


def _tlv(tag: str, value: str) -> str:
    return f"{tag}{len(value):02d}{value}"


def _build_emv_payload(body_without_crc: str, corrupt_crc: bool = False) -> str:
    prefix = body_without_crc + "6304"
    checksum = crc16_ccitt_false(prefix)
    if corrupt_crc:
        checksum = "0000" if checksum != "0000" else "FFFF"
    return prefix + checksum


def test_parses_standard_url():
    parsed = parse_qr_content("https://Portal.University.edu/login?next=/home")
    assert parsed.content_type == "url"
    assert parsed.extracted_url == "https://Portal.University.edu/login?next=/home"
    assert parsed.normalized_host == "portal.university.edu"
    assert parsed.metadata["scheme"] == "https"
    assert parsed.metadata["missing_scheme"] is False


def test_parses_dangerous_javascript_scheme_as_url():
    parsed = parse_qr_content("javascript:alert(1)")
    assert parsed.content_type == "url"
    assert parsed.metadata["scheme"] == "javascript"


def test_parses_bare_domain_with_missing_scheme_flag():
    parsed = parse_qr_content("www.example.com/verify")
    assert parsed.content_type == "url"
    assert parsed.normalized_host == "www.example.com"
    assert parsed.metadata["missing_scheme"] is True


def test_parses_wifi_and_masks_password():
    parsed = parse_qr_content(r"WIFI:T:WPA;S:Library\;Main;P:MySecret99;H:true;;")
    assert parsed.content_type == "wifi"
    assert parsed.metadata["ssid"] == "Library;Main"
    assert parsed.metadata["auth_type"] == "WPA"
    assert parsed.metadata["hidden_network"] is True
    assert parsed.metadata["is_open_network"] is False
    assert parsed.metadata["password_present"] is True
    assert "MySecret99" not in str(parsed.metadata)


def test_parses_open_wifi_with_warning():
    parsed = parse_qr_content("WIFI:T:nopass;S:FreeAirportWiFi;;")
    assert parsed.content_type == "wifi"
    assert parsed.metadata["is_open_network"] is True
    assert any("open" in w.lower() for w in parsed.metadata["parse_warnings"])


def test_parses_valid_lankaqr_emvco_payload():
    merchant_sub = _tlv("00", "lk.lankaqr.merchant") + _tlv("01", "1234567890")
    body = (
        _tlv("00", "01")
        + _tlv("01", "12")
        + _tlv("26", merchant_sub)
        + _tlv("52", "5411")
        + _tlv("53", "144")
        + _tlv("54", "1500.00")
        + _tlv("58", "LK")
        + _tlv("59", "Colombo Bookshop")
        + _tlv("60", "Colombo")
        + _tlv("62", _tlv("01", "INV-104"))
    )
    payload = _build_emv_payload(body)

    parsed = parse_qr_content(payload)
    assert parsed.content_type == "payment"
    assert parsed.metadata["is_lankaqr"] is True
    assert parsed.metadata["qr_mode"] == "dynamic"
    assert parsed.metadata["currency"] == "LKR"
    assert parsed.metadata["amount"] == "1500.00"
    assert parsed.metadata["country_code"] == "LK"
    assert parsed.metadata["merchant_name"] == "Colombo Bookshop"
    assert parsed.metadata["merchant_city"] == "Colombo"
    assert parsed.metadata["additional_data"]["bill_number"] == "INV-104"
    assert parsed.metadata["crc_valid"] is True
    assert "CANNOT verify" in parsed.metadata["verification_disclaimer"]


def test_flags_tampered_emvco_crc_checksum():
    body = (
        _tlv("00", "01")
        + _tlv("52", "5999")
        + _tlv("53", "144")
        + _tlv("58", "LK")
        + _tlv("59", "Demo Shop")
        + _tlv("60", "Kandy")
    )
    payload = _build_emv_payload(body, corrupt_crc=True)

    parsed = parse_qr_content(payload)
    assert parsed.content_type == "payment"
    assert parsed.metadata["crc_valid"] is False
    assert any("CRC checksum mismatch" in w for w in parsed.metadata["parse_warnings"])


def test_parses_upi_payment_uri():
    parsed = parse_qr_content("upi://pay?pa=shop@bank&pn=Demo+Shop&am=250.00&cu=INR")
    assert parsed.content_type == "payment"
    assert parsed.metadata["payment_standard"] == "UPI URI"
    assert parsed.metadata["merchant_name"] == "Demo Shop"
    assert parsed.metadata["amount"] == "250.00"


def test_parses_plain_text_and_detects_embedded_url():
    plain = parse_qr_content("Hello Dr. Silva, room 204.")
    assert plain.content_type == "text"
    assert plain.extracted_url is None

    disguised = parse_qr_content("Claim your prize now at https://prize-demo.example/claim")
    assert disguised.content_type == "text"
    assert disguised.extracted_url == "https://prize-demo.example/claim"
    assert disguised.normalized_host == "prize-demo.example"
