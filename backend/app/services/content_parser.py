"""
Static QR payload classifier and parser.

Supported content types:
1. 'url'     - Web/URI links (including dangerous pseudo-schemes like javascript:/data:)
2. 'wifi'    - Standard WIFI:T:...;S:...;P:...;H:...;; payloads
3. 'payment' - EMVCo / LANKAQR merchant-presented QR (strict TLV + CRC-16 check)
               and upi://pay URIs
4. 'text'    - Plain text fallback (also extracts embedded URLs if present)

Security guarantee:
- Purely static string parsing. NEVER opens, fetches, DNS-resolves, or redirects
  to any URL or payment endpoint.
- Never claims to verify real-world payment recipients.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

# ISO 4217 numeric currency codes commonly seen in EMVCo / LANKAQR payloads
_ISO_CURRENCIES = {
    "144": "LKR",
    "840": "USD",
    "826": "GBP",
    "978": "EUR",
    "356": "INR",
    "702": "SGD",
    "036": "AUD",
    "124": "CAD",
    "392": "JPY",
}

_URL_SCHEME_RE = re.compile(r"^(https?|ftp|javascript|data|vbscript):", re.IGNORECASE)
_BARE_URL_RE = re.compile(
    r"^(?:www\.)?[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9\-]{1,63})+(?::\d{1,5})?(?:/\S*)?$",
    re.IGNORECASE,
)
_EMBEDDED_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

PAYMENT_DISCLAIMER = (
    "QRShield only parses payment QR fields statically and CANNOT verify the "
    "real-world merchant or payment recipient. Always confirm the name and amount "
    "in your official banking app before approving a payment."
)


@dataclass
class ParsedContent:
    """Normalized representation passed to the static rule engine (Phase 4)."""

    content_type: str  # 'url' | 'wifi' | 'payment' | 'text'
    raw_content: str
    extracted_url: str | None = None
    normalized_host: str | None = None
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "content_type": self.content_type,
            "raw_content": self.raw_content,
            "extracted_url": self.extracted_url,
            "normalized_host": self.normalized_host,
            "metadata": self.metadata,
        }


def crc16_ccitt_false(data: str) -> str:
    """
    Compute EMVCo CRC-16/CCITT-FALSE checksum.
    Parameters: polynomial=0x1021, initial=0xFFFF, no reflection, xorout=0x0000.
    """
    crc = 0xFFFF
    for byte in data.encode("utf-8"):
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def _parse_emv_tlv(payload: str) -> tuple[list[tuple[str, str]], list[str]]:
    """
    Parse Tag-Length-Value entries (2-char tag, 2-digit decimal length, value).
    Returns (list of (tag, value) pairs, list of parse warnings).
    """
    entries: list[tuple[str, str]] = []
    warnings: list[str] = []
    idx = 0
    total_len = len(payload)

    while idx < total_len:
        if idx + 4 > total_len:
            warnings.append("Truncated EMVCo TLV header detected.")
            break
        tag = payload[idx : idx + 2]
        len_str = payload[idx + 2 : idx + 4]
        if not len_str.isdigit():
            warnings.append(f"Invalid length '{len_str}' for EMVCo tag '{tag}'.")
            break
        value_len = int(len_str)
        value_start = idx + 4
        value_end = value_start + value_len
        if value_end > total_len:
            warnings.append(f"EMVCo tag '{tag}' length exceeds remaining payload.")
            break
        entries.append((tag, payload[value_start:value_end]))
        idx = value_end

    return entries, warnings


def _looks_like_emv_payment(text: str) -> bool:
    """EMVCo Merchant-Presented QR codes begin with Tag 00, Length 02, Value 01."""
    return len(text) >= 12 and text.startswith("000201")


def _parse_emv_payment(raw: str) -> ParsedContent:
    """Parse EMVCo / LANKAQR fields and validate CRC-16 checksum statically."""
    top_entries, warnings = _parse_emv_tlv(raw)
    tag_map: dict[str, str] = {}
    merchant_accounts: list[dict] = []
    additional_data: dict[str, str] = {}
    is_lankaqr = False

    for tag, value in top_entries:
        tag_map[tag] = value
        # Tags 26-51 carry Merchant Account Information (nested TLV)
        if tag.isdigit() and 26 <= int(tag) <= 51:
            sub_entries, sub_warnings = _parse_emv_tlv(value)
            warnings.extend(sub_warnings)
            sub_dict = {sub_tag: sub_val for sub_tag, sub_val in sub_entries}
            guid = sub_dict.get("00", "")
            if "lankaqr" in guid.lower() or "lankapay" in value.lower() or guid.lower().startswith("lk."):
                is_lankaqr = True
            merchant_accounts.append({
                "tag": tag,
                "guid": guid or None,
                "sub_fields": sub_dict,
            })
        elif tag == "62":
            sub_entries, sub_warnings = _parse_emv_tlv(value)
            warnings.extend(sub_warnings)
            label_map = {
                "01": "bill_number",
                "02": "mobile_number",
                "03": "store_label",
                "04": "loyalty_number",
                "05": "reference_label",
                "06": "customer_label",
                "07": "terminal_label",
                "08": "purpose_of_transaction",
            }
            for sub_tag, sub_val in sub_entries:
                additional_data[label_map.get(sub_tag, f"tag_{sub_tag}")] = sub_val

    country_code = tag_map.get("58")
    if country_code == "LK" and any(acct.get("guid") for acct in merchant_accounts):
        is_lankaqr = True

    currency_code = tag_map.get("53")
    currency_name = _ISO_CURRENCIES.get(currency_code or "", None)
    initiation_code = tag_map.get("01")
    qr_mode = (
        "static" if initiation_code == "11"
        else "dynamic" if initiation_code == "12"
        else None
    )

    # Validate CRC-16 (Tag 63, Length 04, last 4 hex chars)
    crc_provided = tag_map.get("63")
    crc_expected = None
    crc_valid = False
    crc_pos = raw.rfind("6304")
    if crc_provided and len(crc_provided) == 4 and crc_pos != -1 and crc_pos + 8 == len(raw):
        crc_expected = crc16_ccitt_false(raw[: crc_pos + 4])
        crc_valid = crc_provided.upper() == crc_expected.upper()
        if not crc_valid:
            warnings.append(
                f"CRC checksum mismatch (expected {crc_expected}, got {crc_provided.upper()}). "
                "The payment QR may be corrupted or tampered with."
            )
    else:
        warnings.append("Missing or malformed EMVCo CRC-16 checksum (tag 63).")

    # Check if merchant name or additional fields sneak in an embedded URL
    embedded_urls = _EMBEDDED_URL_RE.findall(raw)

    metadata = {
        "payment_standard": "EMVCo / LANKAQR" if is_lankaqr else "EMVCo",
        "is_lankaqr": is_lankaqr,
        "payload_format_indicator": tag_map.get("00"),
        "qr_mode": qr_mode,
        "merchant_category_code": tag_map.get("52"),
        "currency_code": currency_code,
        "currency": currency_name,
        "amount": tag_map.get("54"),
        "country_code": country_code,
        "merchant_name": tag_map.get("59"),
        "merchant_city": tag_map.get("60"),
        "postal_code": tag_map.get("61"),
        "merchant_accounts": merchant_accounts,
        "additional_data": additional_data,
        "crc_provided": crc_provided.upper() if crc_provided else None,
        "crc_expected": crc_expected,
        "crc_valid": crc_valid,
        "embedded_urls": embedded_urls,
        "parse_warnings": warnings,
        "verification_disclaimer": PAYMENT_DISCLAIMER,
    }

    return ParsedContent(
        content_type="payment",
        raw_content=raw,
        extracted_url=embedded_urls[0] if embedded_urls else None,
        normalized_host=_extract_normalized_host(embedded_urls[0]) if embedded_urls else None,
        metadata=metadata,
    )


def _parse_upi_payment(raw: str) -> ParsedContent:
    """Parse upi://pay?... payment URIs statically."""
    parts = urlsplit(raw)
    params = parse_qs(parts.query)
    first = lambda key: params[key][0] if key in params and params[key] else None

    return ParsedContent(
        content_type="payment",
        raw_content=raw,
        extracted_url=None,
        normalized_host=None,
        metadata={
            "payment_standard": "UPI URI",
            "is_lankaqr": False,
            "payee_address": first("pa"),
            "merchant_name": first("pn"),
            "amount": first("am"),
            "currency": first("cu") or "INR",
            "transaction_note": first("tn"),
            "parse_warnings": [],
            "verification_disclaimer": PAYMENT_DISCLAIMER,
        },
    )


def _split_wifi_fields(body: str) -> dict[str, str]:
    """
    Split WIFI: fields on unescaped semicolons and unescape '\\;', '\\:', '\\\\', '\\"'.
    """
    fields: dict[str, str] = {}
    token_chars: list[str] = []
    tokens: list[str] = []
    escaped = False

    for ch in body:
        if escaped:
            token_chars.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ";":
            tokens.append("".join(token_chars))
            token_chars = []
        else:
            token_chars.append(ch)
    if token_chars:
        tokens.append("".join(token_chars))

    for token in tokens:
        if not token or ":" not in token:
            continue
        key, val = token.split(":", 1)
        fields[key.upper().strip()] = val
    return fields


def _parse_wifi(raw: str) -> ParsedContent:
    """Parse WIFI:T:...;S:...;P:...;H:...;; payloads without exposing raw passwords."""
    body = raw[5:]  # strip leading 'WIFI:'
    fields = _split_wifi_fields(body)

    auth_type = (fields.get("T") or "nopass").upper()
    if auth_type in {"", "NONE"}:
        auth_type = "NOPASS"
    ssid = fields.get("S", "")
    password = fields.get("P", "")
    hidden = fields.get("H", "").lower() == "true"
    is_open = auth_type == "NOPASS" or len(password) == 0

    warnings: list[str] = []
    if not ssid:
        warnings.append("Wi-Fi QR code is missing a network name (SSID).")
    if is_open:
        warnings.append("This QR connects to an open (unencrypted) Wi-Fi network.")
    elif auth_type == "WEP":
        warnings.append("This Wi-Fi network uses outdated WEP encryption, which is easy to break.")

    # Do NOT return the raw Wi-Fi password in API responses / logs
    metadata = {
        "ssid": ssid or None,
        "auth_type": auth_type,
        "is_open_network": is_open,
        "password_present": len(password) > 0,
        "password_length": len(password),
        "password_masked": "••••••" if password else None,
        "hidden_network": hidden,
        "parse_warnings": warnings,
    }
    return ParsedContent(
        content_type="wifi",
        raw_content=raw,
        extracted_url=None,
        normalized_host=None,
        metadata=metadata,
    )


def _extract_normalized_host(url: str) -> str | None:
    """Extract lowercase hostname safely using urllib.parse (no DNS lookups)."""
    candidate = url if _URL_SCHEME_RE.match(url) else f"http://{url}"
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
        return host.lower().rstrip(".") if host else None
    except ValueError:
        return None


def _parse_url(raw: str, missing_scheme: bool = False) -> ParsedContent:
    """Parse URL components statically for display and rule analysis."""
    candidate = f"http://{raw}" if missing_scheme else raw
    scheme = ""
    host = None
    port = None
    path = ""
    has_userinfo = False
    parse_error = None

    try:
        parts = urlsplit(candidate)
        scheme = parts.scheme.lower()
        host = parts.hostname.lower().rstrip(".") if parts.hostname else None
        port = parts.port
        path = parts.path or ""
        has_userinfo = parts.username is not None or parts.password is not None
    except ValueError as exc:
        parse_error = str(exc)

    metadata = {
        "scheme": "" if missing_scheme else scheme,
        "missing_scheme": missing_scheme,
        "host": host,
        "port": port,
        "path": path,
        "has_userinfo": has_userinfo,
        "parse_error": parse_error,
    }
    return ParsedContent(
        content_type="url",
        raw_content=raw,
        extracted_url=raw,
        normalized_host=host,
        metadata=metadata,
    )


def parse_qr_content(raw_content: str) -> ParsedContent:
    """
    Classify a decoded QR payload into 'url', 'wifi', 'payment', or 'text'
    and return structured metadata for both the rule engine and UI.
    """
    cleaned = (raw_content or "").strip()

    if cleaned.upper().startswith("WIFI:"):
        return _parse_wifi(cleaned)

    if _looks_like_emv_payment(cleaned):
        return _parse_emv_payment(cleaned)

    if cleaned.lower().startswith("upi://pay"):
        return _parse_upi_payment(cleaned)

    if _URL_SCHEME_RE.match(cleaned):
        return _parse_url(cleaned, missing_scheme=False)

    if _BARE_URL_RE.match(cleaned):
        return _parse_url(cleaned, missing_scheme=True)

    # Fallback: plain text (check if a URL is hidden inside the message text)
    embedded_urls = _EMBEDDED_URL_RE.findall(cleaned)
    first_url = embedded_urls[0] if embedded_urls else None
    return ParsedContent(
        content_type="text",
        raw_content=cleaned,
        extracted_url=first_url,
        normalized_host=_extract_normalized_host(first_url) if first_url else None,
        metadata={
            "length": len(cleaned),
            "embedded_urls": embedded_urls,
        },
    )
