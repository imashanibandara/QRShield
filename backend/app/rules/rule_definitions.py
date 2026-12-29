"""
Static rule definitions for QRShield.

Every rule returns either None (not triggered) or a dict containing:
- rule_id:   stable identifier (e.g. 'URL-02')
- name:      short label
- weight:    integer risk points added to the score
- category:  'threat_intel' | 'url' | 'domain' | 'payment' | 'wifi' | 'text'
- reason:    plain-language explanation for the general public
- evidence:  short safe text snippet showing what triggered the rule

Security guarantee: purely static string/structure analysis — zero network calls.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from app.rules import thresholds as cfg
from app.services.content_parser import ParsedContent

# Common leetspeak substitutions used in lookalike domains (e.g. paypa1, g00gle)
_LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t"})
_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def _make_rule(
    rule_id: str,
    name: str,
    weight: int,
    category: str,
    reason: str,
    evidence: str | None = None,
) -> dict:
    return {
        "rule_id": rule_id,
        "name": name,
        "weight": int(weight),
        "category": category,
        "reason": reason,
        "evidence": (evidence[:160] if evidence else None),
    }


def _safe_urlsplit(url: str):
    candidate = url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:", url) else f"http://{url}"
    try:
        return urlsplit(candidate)
    except ValueError:
        return None


def _count_subdomains(host: str) -> int:
    """
    Estimate subdomain depth conservatively (e.g. 'a.b.example.com' -> 2,
    'portal.uni.ac.lk' -> 1 by recognising common 2-label country suffixes).
    """
    labels = [lbl for lbl in host.split(".") if lbl]
    if len(labels) <= 2:
        return 0
    # Common two-part public suffixes so genuine university/gov sites aren't penalised
    two_part_suffixes = {
        "ac.lk", "gov.lk", "edu.lk", "org.lk", "com.lk", "net.lk",
        "co.uk", "ac.uk", "gov.uk", "org.uk",
        "com.au", "edu.au", "gov.au", "org.au",
        "co.in", "ac.in", "gov.in", "org.in",
    }
    tail = f"{labels[-2]}.{labels[-1]}"
    base_len = 3 if tail in two_part_suffixes else 2
    return max(0, len(labels) - base_len)


def evaluate_verified_threats(parsed: ParsedContent, verified_indicators: list[dict]) -> list[dict]:
    """Rule TI-01: Match against admin-approved verified_threats entries."""
    if not verified_indicators:
        return []

    raw_lower = parsed.raw_content.strip().lower()
    url_lower = (parsed.extracted_url or "").strip().lower().rstrip("/")
    host_lower = (parsed.normalized_host or "").strip().lower()

    for entry in verified_indicators:
        ind_type = entry.get("indicator_type", "")
        norm_ind = (entry.get("normalized_indicator") or "").strip().lower().rstrip("/")
        if not norm_ind:
            continue

        matched = False
        if ind_type == "url" and url_lower and (url_lower == norm_ind or raw_lower.rstrip("/") == norm_ind):
            matched = True
        elif ind_type == "domain" and host_lower and (host_lower == norm_ind or host_lower.endswith(f".{norm_ind}")):
            matched = True
        elif ind_type in {"payment_payload", "text"} and raw_lower == norm_ind:
            matched = True

        if matched:
            severity = entry.get("severity", "High")
            weight = 80 if severity == "High" else 45
            desc = entry.get("description") or "Reported and verified as malicious by an administrator."
            return [
                _make_rule(
                    "TI-01",
                    "Matches verified threat database",
                    weight,
                    "threat_intel",
                    f"This destination matches a threat previously verified by QRShield admins: {desc}",
                    entry.get("normalized_indicator"),
                )
            ]

    return []


def evaluate_url_rules(url: str, missing_scheme: bool = False) -> list[dict]:
    """Run all static URL and domain heuristics on a single URL string."""
    triggered: list[dict] = []
    parts = _safe_urlsplit(url)

    if parts is None:
        triggered.append(
            _make_rule(
                "URL-00",
                "Malformed URL structure",
                35,
                "url",
                "The URL could not be parsed cleanly and may be crafted to confuse browsers or scanners.",
                url,
            )
        )
        return triggered

    scheme = ("" if missing_scheme else parts.scheme).lower()
    host = (parts.hostname or "").lower().rstrip(".")
    path_and_query = f"{parts.path or ''} {parts.query or ''}".lower()

    # URL-01: Dangerous non-web schemes
    if scheme in cfg.DANGEROUS_SCHEMES:
        triggered.append(
            _make_rule(
                "URL-01",
                "Dangerous executable URI scheme",
                80,
                "url",
                f"This QR uses the '{scheme}:' scheme, which can execute code or embed hidden data instead of opening a normal website.",
                f"{scheme}:",
            )
        )
        return triggered

    # URL-02: IP address used directly as host (via stdlib ipaddress)
    if host:
        is_ip = False
        ip_obj = None
        try:
            ip_obj = ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False

        if is_ip and ip_obj is not None:
            note = " (private/local network IP)" if (ip_obj.is_private or ip_obj.is_loopback) else ""
            triggered.append(
                _make_rule(
                    "URL-02",
                    "IP address used instead of domain",
                    35,
                    "domain",
                    f"The link uses a raw IP address{note} rather than a recognisable domain name. Genuine public services rarely do this.",
                    host,
                )
            )

    # URL-03: Punycode (xn--) or non-ASCII homograph lookalike characters
    if host and ("xn--" in host or _NON_ASCII_RE.search(host)):
        triggered.append(
            _make_rule(
                "URL-03",
                "Punycode or lookalike international characters",
                40,
                "domain",
                "This domain uses encoded international characters (punycode/non-ASCII), a common trick to imitate trusted brand names visually.",
                host,
            )
        )

    # URL-04: '@' symbol inside URL authority (userinfo disguise)
    netloc = parts.netloc or ""
    if "@" in netloc or parts.username is not None:
        triggered.append(
            _make_rule(
                "URL-04",
                "'@' symbol hides true destination",
                30,
                "url",
                "Everything before the '@' symbol is ignored as a username by browsers; the real website comes AFTER the '@'.",
                netloc,
            )
        )

    # URL-05: Excessive subdomains
    if host and not _is_ip_literal(host):
        sub_count = _count_subdomains(host)
        if sub_count > cfg.NORMAL_MAX_SUBDOMAINS:
            triggered.append(
                _make_rule(
                    "URL-05",
                    "Excessive number of subdomains",
                    20,
                    "domain",
                    f"The address contains {sub_count} subdomain levels, which attackers often use to push a fake site name out of view on mobile screens.",
                    host,
                )
            )

    # URL-06: Missing HTTPS
    if scheme == "http" or missing_scheme:
        label = "HTTP (unencrypted)" if scheme == "http" else "no HTTPS scheme specified"
        triggered.append(
            _make_rule(
                "URL-06",
                "No HTTPS encryption",
                15,
                "url",
                f"This link uses {label}. Without HTTPS, data entered on the page is not encrypted in transit and identity checks are weaker.",
                scheme or "missing scheme",
            )
        )

    # URL-07: Known URL shortener
    if host in cfg.URL_SHORTENERS:
        triggered.append(
            _make_rule(
                "URL-07",
                "URL shortener hides final destination",
                25,
                "domain",
                "This QR uses a link-shortening service, so you cannot see where it truly leads without visiting it.",
                host,
            )
        )

    # URL-08: Suspicious phishing keywords
    combined_tokens = set(_TOKEN_SPLIT_RE.split(f"{host} {path_and_query}"))
    matched_keywords = sorted(k for k in cfg.SUSPICIOUS_KEYWORDS if k in combined_tokens)
    # Also check hyphenated forms like 'sign-in'
    raw_lower = f"{host} {path_and_query}"
    for kw in ("sign-in", "log-in"):
        if kw in raw_lower and kw not in matched_keywords:
            matched_keywords.append(kw)
    if matched_keywords:
        weight = 25 if len(matched_keywords) >= 2 else 15
        shown = ", ".join(matched_keywords[:5])
        triggered.append(
            _make_rule(
                "URL-08",
                "Suspicious account or payment keywords",
                weight,
                "url",
                f"The link contains sensitive action keywords ({shown}) often used in phishing lures to create urgency or ask for credentials.",
                shown,
            )
        )

    # URL-09: Unusual URL length
    url_len = len(url)
    if url_len >= cfg.VERY_LONG_URL_THRESHOLD:
        triggered.append(
            _make_rule(
                "URL-09",
                "Very long URL",
                25,
                "url",
                f"This URL is unusually long ({url_len} characters), which can hide malicious parameters or the real destination on small screens.",
                f"{url_len} chars",
            )
        )
    elif url_len >= cfg.LONG_URL_THRESHOLD:
        triggered.append(
            _make_rule(
                "URL-09",
                "Long URL",
                15,
                "url",
                f"This URL is longer than typical public links ({url_len} characters). Inspect the domain carefully.",
                f"{url_len} chars",
            )
        )

    # URL-10: Unusual port number
    try:
        port = parts.port
    except ValueError:
        port = None
        triggered.append(
            _make_rule(
                "URL-10",
                "Invalid port specification",
                25,
                "url",
                "The URL includes an invalid port number, which is abnormal for legitimate websites.",
                netloc,
            )
        )
    if port is not None and port not in cfg.STANDARD_PORTS:
        triggered.append(
            _make_rule(
                "URL-10",
                "Unusual non-standard port",
                20,
                "url",
                f"This link points to port {port} instead of standard web ports (80/443). Legitimate public websites rarely use custom ports.",
                f"port {port}",
            )
        )

    # URL-11: Brand lookalike (digit substitution) or many hyphens in domain
    if host and not _is_ip_literal(host):
        host_labels = host.split(".")
        hyphen_count = host.count("-")
        lookalike_hit = None
        for label in host_labels[:-1]:
            for token in label.split("-"):
                if len(token) < 4:
                    continue
                skeleton = token.translate(_LEET_MAP)
                # Flag digit-swapped brand tokens like 'paypa1' in 'paypa1-security.example'
                if skeleton in cfg.KNOWN_BRAND_TOKENS and token != skeleton:
                    lookalike_hit = f"{token} looks like {skeleton}"
                    break
            if lookalike_hit:
                break

        if lookalike_hit:
            triggered.append(
                _make_rule(
                    "URL-11",
                    "Possible brand lookalike domain",
                    35,
                    "domain",
                    "The domain swaps numbers for letters to resemble a well-known brand name.",
                    lookalike_hit,
                )
            )
        elif hyphen_count >= cfg.MANY_HYPHENS_THRESHOLD:
            triggered.append(
                _make_rule(
                    "URL-11",
                    "Unusually many hyphens in domain",
                    15,
                    "domain",
                    f"The domain name contains {hyphen_count} hyphens, a pattern frequently used in hastily registered phishing sites.",
                    host,
                )
            )

    # URL-12: Frequently abused TLD (small weight heuristic)
    if host and not _is_ip_literal(host) and "." in host:
        tld = host.rsplit(".", 1)[-1]
        if tld in cfg.HIGH_ABUSE_TLDS:
            triggered.append(
                _make_rule(
                    "URL-12",
                    "Frequently abused top-level domain",
                    10,
                    "domain",
                    f"The '.{tld}' domain ending is inexpensive and often seen in spam/phishing campaigns (not malicious by itself).",
                    f".{tld}",
                )
            )

    # URL-13: Shared/free hosting or site-builder platform commonly abused for disposable phishing
    if host and not _is_ip_literal(host):
        matched_suffix = next(
            (s for s in cfg.FREE_HOSTING_SUFFIXES if host.endswith(f".{s}")),
            None,
        )
        if matched_suffix:
            triggered.append(
                _make_rule(
                    "URL-13",
                    "Free or shared hosting platform",
                    20,
                    "domain",
                    f"This link is hosted on '{matched_suffix}', a free/shared platform that hosts genuine projects "
                    "but is also frequently abused for short-lived phishing pages. Check the subdomain carefully.",
                    matched_suffix,
                )
            )

    return triggered


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def evaluate_payment_rules(parsed: ParsedContent) -> list[dict]:
    """Static checks for EMVCo/LANKAQR and UPI payment QR payloads."""
    triggered: list[dict] = []
    meta = parsed.metadata or {}
    standard = meta.get("payment_standard", "")

    if standard.startswith("EMVCo"):
        crc_provided = meta.get("crc_provided")
        crc_valid = meta.get("crc_valid", False)
        if crc_provided and not crc_valid:
            triggered.append(
                _make_rule(
                    "PAY-01",
                    "Invalid EMVCo CRC-16 checksum",
                    50,
                    "payment",
                    "The payment QR checksum does not match its contents, which means the QR may be corrupted or tampered with.",
                    f"provided={crc_provided}, expected={meta.get('crc_expected')}",
                )
            )
        elif not crc_provided:
            triggered.append(
                _make_rule(
                    "PAY-02",
                    "Missing EMVCo checksum",
                    20,
                    "payment",
                    "This EMVCo payment QR is missing its CRC-16 integrity checksum (tag 63).",
                )
            )

        parse_warnings = meta.get("parse_warnings") or []
        if any("TLV" in w or "exceeds" in w or "Invalid length" in w for w in parse_warnings):
            triggered.append(
                _make_rule(
                    "PAY-02",
                    "Malformed EMVCo field structure",
                    20,
                    "payment",
                    "One or more Tag-Length-Value fields inside this payment QR could not be parsed cleanly.",
                )
            )

    if not meta.get("merchant_name"):
        triggered.append(
            _make_rule(
                "PAY-04",
                "Missing merchant/payee name",
                15,
                "payment",
                "This payment QR does not declare a merchant or recipient name. Confirm who you are paying before transferring money.",
            )
        )

    embedded_urls = meta.get("embedded_urls") or []
    if embedded_urls:
        triggered.append(
            _make_rule(
                "PAY-03",
                "Unexpected web link inside payment QR",
                15,
                "payment",
                "Standard payment QRs do not normally embed website links. Inspect the embedded link carefully.",
                embedded_urls[0],
            )
        )
        triggered.extend(evaluate_url_rules(embedded_urls[0]))

    return triggered


def evaluate_wifi_rules(parsed: ParsedContent) -> list[dict]:
    """Static checks for Wi-Fi configuration QR codes."""
    triggered: list[dict] = []
    meta = parsed.metadata or {}

    if meta.get("is_open_network"):
        triggered.append(
            _make_rule(
                "WIFI-01",
                "Open unencrypted Wi-Fi network",
                25,
                "wifi",
                "Joining an open Wi-Fi network leaves local traffic exposed to eavesdropping and fake captive-portal attacks.",
                meta.get("ssid") or "(no SSID)",
            )
        )
    elif (meta.get("auth_type") or "").upper() == "WEP":
        triggered.append(
            _make_rule(
                "WIFI-02",
                "Outdated WEP Wi-Fi encryption",
                30,
                "wifi",
                "WEP encryption is broken and offers almost no protection against interception.",
                meta.get("ssid") or "(no SSID)",
            )
        )

    if meta.get("hidden_network"):
        triggered.append(
            _make_rule(
                "WIFI-03",
                "Hidden Wi-Fi network",
                10,
                "wifi",
                "This QR instructs your phone to join a hidden SSID, which is harder to verify visually.",
                meta.get("ssid") or "(hidden)",
            )
        )

    return triggered


def evaluate_text_rules(parsed: ParsedContent) -> list[dict]:
    """Check plain-text payloads for embedded links disguised as normal messages."""
    triggered: list[dict] = []
    embedded_urls = (parsed.metadata or {}).get("embedded_urls") or []
    if embedded_urls:
        triggered.append(
            _make_rule(
                "TXT-01",
                "Web link hidden inside plain-text QR",
                15,
                "text",
                "This QR appears as text but contains a clickable-style web link inside it. Inspect the link carefully.",
                embedded_urls[0],
            )
        )
        triggered.extend(evaluate_url_rules(embedded_urls[0]))
    return triggered
