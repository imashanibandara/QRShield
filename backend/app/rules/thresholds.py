"""
Single source of truth for QRShield risk thresholds and rule parameters.

Keep ALL numeric thresholds here (never scattered inside rule code) so they
are easy to explain in a viva and tune reproducibly during Phase 7 evaluation.
"""

from __future__ import annotations

# Risk score thresholds (score is clamped to 0..100)
RISK_MEDIUM_MIN = 30   # 0-29 -> Low, 30-59 -> Medium, 60-100 -> High
RISK_HIGH_MIN = 60

MAX_RISK_SCORE = 100

# URL heuristic thresholds
NORMAL_MAX_SUBDOMAINS = 2       # e.g. portal.uni.edu (2 labels before domain.tld? see rule logic)
LONG_URL_THRESHOLD = 100        # characters
VERY_LONG_URL_THRESHOLD = 180   # characters
MANY_HYPHENS_THRESHOLD = 3      # hyphens inside host labels
STANDARD_PORTS = {80, 443}

# Dangerous non-web schemes that should NEVER be trusted in a QR code
DANGEROUS_SCHEMES = {"javascript", "data", "vbscript"}

# Known URL shorteners that hide the true destination from the user
URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "ow.ly",
    "buff.ly",
    "t.ly",
    "tiny.cc",
    "s.id",
    "v.gd",
    "shorte.st",
}

# Phishing-prone keywords checked in hostname and path
SUSPICIOUS_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "log-in",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "banking",
    "bank",
    "password",
    "passwd",
    "reset",
    "otp",
    "confirm",
    "wallet",
    "payment",
    "claim",
    "prize",
    "reward",
    "urgent",
    "suspend",
    "suspended",
    "unlock",
    "billing",
    "invoice",
    "kyc",
}

# Common brand lookalike targets (checked for digit substitutions / fake subdomains)
KNOWN_BRAND_TOKENS = {
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "whatsapp",
    "netflix",
    "lankaqr",
    "binance",
    "coinbase",
}

# Small-weight heuristic for frequently abused free / novelty TLDs
HIGH_ABUSE_TLDS = {
    "zip",
    "mov",
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "work",
    "support",
    "rest",
    "online",
    "cc",
    "pw",
    "homes",
    "icu",
    "sbs",
    "cfd",
    "buzz",
    "monster",
}

# Shared/free static hosting & site-builder suffixes frequently abused for disposable phishing.
# Medium-low weight (+20) so a clean legitimate site on these platforms stays 'Low' risk alone,
# while combinations with HTTP, long paths, many hyphens, or phishing keywords elevate to 'Medium'.
FREE_HOSTING_SUFFIXES = {
    "pages.dev",
    "workers.dev",
    "web.app",
    "firebaseapp.com",
    "netlify.app",
    "vercel.app",
    "github.io",
    "blogspot.com",
    "weebly.com",
    "godaddysites.com",
    "amplifyapp.com",
    "ondigitalocean.app",
    "bolt.host",
    "wixsite.com",
    "000webhostapp.com",
    "glitch.me",
    "surge.sh",
}


def score_to_risk_level(score: int) -> str:
    """Convert a numeric score (0..100) into 'Low', 'Medium', or 'High'."""
    if score >= RISK_HIGH_MIN:
        return "High"
    if score >= RISK_MEDIUM_MIN:
        return "Medium"
    return "Low"
