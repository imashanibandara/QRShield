"""
Security, CSRF, and input validation helpers.

Keeping validation and CSRF logic here keeps route handlers thin and ensures
consistent rules across every endpoint.
"""

from __future__ import annotations

import hmac
import re
import secrets

from flask import request, session

CSRF_SESSION_KEY = "qrshield_csrf_token"
CSRF_HEADER_NAME = "X-CSRF-Token"

# Pragmatic RFC-like email format check (avoids overly strict or broken regexes)
_EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,63}$")
# Reject ASCII control characters inside display names
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def get_or_create_csrf_token() -> str:
    """Return the current session's CSRF token, creating one if absent."""
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def rotate_csrf_token() -> str:
    """Replace the CSRF token (call after login/register to prevent fixation)."""
    token = secrets.token_urlsafe(32)
    session[CSRF_SESSION_KEY] = token
    return token


def is_valid_csrf_token(provided_token: str | None = None) -> bool:
    """
    Validate the CSRF token sent in the X-CSRF-Token header against the session.
    Uses hmac.compare_digest to prevent timing side-channel leaks.
    """
    expected = session.get(CSRF_SESSION_KEY)
    candidate = provided_token if provided_token is not None else request.headers.get(CSRF_HEADER_NAME, "")
    if not expected or not candidate:
        return False
    return hmac.compare_digest(str(expected), str(candidate))


def normalize_email(raw_email: str | None) -> str:
    """Trim whitespace and lowercase an email for consistent storage/lookup."""
    if not isinstance(raw_email, str):
        return ""
    return raw_email.strip().lower()


def is_valid_email(email: str) -> bool:
    """Return True if a normalized email looks syntactically valid."""
    if not email or len(email) > 255 or ".." in email:
        return False
    return bool(_EMAIL_RE.match(email))


def validate_full_name(raw_name: str | None) -> tuple[bool, str]:
    """Validate and clean a user's display name."""
    if not isinstance(raw_name, str):
        return False, "Full name is required."
    cleaned = " ".join(raw_name.split())
    if _CONTROL_CHARS_RE.search(cleaned):
        return False, "Full name contains invalid characters."
    if len(cleaned) < 2:
        return False, "Full name must be at least 2 characters."
    if len(cleaned) > 120:
        return False, "Full name must be 120 characters or fewer."
    return True, cleaned


def validate_password_strength(raw_password: str | None) -> tuple[bool, str]:
    """Enforce a simple, student-friendly baseline password policy."""
    if not isinstance(raw_password, str):
        return False, "Password is required."
    if len(raw_password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(raw_password) > 128:
        return False, "Password must be 128 characters or fewer."
    has_letter = any(ch.isalpha() for ch in raw_password)
    has_digit = any(ch.isdigit() for ch in raw_password)
    if not (has_letter and has_digit):
        return False, "Password must include at least one letter and one number."
    return True, ""


def get_json_object() -> dict | None:
    """Safely parse a JSON request body and ensure it is a JSON object (dict)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


def get_client_ip() -> str:
    """Return the direct client IP address for rate limiting."""
    return request.remote_addr or "unknown"
