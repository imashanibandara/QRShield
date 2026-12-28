"""
Authentication business logic (kept separate from Flask route handlers).
"""

from __future__ import annotations

from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.user import User
from app.utils.security import (
    is_valid_email,
    normalize_email,
    validate_full_name,
    validate_password_strength,
)


class AuthError(Exception):
    """Domain error carrying a safe JSON error code and HTTP status code."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def register_user(full_name: str | None, raw_email: str | None, password: str | None) -> User:
    """
    Validate inputs and create a standard 'user' account.

    Role is hard-coded to 'user' here so clients can never escalate themselves
    to 'admin' by sending an extra JSON field.
    """
    name_ok, name_result = validate_full_name(full_name)
    if not name_ok:
        raise AuthError("invalid_name", name_result, 400)

    email = normalize_email(raw_email)
    if not is_valid_email(email):
        raise AuthError("invalid_email", "Please provide a valid email address.", 400)

    pw_ok, pw_message = validate_password_strength(password)
    if not pw_ok:
        raise AuthError("weak_password", pw_message, 400)

    existing = User.query.filter_by(email=email).first()
    if existing:
        raise AuthError("email_exists", "An account with this email already exists.", 409)

    user = User(
        full_name=name_result,
        email=email,
        role="user",  # Never trust a client-supplied role
        active=True,
    )
    user.set_password(password)  # type: ignore[arg-type]

    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise AuthError("email_exists", "An account with this email already exists.", 409) from exc

    return user


def authenticate_user(raw_email: str | None, password: str | None) -> User:
    """
    Verify email + password and return the matching active User.

    Returns the same generic error for unknown emails and wrong passwords so
    attackers cannot enumerate registered accounts.
    """
    email = normalize_email(raw_email)
    if not email or not isinstance(password, str) or not password:
        raise AuthError("invalid_credentials", "Email and password are required.", 400)

    user = User.query.filter_by(email=email).first()
    if not user or not user.check_password(password):
        raise AuthError("invalid_credentials", "Invalid email or password.", 401)

    if not user.is_active:
        raise AuthError("account_disabled", "This account has been disabled.", 403)

    return user


def get_user_by_id(user_id: str | int) -> User | None:
    """Safely load a user for Flask-Login's session loader."""
    try:
        numeric_id = int(user_id)
    except (TypeError, ValueError):
        return None
    user = db.session.get(User, numeric_id)
    if not user or not user.is_active:
        return None
    return user
