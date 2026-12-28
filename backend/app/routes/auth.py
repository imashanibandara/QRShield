"""
Authentication REST routes (/api/csrf-token and /api/auth/*).

Routes stay intentionally thin: parse request JSON, call auth_service,
manage Flask-Login session state, and return JSON.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, session
from flask_login import current_user, login_required, login_user, logout_user

from app.services.auth_service import AuthError, authenticate_user, register_user
from app.utils.decorators import csrf_protected
from app.utils.rate_limit import rate_limit
from app.utils.security import get_json_object, get_or_create_csrf_token, rotate_csrf_token

auth_bp = Blueprint("auth", __name__, url_prefix="/api")


@auth_bp.route("/csrf-token", methods=["GET"])
def fetch_csrf_token():
    """Issue a session-bound CSRF token for frontend/API clients."""
    return jsonify({"csrf_token": get_or_create_csrf_token()}), 200


@auth_bp.route("/auth/register", methods=["POST"])
@rate_limit("auth_register", "RATE_LIMIT_AUTH_MAX", "RATE_LIMIT_AUTH_WINDOW_SECONDS")
@csrf_protected
def register():
    """Create a new 'user' account and start an authenticated session."""
    data = get_json_object()
    if data is None:
        return jsonify({
            "error": "invalid_json",
            "message": "Request body must be a valid JSON object.",
        }), 400

    try:
        user = register_user(
            full_name=data.get("full_name"),
            raw_email=data.get("email"),
            password=data.get("password"),
        )
    except AuthError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code

    # Clear prior anonymous session data and rotate CSRF token (prevents session fixation)
    session.clear()
    login_user(user)
    new_csrf_token = rotate_csrf_token()

    return jsonify({
        "message": "Account created successfully.",
        "user": user.to_dict(),
        "csrf_token": new_csrf_token,
    }), 201


@auth_bp.route("/auth/login", methods=["POST"])
@rate_limit("auth_login", "RATE_LIMIT_AUTH_MAX", "RATE_LIMIT_AUTH_WINDOW_SECONDS")
@csrf_protected
def login():
    """Authenticate an existing user and issue a session cookie."""
    data = get_json_object()
    if data is None:
        return jsonify({
            "error": "invalid_json",
            "message": "Request body must be a valid JSON object.",
        }), 400

    try:
        user = authenticate_user(
            raw_email=data.get("email"),
            password=data.get("password"),
        )
    except AuthError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code

    session.clear()
    login_user(user)
    new_csrf_token = rotate_csrf_token()

    return jsonify({
        "message": "Signed in successfully.",
        "user": user.to_dict(),
        "csrf_token": new_csrf_token,
    }), 200


@auth_bp.route("/auth/logout", methods=["POST"])
@csrf_protected
@login_required
def logout():
    """End the current authenticated session and issue a fresh guest CSRF token."""
    logout_user()
    session.clear()
    return jsonify({
        "message": "Signed out successfully.",
        "csrf_token": rotate_csrf_token(),
    }), 200


@auth_bp.route("/auth/me", methods=["GET"])
@login_required
def me():
    """Return the currently signed-in user's safe profile fields."""
    return jsonify({"user": current_user.to_dict()}), 200
