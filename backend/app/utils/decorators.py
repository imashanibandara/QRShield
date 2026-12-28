"""
Route protection decorators for CSRF and role-based access control (RBAC).
"""

from __future__ import annotations

from functools import wraps

from flask import jsonify, request
from flask_login import current_user

from app.utils.security import is_valid_csrf_token

_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def csrf_protected(view_func):
    """Require a valid X-CSRF-Token header on state-changing HTTP methods."""
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if request.method in _UNSAFE_METHODS and not is_valid_csrf_token():
            return jsonify({
                "error": "csrf_invalid",
                "message": "Missing or invalid CSRF token. Refresh the token via /api/csrf-token.",
            }), 403
        return view_func(*args, **kwargs)
    return wrapper


def admin_required(view_func):
    """Allow access only to authenticated users with role == 'admin'."""
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return jsonify({
                "error": "authentication_required",
                "message": "Please sign in to access this resource.",
            }), 401
        if not getattr(current_user, "is_admin", False):
            return jsonify({
                "error": "forbidden",
                "message": "Administrator privileges are required.",
            }), 403
        return view_func(*args, **kwargs)
    return wrapper
