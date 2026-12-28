"""
Shared pytest fixtures for QRShield backend tests.

Uses an isolated in-memory SQLite database (TestingConfig) so tests run fast
and never touch your Supabase database.
"""

from __future__ import annotations

import pytest

from app import create_app
from app.extensions import db
from app.models.user import User
from app.utils.decorators import admin_required
from app.utils.rate_limit import limiter


@pytest.fixture()
def app():
    limiter.reset()
    application = create_app("testing")

    # Test-only route for verifying the admin_required decorator in Phase 2
    @application.route("/api/_test/admin-only", methods=["GET"])
    @admin_required
    def _admin_only_probe():
        return {"ok": True}, 200

    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()
    limiter.reset()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def csrf_token(client):
    """Fetch a valid session-bound CSRF token for the test client."""
    resp = client.get("/api/csrf-token")
    assert resp.status_code == 200
    return resp.get_json()["csrf_token"]


@pytest.fixture()
def create_user(app):
    """Helper factory to insert users directly for test setup."""
    def _make_user(
        email: str = "student@example.com",
        full_name: str = "Test Student",
        password: str = "SafePass123",
        role: str = "user",
        active: bool = True,
    ) -> User:
        with app.app_context():
            user = User(
                email=email.lower(),
                full_name=full_name,
                role=role,
                active=active,
            )
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            return db.session.get(User, user.id)
    return _make_user
