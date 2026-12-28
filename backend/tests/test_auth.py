"""
Phase 2 automated tests: authentication, CSRF, password hashing, RBAC, rate limit.
"""

from __future__ import annotations

from app.extensions import db
from app.models.user import User


def _headers(csrf_token: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf_token}


def test_register_success_and_prevents_role_escalation(app, client, csrf_token):
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": "  Nimali Perera  ",
            "email": "Nimali@Example.COM",
            "password": "Password123",
            "role": "admin",  # Attacker tries to self-assign admin
        },
        headers=_headers(csrf_token),
    )

    assert resp.status_code == 201
    data = resp.get_json()
    assert data["user"]["email"] == "nimali@example.com"
    assert data["user"]["full_name"] == "Nimali Perera"
    assert data["user"]["role"] == "user"
    assert "password_hash" not in data["user"]
    assert data["csrf_token"]  # Rotated token returned

    # Verify password is stored hashed, never plaintext
    with app.app_context():
        saved = db.session.query(User).filter_by(email="nimali@example.com").one()
        assert saved.password_hash != "Password123"
        assert saved.check_password("Password123") is True
        assert saved.check_password("WrongPass123") is False


def test_register_rejects_missing_csrf(client):
    resp = client.post(
        "/api/auth/register",
        json={
            "full_name": "No CSRF",
            "email": "nocsrf@example.com",
            "password": "Password123",
        },
    )
    assert resp.status_code == 403
    assert resp.get_json()["error"] == "csrf_invalid"


def test_register_rejects_duplicate_and_weak_inputs(client, csrf_token, create_user):
    create_user(email="taken@example.com")

    dup = client.post(
        "/api/auth/register",
        json={"full_name": "Dup User", "email": "taken@example.com", "password": "Password123"},
        headers=_headers(csrf_token),
    )
    assert dup.status_code == 409

    weak = client.post(
        "/api/auth/register",
        json={"full_name": "Weak User", "email": "weak@example.com", "password": "short"},
        headers=_headers(csrf_token),
    )
    assert weak.status_code == 400
    assert weak.get_json()["error"] == "weak_password"

    bad_email = client.post(
        "/api/auth/register",
        json={"full_name": "Bad Email", "email": "not-an-email", "password": "Password123"},
        headers=_headers(csrf_token),
    )
    assert bad_email.status_code == 400
    assert bad_email.get_json()["error"] == "invalid_email"


def test_login_me_and_logout_flow(client, csrf_token, create_user):
    create_user(email="user@example.com", password="Password123")

    # /me before login -> 401
    assert client.get("/api/auth/me").status_code == 401

    # Login success
    login_resp = client.post(
        "/api/auth/login",
        json={"email": "USER@example.com", "password": "Password123"},
        headers=_headers(csrf_token),
    )
    assert login_resp.status_code == 200
    new_token = login_resp.get_json()["csrf_token"]
    assert new_token != csrf_token  # CSRF token rotated on login

    # /me after login -> 200
    me_resp = client.get("/api/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.get_json()["user"]["email"] == "user@example.com"
    assert "password_hash" not in me_resp.get_json()["user"]

    # Logout using OLD token must fail (token rotation check)
    assert client.post("/api/auth/logout", headers=_headers(csrf_token)).status_code == 403

    # Logout using NEW rotated token succeeds
    logout_resp = client.post("/api/auth/logout", headers=_headers(new_token))
    assert logout_resp.status_code == 200
    assert client.get("/api/auth/me").status_code == 401


def test_login_generic_error_and_disabled_account(client, csrf_token, create_user):
    create_user(email="active@example.com", password="Password123", active=True)
    create_user(email="disabled@example.com", password="Password123", active=False)

    unknown_resp = client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": "Password123"},
        headers=_headers(csrf_token),
    )
    wrong_pw_resp = client.post(
        "/api/auth/login",
        json={"email": "active@example.com", "password": "WrongPassword1"},
        headers=_headers(csrf_token),
    )
    assert unknown_resp.status_code == 401
    assert wrong_pw_resp.status_code == 401
    # Identical generic message prevents account enumeration
    assert unknown_resp.get_json()["message"] == wrong_pw_resp.get_json()["message"]

    disabled_resp = client.post(
        "/api/auth/login",
        json={"email": "disabled@example.com", "password": "Password123"},
        headers=_headers(csrf_token),
    )
    assert disabled_resp.status_code == 403
    assert disabled_resp.get_json()["error"] == "account_disabled"


def test_admin_required_blocks_regular_user_and_allows_admin(client, csrf_token, create_user):
    create_user(email="member@example.com", password="Password123", role="user")
    create_user(email="admin@example.com", password="Password123", role="admin")

    # Unauthenticated -> 401
    assert client.get("/api/_test/admin-only").status_code == 401

    # Regular user -> 403
    r1 = client.post(
        "/api/auth/login",
        json={"email": "member@example.com", "password": "Password123"},
        headers=_headers(csrf_token),
    )
    assert client.get("/api/_test/admin-only").status_code == 403

    # Admin -> 200
    r2 = client.post(
        "/api/auth/login",
        json={"email": "admin@example.com", "password": "Password123"},
        headers=_headers(r1.get_json()["csrf_token"]),
    )
    assert r2.status_code == 200
    assert client.get("/api/_test/admin-only").status_code == 200


def test_login_rate_limiting(app, client, csrf_token):
    app.config["RATE_LIMIT_AUTH_MAX"] = 2
    app.config["RATE_LIMIT_AUTH_WINDOW_SECONDS"] = 60

    for _ in range(2):
        r = client.post(
            "/api/auth/login",
            json={"email": "nobody@example.com", "password": "WrongPassword1"},
            headers=_headers(csrf_token),
        )
        assert r.status_code == 401

    blocked = client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": "WrongPassword1"},
        headers=_headers(csrf_token),
    )
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
    assert blocked.get_json()["error"] == "rate_limit_exceeded"
