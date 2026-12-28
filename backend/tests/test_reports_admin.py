"""
Phase 6 tests: user threat reporting, admin approval -> verified_threats loop,
rejection isolation, RBAC enforcement, and dashboard stats.
"""

from __future__ import annotations


def _headers(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token}


def test_admin_endpoints_block_guests_and_regular_users(client, csrf_token, create_user):
    create_user(email="normal@example.com", password="Password123", role="user")

    assert client.get("/api/admin/stats").status_code == 401
    assert client.get("/api/admin/reports").status_code == 401
    assert client.get("/api/admin/threats").status_code == 401

    login = client.post(
        "/api/auth/login",
        json={"email": "normal@example.com", "password": "Password123"},
        headers=_headers(csrf_token),
    )
    assert login.status_code == 200
    assert client.get("/api/admin/stats").status_code == 403
    assert client.get("/api/admin/reports").status_code == 403
    assert client.get("/api/admin/threats").status_code == 403


def test_approve_report_promotes_to_verified_threats_and_warns_others(client, csrf_token, create_user):
    create_user(email="reporter@example.com", password="Password123", role="user")
    create_user(email="admin@example.com", password="Password123", role="admin")

    # 1. Reporter logs in and submits a suspicious URL report
    r_user = client.post(
        "/api/auth/login",
        json={"email": "reporter@example.com", "password": "Password123"},
        headers=_headers(csrf_token),
    )
    user_token = r_user.get_json()["csrf_token"]

    rep_resp = client.post(
        "/api/reports",
        json={
            "content_type": "url",
            "submitted_value": "https://campus-fake-demo.example/portal",
            "reason": "QR sticker placed on campus noticeboard asking for passwords.",
        },
        headers=_headers(user_token),
    )
    assert rep_resp.status_code == 201
    report_id = rep_resp.get_json()["report"]["id"]

    # Duplicate pending report from same user -> 409
    dup = client.post(
        "/api/reports",
        json={
            "content_type": "url",
            "submitted_value": "https://campus-fake-demo.example/portal/",
            "reason": "Submitting again.",
        },
        headers=_headers(user_token),
    )
    assert dup.status_code == 409

    # Before approval, scanning the domain does NOT trigger TI-01
    pre_scan = client.post(
        "/api/scans/url",
        json={"url": "https://campus-fake-demo.example/home"},
        headers=_headers(user_token),
    )
    assert pre_scan.status_code == 201
    assert not any(r["rule_id"] == "TI-01" for r in pre_scan.get_json()["scan"]["triggered_rules"])

    # 2. Admin approves the report
    r_admin = client.post(
        "/api/auth/login",
        json={"email": "admin@example.com", "password": "Password123"},
        headers=_headers(user_token),
    )
    admin_token = r_admin.get_json()["csrf_token"]

    review = client.patch(
        f"/api/admin/reports/{report_id}/review",
        json={"decision": "approved", "review_note": "Confirmed phishing sticker.", "severity": "High"},
        headers=_headers(admin_token),
    )
    assert review.status_code == 200
    assert review.get_json()["verified_threat"]["normalized_indicator"] == "campus-fake-demo.example"

    # Re-reviewing finalized report -> 409
    again = client.patch(
        f"/api/admin/reports/{report_id}/review",
        json={"decision": "rejected"},
        headers=_headers(admin_token),
    )
    assert again.status_code == 409

    # 3. After approval, future scans warn immediately via TI-01!
    post_scan = client.post(
        "/api/scans/url",
        json={"url": "https://campus-fake-demo.example/home"},
        headers=_headers(admin_token),
    )
    assert post_scan.status_code == 201
    post_data = post_scan.get_json()["scan"]
    assert post_data["risk_level"] == "High"
    assert any(r["rule_id"] == "TI-01" for r in post_data["triggered_rules"])

    # 4. Stats endpoint reflects counts and 14-day series
    stats = client.get("/api/admin/stats").get_json()
    assert stats["totals"]["approved_reports"] == 1
    assert stats["totals"]["active_verified_threats"] == 1
    assert len(stats["daily_scans"]) == 14


def test_rejected_report_does_not_create_verified_threat(client, csrf_token, create_user):
    create_user(email="u2@example.com", password="Password123", role="user")
    create_user(email="a2@example.com", password="Password123", role="admin")

    r_user = client.post(
        "/api/auth/login",
        json={"email": "u2@example.com", "password": "Password123"},
        headers=_headers(csrf_token),
    )
    u_token = r_user.get_json()["csrf_token"]
    rep = client.post(
        "/api/reports",
        json={
            "content_type": "url",
            "submitted_value": "https://legit-site.example/info",
            "reason": "False alarm test report.",
        },
        headers=_headers(u_token),
    )
    report_id = rep.get_json()["report"]["id"]

    r_admin = client.post(
        "/api/auth/login",
        json={"email": "a2@example.com", "password": "Password123"},
        headers=_headers(u_token),
    )
    a_token = r_admin.get_json()["csrf_token"]

    rej = client.patch(
        f"/api/admin/reports/{report_id}/review",
        json={"decision": "rejected", "review_note": "Genuine site."},
        headers=_headers(a_token),
    )
    assert rej.status_code == 200
    assert rej.get_json()["verified_threat"] is None

    scan = client.post(
        "/api/scans/url",
        json={"url": "https://legit-site.example/info"},
        headers=_headers(a_token),
    )
    assert not any(r["rule_id"] == "TI-01" for r in scan.get_json()["scan"]["triggered_rules"])
    assert client.get("/api/admin/threats").get_json()["pagination"]["total"] == 0
