"""
Phase 4 API tests: /api/scans/qr, /api/scans/url, history, ownership/IDOR, verified_threats.
"""

from __future__ import annotations

import io

import cv2
import numpy as np

from app.extensions import db
from app.models.scan import Scan
from app.models.verified_threat import VerifiedThreat


def _headers(token: str) -> dict[str, str]:
    return {"X-CSRF-Token": token}


def _blank_png_bytes() -> bytes:
    img = np.full((240, 240, 3), 255, dtype=np.uint8)
    ok, buf = cv2.imencode(".png", img)
    assert ok
    return buf.tobytes()


def test_manual_url_scan_guest_and_csrf_enforced(client, csrf_token):
    # Missing CSRF -> 403
    assert client.post("/api/scans/url", json={"url": "https://example.com"}).status_code == 403

    # Valid guest scan -> 201 with full result immediately
    resp = client.post(
        "/api/scans/url",
        json={"url": "http://192.168.0.1/login/verify"},
        headers=_headers(csrf_token),
    )
    assert resp.status_code == 201
    scan = resp.get_json()["scan"]
    assert scan["source_type"] == "manual_url"
    assert scan["content_type"] == "url"
    assert scan["risk_level"] == "High"
    assert scan["user_id"] is None
    assert scan["triggered_rules"]

    # Guests cannot fetch saved scan by ID (prevents enumerating others' scans)
    assert client.get(f"/api/scans/{scan['id']}").status_code == 401


def test_manual_url_rejects_non_url_text(client, csrf_token):
    resp = client.post(
        "/api/scans/url",
        json={"url": "just plain words"},
        headers=_headers(csrf_token),
    )
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "not_a_url"


def test_qr_upload_missing_and_invalid_and_multi_qr(monkeypatch, client, csrf_token):
    # Missing 'file' field
    r_missing = client.post("/api/scans/qr", data={}, headers=_headers(csrf_token))
    assert r_missing.status_code == 400

    # Wrong extension
    r_ext = client.post(
        "/api/scans/qr",
        data={"file": (io.BytesIO(b"hello"), "notes.txt")},
        headers=_headers(csrf_token),
        content_type="multipart/form-data",
    )
    assert r_ext.status_code == 400
    assert r_ext.get_json()["error"] == "invalid_file_type"

    # Simulated multi-QR decode (including a Wi-Fi QR to check password masking!)
    class FakeDetector:
        def detectAndDecodeMulti(self, _img):
            return (
                True,
                (
                    "https://bit.ly/demoLink",
                    "WIFI:T:WPA;S:CampusNet;P:TopSecretWiFi;;",
                ),
                None,
                None,
            )

        def detectAndDecode(self, _img):
            return "", None, None

    monkeypatch.setattr(cv2, "QRCodeDetector", FakeDetector)

    r_ok = client.post(
        "/api/scans/qr",
        data={"file": (io.BytesIO(_blank_png_bytes()), "multi.png")},
        headers=_headers(csrf_token),
        content_type="multipart/form-data",
    )
    assert r_ok.status_code == 201
    payload = r_ok.get_json()
    assert payload["multiple_detected"] is True
    assert payload["scan"]["extracted_url"] == "https://bit.ly/demoLink"
    assert len(payload["additional_scans"]) == 1
    assert "TopSecretWiFi" not in str(payload)


def test_wifi_password_never_stored_in_db(app, monkeypatch, client, csrf_token):
    class FakeDetector:
        def detectAndDecodeMulti(self, _img):
            return True, ("WIFI:T:WPA;S:HomeWiFi;P:NeverStoreMe123;;",), None, None

        def detectAndDecode(self, _img):
            return "", None, None

    monkeypatch.setattr(cv2, "QRCodeDetector", FakeDetector)

    resp = client.post(
        "/api/scans/qr",
        data={"file": (io.BytesIO(_blank_png_bytes()), "wifi.png")},
        headers=_headers(csrf_token),
        content_type="multipart/form-data",
    )
    assert resp.status_code == 201
    scan_id = resp.get_json()["scan"]["id"]

    with app.app_context():
        saved = db.session.get(Scan, scan_id)
        assert "NeverStoreMe123" not in saved.raw_content
        assert "NeverStoreMe123" not in str(saved.parsed_metadata)


def test_history_ownership_idor_and_delete(client, csrf_token, create_user):
    alice = create_user(email="alice@example.com", password="Password123")
    create_user(email="bob@example.com", password="Password123")
    create_user(email="admin@example.com", password="Password123", role="admin")

    # Alice logs in and runs a scan
    r_alice = client.post(
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "Password123"},
        headers=_headers(csrf_token),
    )
    alice_token = r_alice.get_json()["csrf_token"]
    s_resp = client.post(
        "/api/scans/url",
        json={"url": "https://university.example/home"},
        headers=_headers(alice_token),
    )
    assert s_resp.status_code == 201
    scan_id = s_resp.get_json()["scan"]["id"]
    assert s_resp.get_json()["scan"]["user_id"] == alice.id

    # Alice sees her scan in history
    hist = client.get("/api/scans")
    assert hist.status_code == 200
    assert hist.get_json()["pagination"]["total"] == 1

    # Bob logs in and tries to view/delete Alice's scan -> 403 Forbidden
    r_bob = client.post(
        "/api/auth/login",
        json={"email": "bob@example.com", "password": "Password123"},
        headers=_headers(alice_token),
    )
    bob_token = r_bob.get_json()["csrf_token"]
    assert client.get(f"/api/scans/{scan_id}").status_code == 403
    assert client.delete(f"/api/scans/{scan_id}", headers=_headers(bob_token)).status_code == 403
    assert client.get("/api/scans").get_json()["pagination"]["total"] == 0

    # Admin can view and delete the scan
    r_admin = client.post(
        "/api/auth/login",
        json={"email": "admin@example.com", "password": "Password123"},
        headers=_headers(bob_token),
    )
    admin_token = r_admin.get_json()["csrf_token"]
    assert client.get(f"/api/scans/{scan_id}").status_code == 200
    assert client.delete(f"/api/scans/{scan_id}", headers=_headers(admin_token)).status_code == 200
    assert client.get(f"/api/scans/{scan_id}").status_code == 404


def test_verified_threat_in_db_triggers_ti_01(app, client, csrf_token, create_user):
    admin = create_user(email="threatadmin@example.com", password="Password123", role="admin")
    with app.app_context():
        db.session.add(
            VerifiedThreat(
                indicator_type="domain",
                indicator_value="phish-demo.example",
                normalized_indicator="phish-demo.example",
                severity="High",
                description="Known synthetic phishing domain.",
                approved_by=admin.id,
                is_active=True,
            )
        )
        db.session.commit()

    resp = client.post(
        "/api/scans/url",
        json={"url": "https://login.phish-demo.example/start"},
        headers=_headers(csrf_token),
    )
    assert resp.status_code == 201
    scan = resp.get_json()["scan"]
    assert scan["risk_level"] == "High"
    assert any(r["rule_id"] == "TI-01" for r in scan["triggered_rules"])
