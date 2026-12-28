"""
Scan REST API routes (/api/scans/*).

Guests may run QR and manual URL scans (receiving the full result immediately),
while history, viewing saved scans by ID, and deleting require authentication
and strict ownership checks to prevent IDOR vulnerabilities.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required

from app.services.qr_decoder import QRDecodeError
from app.services.scan_service import (
    ScanError,
    delete_scan_for_user,
    get_scan_for_user,
    list_user_scans,
    scan_manual_url,
    scan_qr_image,
)
from app.utils.decorators import csrf_protected
from app.utils.rate_limit import rate_limit
from app.utils.security import get_json_object

scans_bp = Blueprint("scans", __name__, url_prefix="/api/scans")


@scans_bp.route("/qr", methods=["POST"])
@rate_limit("scan_qr", "RATE_LIMIT_SCAN_MAX", "RATE_LIMIT_SCAN_WINDOW_SECONDS")
@csrf_protected
def upload_and_scan_qr():
    """Upload a QR code image (multipart field 'file'), decode, and analyse statically."""
    uploaded = request.files.get("file")
    if uploaded is None:
        return jsonify({
            "error": "missing_file",
            "message": "Please attach a QR image under the form field named 'file'.",
        }), 400

    image_bytes = uploaded.read()
    user_id = current_user.id if current_user.is_authenticated else None

    try:
        result = scan_qr_image(uploaded.filename, image_bytes, user_id=user_id)
    except (QRDecodeError, ScanError) as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code

    return jsonify(result), 201


@scans_bp.route("/url", methods=["POST"])
@rate_limit("scan_url", "RATE_LIMIT_SCAN_MAX", "RATE_LIMIT_SCAN_WINDOW_SECONDS")
@csrf_protected
def check_manual_url():
    """Secondary manual URL check using the exact same static analysis engine."""
    data = get_json_object()
    if data is None:
        return jsonify({
            "error": "invalid_json",
            "message": "Request body must be a valid JSON object.",
        }), 400

    user_id = current_user.id if current_user.is_authenticated else None
    try:
        result = scan_manual_url(data.get("url"), user_id=user_id)
    except ScanError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code

    return jsonify(result), 201


@scans_bp.route("", methods=["GET"])
@login_required
def list_my_scans():
    """Return paginated scan history for the currently signed-in user."""
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 10))
    except ValueError:
        return jsonify({
            "error": "invalid_pagination",
            "message": "Query parameters 'page' and 'per_page' must be integers.",
        }), 400

    risk_level = request.args.get("risk_level") or None
    content_type = request.args.get("content_type") or None

    data = list_user_scans(
        user_id=current_user.id,
        page=page,
        per_page=per_page,
        risk_level=risk_level,
        content_type=content_type,
    )
    return jsonify(data), 200


@scans_bp.route("/<int:scan_id>", methods=["GET"])
@login_required
def get_scan(scan_id: int):
    """Fetch a single saved scan (owner or admin only)."""
    try:
        scan = get_scan_for_user(scan_id, current_user)
    except ScanError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code
    return jsonify({"scan": scan.to_dict()}), 200


@scans_bp.route("/<int:scan_id>", methods=["DELETE"])
@csrf_protected
@login_required
def delete_scan(scan_id: int):
    """Delete a saved scan (owner or admin only)."""
    try:
        delete_scan_for_user(scan_id, current_user)
    except ScanError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code
    return jsonify({"message": "Scan deleted successfully."}), 200
