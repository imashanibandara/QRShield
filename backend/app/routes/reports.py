"""
User threat reporting REST routes (/api/reports/*).
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required

from app.services.report_service import (
    ReportError,
    get_report_for_user,
    list_user_reports,
    submit_report,
)
from app.utils.decorators import csrf_protected
from app.utils.rate_limit import rate_limit
from app.utils.security import get_json_object

reports_bp = Blueprint("reports", __name__, url_prefix="/api/reports")


@reports_bp.route("", methods=["POST"])
@rate_limit("report_submit", "RATE_LIMIT_SCAN_MAX", "RATE_LIMIT_SCAN_WINDOW_SECONDS")
@csrf_protected
@login_required
def create_report():
    """Submit a suspicious QR code or URL for admin review."""
    data = get_json_object()
    if data is None:
        return jsonify({
            "error": "invalid_json",
            "message": "Request body must be a valid JSON object.",
        }), 400

    try:
        report = submit_report(
            user=current_user,
            scan_id=data.get("scan_id"),
            content_type=data.get("content_type"),
            submitted_value=data.get("submitted_value"),
            reason=data.get("reason"),
        )
    except ReportError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code

    return jsonify({
        "message": "Report submitted for administrator review.",
        "report": report.to_dict(),
    }), 201


@reports_bp.route("/mine", methods=["GET"])
@login_required
def list_my_reports():
    """Return paginated reports submitted by the currently signed-in user."""
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 10))
    except ValueError:
        return jsonify({"error": "invalid_pagination", "message": "Page values must be integers."}), 400

    return jsonify(list_user_reports(current_user.id, page=page, per_page=per_page)), 200


@reports_bp.route("/<int:report_id>", methods=["GET"])
@login_required
def get_report(report_id: int):
    """Fetch a single report (reporter or admin only)."""
    try:
        report = get_report_for_user(report_id, current_user)
    except ReportError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code
    return jsonify({"report": report.to_dict()}), 200
