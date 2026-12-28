"""
Admin REST routes (/api/admin/*).
Every endpoint strictly enforces @admin_required (401 guest, 403 non-admin).
"""

from __future__ import annotations

from flask import Blueprint, jsonify, request
from flask_login import current_user

from app.services.admin_service import (
    AdminError,
    create_threat,
    delete_threat,
    get_dashboard_stats,
    list_admin_reports,
    list_threats,
    review_report,
    update_threat,
)
from app.utils.decorators import admin_required, csrf_protected
from app.utils.security import get_json_object

admin_bp = Blueprint("admin", __name__, url_prefix="/api/admin")


@admin_bp.route("/stats", methods=["GET"])
@admin_required
def stats():
    """Return summary counts and chart series for Chart.js dashboard."""
    return jsonify(get_dashboard_stats()), 200


@admin_bp.route("/reports", methods=["GET"])
@admin_required
def admin_list_reports():
    """Return filterable report review queue."""
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 15))
    except ValueError:
        return jsonify({"error": "invalid_pagination", "message": "Page values must be integers."}), 400

    status = request.args.get("status") or None
    return jsonify(list_admin_reports(status=status, page=page, per_page=per_page)), 200


@admin_bp.route("/reports/<int:report_id>/review", methods=["PATCH"])
@csrf_protected
@admin_required
def admin_review_report(report_id: int):
    """Approve (promotes to verified_threats) or reject a pending report."""
    data = get_json_object()
    if data is None:
        return jsonify({"error": "invalid_json", "message": "Request body must be a JSON object."}), 400

    try:
        report, threat = review_report(
            report_id=report_id,
            admin_user=current_user,
            decision=data.get("decision"),
            review_note=data.get("review_note"),
            indicator_type=data.get("indicator_type"),
            severity=data.get("severity") or "High",
        )
    except AdminError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code

    return jsonify({
        "message": f"Report {report.status}.",
        "report": report.to_dict(),
        "verified_threat": threat.to_dict() if threat else None,
    }), 200


@admin_bp.route("/threats", methods=["GET"])
@admin_required
def admin_list_threats():
    """Return verified threats list."""
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 20))
    except ValueError:
        return jsonify({"error": "invalid_pagination", "message": "Page values must be integers."}), 400

    active_param = request.args.get("active")
    active_only = None
    if active_param is not None:
        active_only = active_param.strip().lower() in {"1", "true", "yes"}

    return jsonify(list_threats(page=page, per_page=per_page, active_only=active_only)), 200


@admin_bp.route("/threats", methods=["POST"])
@csrf_protected
@admin_required
def admin_create_threat():
    """Manually add a verified threat indicator."""
    data = get_json_object()
    if data is None:
        return jsonify({"error": "invalid_json", "message": "Request body must be a JSON object."}), 400

    try:
        threat = create_threat(
            admin_user=current_user,
            indicator_type=data.get("indicator_type"),
            indicator_value=data.get("indicator_value"),
            severity=data.get("severity"),
            description=data.get("description"),
        )
    except AdminError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code

    return jsonify({"message": "Verified threat added.", "threat": threat.to_dict()}), 201


@admin_bp.route("/threats/<int:threat_id>", methods=["PATCH"])
@csrf_protected
@admin_required
def admin_update_threat(threat_id: int):
    """Toggle active status or edit severity/description of a verified threat."""
    data = get_json_object()
    if data is None:
        return jsonify({"error": "invalid_json", "message": "Request body must be a JSON object."}), 400

    try:
        threat = update_threat(
            threat_id=threat_id,
            severity=data.get("severity"),
            description=data.get("description"),
            is_active=data.get("is_active"),
        )
    except AdminError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code

    return jsonify({"message": "Verified threat updated.", "threat": threat.to_dict()}), 200


@admin_bp.route("/threats/<int:threat_id>", methods=["DELETE"])
@csrf_protected
@admin_required
def admin_delete_threat(threat_id: int):
    """Remove a verified threat entry."""
    try:
        delete_threat(threat_id)
    except AdminError as err:
        return jsonify({"error": err.code, "message": err.message}), err.status_code
    return jsonify({"message": "Verified threat deleted."}), 200
