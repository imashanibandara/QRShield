"""
Health-check blueprint.

Verifies that the Flask API server is running and (when DATABASE_URL is
configured) that PostgreSQL responds to a lightweight SELECT 1 query.
Never leaks connection strings, credentials, or stack traces.
"""

from flask import Blueprint, current_app, jsonify
from sqlalchemy import text

from app.extensions import db

health_bp = Blueprint("health", __name__, url_prefix="/api")


@health_bp.route("/health", methods=["GET"])
def health_check():
    """Return service status and database connectivity."""
    db_uri = current_app.config.get("SQLALCHEMY_DATABASE_URI")

    if not db_uri:
        return jsonify({
            "status": "degraded",
            "service": "QRShield API",
            "database": "not_configured",
            "message": "Set DATABASE_URL in .env to connect to Supabase PostgreSQL.",
        }), 200

    try:
        db.session.execute(text("SELECT 1"))
        db_status = "connected"
        http_status = 200
        overall = "ok"
    except Exception:
        # Log internally on the server; return a safe generic message to clients
        current_app.logger.exception("Database health check failed")
        db.session.rollback()
        db_status = "error"
        http_status = 503
        overall = "degraded"

    return jsonify({
        "status": overall,
        "service": "QRShield API",
        "database": db_status,
    }), http_status
