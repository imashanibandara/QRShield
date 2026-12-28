"""
QRShield Flask application factory.

Responsibilities:
- Create and configure the Flask app from config.py
- Initialise Flask-SQLAlchemy and Flask-Login
- Register REST API blueprints under /api/...
- Serve the frontend/ directory on the same origin as static files
- Return consistent JSON errors for /api/... routes
"""

from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

from app.extensions import db, login_manager
from app.routes.admin import admin_bp
from app.routes.auth import auth_bp
from app.routes.health import health_bp
from app.routes.reports import reports_bp
from app.routes.scans import scans_bp
from app.services.auth_service import get_user_by_id
from config import FRONTEND_DIR, get_config


def create_app(config_name: str | None = None) -> Flask:
    """Build and return a configured Flask application instance."""
    config_class = get_config(config_name)

    # Serve frontend/ directly from Flask so API + UI share the same origin
    app = Flask(
        __name__,
        static_folder=str(FRONTEND_DIR),
        static_url_path="",
    )
    app.config.from_object(config_class)

    # Initialise extensions
    if app.config.get("SQLALCHEMY_DATABASE_URI"):
        db.init_app(app)
    else:
        # Allow app boot during initial setup before .env is filled in
        app.logger.warning("DATABASE_URL is not set; database features are inactive.")

    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id: str):
        return get_user_by_id(user_id)

    # In a REST API, unauthenticated requests return 401 JSON instead of redirecting
    @login_manager.unauthorized_handler
    def handle_unauthorized():
        return jsonify({
            "error": "authentication_required",
            "message": "Please sign in to access this resource.",
        }), 401

    # Register API blueprints
    app.register_blueprint(health_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(scans_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(admin_bp)

    # Basic security headers on every response (defence in depth)
    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    # Serve frontend home page and safe static files
    @app.route("/", methods=["GET"])
    def serve_index():
        return send_from_directory(FRONTEND_DIR, "index.html")

    @app.route("/<path:filename>", methods=["GET"])
    def serve_frontend_asset(filename: str):
        # Prevent unknown /api/... paths from falling through to static serving
        if filename.startswith("api/"):
            return jsonify({
                "error": "not_found",
                "message": "API endpoint not found.",
            }), 404

        target = (Path(FRONTEND_DIR) / filename).resolve()
        frontend_root = Path(FRONTEND_DIR).resolve()
        # Guard against path traversal outside frontend/
        if frontend_root not in target.parents or not target.is_file():
            return jsonify({
                "error": "not_found",
                "message": "Resource not found.",
            }), 404

        return send_from_directory(FRONTEND_DIR, filename)

    # Consistent JSON error handlers for API routes
    @app.errorhandler(404)
    def not_found_error(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "not_found", "message": "Endpoint not found."}), 404
        return error

    @app.errorhandler(413)
    def payload_too_large_error(_error):
        max_mb = app.config.get("MAX_UPLOAD_SIZE_MB", 5)
        return jsonify({
            "error": "file_too_large",
            "message": f"Uploaded file exceeds the {max_mb} MB limit.",
        }), 413

    @app.errorhandler(500)
    def internal_server_error(_error):
        if request.path.startswith("/api/"):
            return jsonify({
                "error": "server_error",
                "message": "An unexpected server error occurred.",
            }), 500
        return "Internal Server Error", 500

    return app
