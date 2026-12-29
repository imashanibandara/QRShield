"""
QRShield configuration module.

All environment-driven settings live here so the rest of the application
never reads raw secrets or scatters magic numbers across route files.
"""

from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

# Base directories
BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"

# Load variables from qrshield/.env if present (never overrides real OS env vars)
load_dotenv(PROJECT_ROOT / ".env")


def _normalize_database_url(raw_url: str | None) -> str | None:
    """Use the explicit psycopg2 driver (matches psycopg2-binary in requirements.txt) on SQLAlchemy 2.1+."""
    if not raw_url:
        return None
    if raw_url.startswith("postgres://"):
        return raw_url.replace("postgres://", "postgresql+psycopg2://", 1)
    if raw_url.startswith("postgresql://"):
        return raw_url.replace("postgresql://", "postgresql+psycopg2://", 1)
    return raw_url


def _to_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class BaseConfig:
    """Shared settings across development, testing, and production."""

    # Flask security key (must be set to a strong random value in .env)
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-me-in-env")

    # Database (Supabase PostgreSQL via Session pooler)
    SQLALCHEMY_DATABASE_URI = _normalize_database_url(os.getenv("DATABASE_URL"))
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Keep pooled connections healthy against idle disconnects from cloud Postgres
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 300,
    }

    # Session cookie hardening (same-origin Flask serving frontend/)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _to_bool(os.getenv("SESSION_COOKIE_SECURE"), False)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"

    # Upload limits (protects server memory against oversized image uploads)
    MAX_UPLOAD_SIZE_MB = int(os.getenv("MAX_UPLOAD_SIZE_MB", "5"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_SIZE_MB * 1024 * 1024

    # Simple rate-limiting settings (used in Phase 2+)
    RATE_LIMIT_AUTH_MAX = int(os.getenv("RATE_LIMIT_AUTH_MAX", "10"))
    RATE_LIMIT_AUTH_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_AUTH_WINDOW_SECONDS", "60"))
    RATE_LIMIT_SCAN_MAX = int(os.getenv("RATE_LIMIT_SCAN_MAX", "20"))
    RATE_LIMIT_SCAN_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_SCAN_WINDOW_SECONDS", "60"))

    # Optional external threat-intelligence APIs (Phase 8 - OFF by default)
    ENABLE_EXTERNAL_APIS = _to_bool(os.getenv("ENABLE_EXTERNAL_APIS"), False)
    GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

    # Never sort JSON keys alphabetically so API payloads remain easy to read
    JSON_SORT_KEYS = False


class DevelopmentConfig(BaseConfig):
    DEBUG = True


class TestingConfig(BaseConfig):
    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {}
    SECRET_KEY = "test-secret-key"


class ProductionConfig(BaseConfig):
    DEBUG = False
    SESSION_COOKIE_SECURE = True


CONFIG_BY_NAME = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(config_name: str | None = None):
    """Return the config class matching FLASK_ENV or an explicit override."""
    env_name = (config_name or os.getenv("FLASK_ENV") or "development").lower()
    return CONFIG_BY_NAME.get(env_name, DevelopmentConfig)
