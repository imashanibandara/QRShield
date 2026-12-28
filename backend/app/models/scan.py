"""
Scan ORM model (maps to the 'scans' table in database/schema.sql).

Uses SQLAlchemy JSON with a PostgreSQL JSONB variant so the exact same model
works against Supabase PostgreSQL and in-memory SQLite during pytest.
"""

from __future__ import annotations

from sqlalchemy import CheckConstraint, func
from sqlalchemy.dialects.postgresql import JSONB

from app.extensions import db

JSONType = db.JSON().with_variant(JSONB(), "postgresql")


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    source_type = db.Column(db.String(20), nullable=False)
    content_type = db.Column(db.String(20), nullable=False)
    raw_content = db.Column(db.Text, nullable=False)
    extracted_url = db.Column(db.Text, nullable=True)
    normalized_host = db.Column(db.String(255), nullable=True, index=True)
    parsed_metadata = db.Column(JSONType, nullable=True)
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    risk_level = db.Column(db.String(10), nullable=False, index=True)
    triggered_rules = db.Column(JSONType, nullable=False, default=list)
    recommendations = db.Column(JSONType, nullable=False, default=list)
    external_intel = db.Column(JSONType, nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )

    __table_args__ = (
        CheckConstraint("source_type IN ('qr_image', 'manual_url')", name="chk_scans_source_type"),
        CheckConstraint("content_type IN ('url', 'wifi', 'payment', 'text')", name="chk_scans_content_type"),
        CheckConstraint("risk_score >= 0", name="chk_scans_risk_score"),
        CheckConstraint("risk_level IN ('Low', 'Medium', 'High')", name="chk_scans_risk_level"),
    )

    def to_dict(self) -> dict:
        """Return safe JSON representation (raw Wi-Fi passwords remain masked in metadata)."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "source_type": self.source_type,
            "content_type": self.content_type,
            "raw_content": self._safe_raw_display(),
            "extracted_url": self.extracted_url,
            "normalized_host": self.normalized_host,
            "parsed_metadata": self.parsed_metadata or {},
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "triggered_rules": self.triggered_rules or [],
            "recommendations": self.recommendations or [],
            "external_intel": self.external_intel,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def _safe_raw_display(self) -> str:
        """Avoid returning plaintext Wi-Fi passwords in API JSON."""
        if self.content_type == "wifi":
            meta = self.parsed_metadata or {}
            ssid = meta.get("ssid") or "(unknown)"
            auth = meta.get("auth_type") or "NOPASS"
            pw_label = "password present (masked)" if meta.get("password_present") else "open / no password"
            return f"Wi-Fi network '{ssid}' ({auth}, {pw_label})"
        return self.raw_content
