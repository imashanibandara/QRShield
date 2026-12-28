"""
VerifiedThreat ORM model (maps to 'verified_threats' in database/schema.sql).

Only admin-approved entries live here and trigger rule TI-01 during live scans.
"""

from __future__ import annotations

from sqlalchemy import CheckConstraint, func

from app.extensions import db


class VerifiedThreat(db.Model):
    __tablename__ = "verified_threats"

    id = db.Column(db.Integer, primary_key=True)
    indicator_type = db.Column(db.String(24), nullable=False)
    indicator_value = db.Column(db.Text, nullable=False)
    normalized_indicator = db.Column(db.Text, nullable=False, unique=True, index=True)
    severity = db.Column(db.String(10), nullable=False, default="High")
    description = db.Column(db.Text, nullable=False)
    source_report_id = db.Column(db.Integer, db.ForeignKey("reports.id", ondelete="SET NULL"), nullable=True)
    approved_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        CheckConstraint(
            "indicator_type IN ('url', 'domain', 'payment_payload', 'text')",
            name="chk_threats_indicator_type",
        ),
        CheckConstraint("severity IN ('Medium', 'High')", name="chk_threats_severity"),
    )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "indicator_type": self.indicator_type,
            "indicator_value": self.indicator_value,
            "normalized_indicator": self.normalized_indicator,
            "severity": self.severity,
            "description": self.description,
            "source_report_id": self.source_report_id,
            "approved_by": self.approved_by,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
