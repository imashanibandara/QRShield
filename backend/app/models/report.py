"""
Report ORM model (maps to the 'reports' table in database/schema.sql).

Users submit suspicious QR payloads or URLs. Admins review each report and
either approve (promoting it into verified_threats) or reject it.
"""

from __future__ import annotations

from sqlalchemy import CheckConstraint, func

from app.extensions import db


class Report(db.Model):
    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    reporter_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    content_type = db.Column(db.String(20), nullable=False)
    submitted_value = db.Column(db.Text, nullable=False)
    normalized_value = db.Column(db.Text, nullable=False, index=True)
    reason = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(16), nullable=False, default="pending", index=True)
    reviewed_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    review_note = db.Column(db.Text, nullable=True)
    reviewed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    __table_args__ = (
        CheckConstraint("content_type IN ('url', 'wifi', 'payment', 'text')", name="chk_reports_content_type"),
        CheckConstraint("status IN ('pending', 'approved', 'rejected')", name="chk_reports_status"),
        CheckConstraint("LENGTH(TRIM(reason)) >= 5", name="chk_reports_reason_nonempty"),
    )

    def to_dict(self, include_reporter: bool = False, reporter_info: dict | None = None) -> dict:
        data = {
            "id": self.id,
            "scan_id": self.scan_id,
            "reporter_id": self.reporter_id,
            "content_type": self.content_type,
            "submitted_value": self.submitted_value,
            "normalized_value": self.normalized_value,
            "reason": self.reason,
            "status": self.status,
            "reviewed_by": self.reviewed_by,
            "review_note": self.review_note,
            "reviewed_at": self.reviewed_at.isoformat() if self.reviewed_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
        if include_reporter and reporter_info:
            data["reporter"] = reporter_info
        return data
