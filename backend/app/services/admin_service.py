"""
Admin service: dashboard analytics, report approval/rejection queue,
and verified_threats CRUD.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.report import Report
from app.models.scan import Scan
from app.models.user import User
from app.models.verified_threat import VerifiedThreat
from app.services.report_service import extract_host_from_url, normalize_report_value

VALID_INDICATOR_TYPES = {"url", "domain", "payment_payload", "text"}
VALID_SEVERITIES = {"Medium", "High"}


class AdminError(Exception):
    """Domain error with safe JSON error code and HTTP status code."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def get_dashboard_stats() -> dict:
    """Aggregate metrics and 14-day series for the Chart.js admin dashboard."""
    scans = Scan.query.with_entities(
        Scan.risk_level, Scan.content_type, Scan.source_type, Scan.created_at
    ).all()

    risk_dist = {"Low": 0, "Medium": 0, "High": 0}
    content_dist = {"url": 0, "payment": 0, "wifi": 0, "text": 0}
    source_dist = {"qr_image": 0, "manual_url": 0}

    today = datetime.now(timezone.utc).date()
    days_window = [today - timedelta(days=offset) for offset in range(13, -1, -1)]
    daily_map: dict[date, dict] = {
        d: {"date": d.isoformat(), "count": 0, "high_risk": 0} for d in days_window
    }

    for risk_level, content_type, source_type, created_at in scans:
        if risk_level in risk_dist:
            risk_dist[risk_level] += 1
        if content_type in content_dist:
            content_dist[content_type] += 1
        if source_type in source_dist:
            source_dist[source_type] += 1

        if created_at is not None:
            scan_day = created_at.date()
            if scan_day in daily_map:
                daily_map[scan_day]["count"] += 1
                if risk_level == "High":
                    daily_map[scan_day]["high_risk"] += 1

    recent_rows = (
        Scan.query.order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(8)
        .all()
    )

    return {
        "totals": {
            "total_scans": len(scans),
            "high_risk_scans": risk_dist["High"],
            "medium_risk_scans": risk_dist["Medium"],
            "low_risk_scans": risk_dist["Low"],
            "pending_reports": Report.query.filter_by(status="pending").count(),
            "approved_reports": Report.query.filter_by(status="approved").count(),
            "rejected_reports": Report.query.filter_by(status="rejected").count(),
            "active_verified_threats": VerifiedThreat.query.filter_by(is_active=True).count(),
            "total_users": User.query.count(),
        },
        "risk_distribution": risk_dist,
        "content_type_distribution": content_dist,
        "source_distribution": source_dist,
        "daily_scans": [daily_map[d] for d in days_window],
        "recent_scans": [row.to_dict() for row in recent_rows],
    }


def list_admin_reports(status: str | None = None, page: int = 1, per_page: int = 15) -> dict:
    page = max(1, page)
    per_page = max(1, min(50, per_page))

    query = Report.query
    if status in {"pending", "approved", "rejected"}:
        query = query.filter_by(status=status)

    query = query.order_by(Report.created_at.desc(), Report.id.desc())
    total = query.count()
    items = query.offset((page - 1) * per_page).limit(per_page).all()

    reporter_ids = {r.reporter_id for r in items}
    users_by_id = {}
    if reporter_ids:
        users_by_id = {
            u.id: {"id": u.id, "full_name": u.full_name, "email": u.email}
            for u in User.query.filter(User.id.in_(reporter_ids)).all()
        }

    return {
        "reports": [
            r.to_dict(include_reporter=True, reporter_info=users_by_id.get(r.reporter_id))
            for r in items
        ],
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total,
            "pages": max(1, (total + per_page - 1) // per_page),
        },
    }


def _normalize_threat_indicator(indicator_type: str, raw_value: str) -> str:
    cleaned = raw_value.strip()
    if indicator_type == "domain":
        extracted = extract_host_from_url(cleaned) if ("/" in cleaned or "://" in cleaned) else cleaned.lower().rstrip(".")
        return extracted or cleaned.lower().rstrip(".")
    if indicator_type == "url":
        return normalize_report_value("url", cleaned)
    return cleaned.lower().rstrip("/")


def review_report(
    report_id: int,
    admin_user: User,
    decision: str | None,
    review_note: str | None = None,
    indicator_type: str | None = None,
    severity: str = "High",
) -> tuple[Report, VerifiedThreat | None]:
    """
    Approve or reject a pending report.
    Only approved reports are promoted to verified_threats to warn future users.
    """
    report = db.session.get(Report, report_id)
    if not report:
        raise AdminError("report_not_found", "Report not found.", 404)
    if report.status != "pending":
        raise AdminError("already_reviewed", f"This report was already {report.status}.", 409)

    clean_decision = (decision or "").strip().lower()
    if clean_decision not in {"approved", "rejected"}:
        raise AdminError("invalid_decision", "Decision must be 'approved' or 'rejected'.", 400)

    clean_note = (review_note or "").strip()[:1000] or None
    report.status = clean_decision
    report.reviewed_by = admin_user.id
    report.review_note = clean_note
    report.reviewed_at = datetime.now(timezone.utc)

    created_threat = None
    if clean_decision == "approved":
        sev = severity if severity in VALID_SEVERITIES else "High"
        if indicator_type in VALID_INDICATOR_TYPES:
            ind_type = indicator_type
        elif report.content_type == "url":
            ind_type = "domain"
        elif report.content_type == "payment":
            ind_type = "payment_payload"
        else:
            ind_type = "text"

        raw_indicator = report.submitted_value
        if ind_type == "domain":
            extracted_host = extract_host_from_url(report.submitted_value)
            if extracted_host:
                raw_indicator = extracted_host

        norm_ind = _normalize_threat_indicator(ind_type, raw_indicator)
        existing = VerifiedThreat.query.filter_by(normalized_indicator=norm_ind).first()
        if existing:
            existing.is_active = True
            existing.severity = sev
            existing.description = clean_note or report.reason
            created_threat = existing
        else:
            created_threat = VerifiedThreat(
                indicator_type=ind_type,
                indicator_value=raw_indicator,
                normalized_indicator=norm_ind,
                severity=sev,
                description=clean_note or report.reason,
                source_report_id=report.id,
                approved_by=admin_user.id,
                is_active=True,
            )
            db.session.add(created_threat)

    db.session.commit()
    return report, created_threat


def list_threats(page: int = 1, per_page: int = 20, active_only: bool | None = None) -> dict:
    page = max(1, page)
    per_page = max(1, min(100, per_page))

    query = VerifiedThreat.query
    if active_only is not None:
        query = query.filter_by(is_active=active_only)
    query = query.order_by(VerifiedThreat.created_at.desc(), VerifiedThreat.id.desc())

    total = query.count()
    items = query.offset((page - 1) * per_page).limit(per_page).all()

    return {
        "threats": [t.to_dict() for t in items],
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total,
            "pages": max(1, (total + per_page - 1) // per_page),
        },
    }


def create_threat(
    admin_user: User,
    indicator_type: str | None,
    indicator_value: str | None,
    severity: str | None,
    description: str | None,
) -> VerifiedThreat:
    ind_type = (indicator_type or "").strip().lower()
    if ind_type not in VALID_INDICATOR_TYPES:
        raise AdminError("invalid_indicator_type", "Indicator type must be url, domain, payment_payload, or text.", 400)
    if not isinstance(indicator_value, str) or not indicator_value.strip():
        raise AdminError("invalid_indicator", "Indicator value is required.", 400)
    sev = (severity or "High").strip().capitalize()
    if sev not in VALID_SEVERITIES:
        raise AdminError("invalid_severity", "Severity must be Medium or High.", 400)
    if not isinstance(description, str) or len(description.strip()) < 5:
        raise AdminError("invalid_description", "Description must be at least 5 characters.", 400)

    clean_val = indicator_value.strip()
    norm_ind = _normalize_threat_indicator(ind_type, clean_val)
    if VerifiedThreat.query.filter_by(normalized_indicator=norm_ind).first():
        raise AdminError("threat_exists", "This indicator already exists in verified threats.", 409)

    threat = VerifiedThreat(
        indicator_type=ind_type,
        indicator_value=clean_val,
        normalized_indicator=norm_ind,
        severity=sev,
        description=description.strip(),
        approved_by=admin_user.id,
        is_active=True,
    )
    db.session.add(threat)
    try:
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise AdminError("threat_exists", "This indicator already exists in verified threats.", 409) from exc
    return threat


def update_threat(
    threat_id: int,
    severity: str | None = None,
    description: str | None = None,
    is_active: bool | None = None,
) -> VerifiedThreat:
    threat = db.session.get(VerifiedThreat, threat_id)
    if not threat:
        raise AdminError("threat_not_found", "Verified threat not found.", 404)

    if severity is not None:
        sev = severity.strip().capitalize()
        if sev not in VALID_SEVERITIES:
            raise AdminError("invalid_severity", "Severity must be Medium or High.", 400)
        threat.severity = sev
    if description is not None:
        if len(description.strip()) < 5:
            raise AdminError("invalid_description", "Description must be at least 5 characters.", 400)
        threat.description = description.strip()
    if is_active is not None:
        threat.is_active = bool(is_active)

    db.session.commit()
    return threat


def delete_threat(threat_id: int) -> None:
    threat = db.session.get(VerifiedThreat, threat_id)
    if not threat:
        raise AdminError("threat_not_found", "Verified threat not found.", 404)
    db.session.delete(threat)
    db.session.commit()
