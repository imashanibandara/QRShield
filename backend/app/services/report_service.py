"""
Threat reporting service (user-facing submission & personal report tracking).
"""

from __future__ import annotations

from urllib.parse import urlsplit

from app.extensions import db
from app.models.report import Report
from app.models.scan import Scan
from app.models.user import User
from app.services.content_parser import parse_qr_content

VALID_CONTENT_TYPES = {"url", "wifi", "payment", "text"}
MAX_SUBMITTED_LENGTH = 4096
MAX_REASON_LENGTH = 1000


class ReportError(Exception):
    """Domain error with safe JSON error code and HTTP status code."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def normalize_report_value(content_type: str, raw_value: str) -> str:
    """Produce a canonical lowercase string for deduplication and matching."""
    cleaned = raw_value.strip()
    if content_type == "url":
        candidate = cleaned if "://" in cleaned else f"http://{cleaned}"
        try:
            parts = urlsplit(candidate)
            scheme = parts.scheme.lower()
            host = (parts.hostname or "").lower().rstrip(".")
            path = (parts.path or "").rstrip("/")
            if host:
                port_part = f":{parts.port}" if parts.port and parts.port not in {80, 443} else ""
                query_part = f"?{parts.query}" if parts.query else ""
                return f"{scheme}://{host}{port_part}{path}{query_part}".lower()
        except ValueError:
            pass
    return cleaned.lower().rstrip("/")


def extract_host_from_url(raw_url: str) -> str | None:
    candidate = raw_url.strip()
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    try:
        host = urlsplit(candidate).hostname
        return host.lower().rstrip(".") if host else None
    except ValueError:
        return None


def _mask_if_wifi(content_type: str, raw_value: str) -> str:
    """Ensure Wi-Fi passwords are never stored inside threat reports."""
    if content_type == "wifi" and raw_value.strip().upper().startswith("WIFI:"):
        parsed = parse_qr_content(raw_value)
        meta = parsed.metadata or {}
        ssid = meta.get("ssid") or ""
        auth = meta.get("auth_type") or "NOPASS"
        pw_state = "[MASKED]" if meta.get("password_present") else ""
        hidden = "true" if meta.get("hidden_network") else "false"
        return f"WIFI:T:{auth};S:{ssid};P:{pw_state};H:{hidden};;"
    return raw_value.strip()


def submit_report(
    user: User,
    scan_id: int | None,
    content_type: str | None,
    submitted_value: str | None,
    reason: str | None,
) -> Report:
    """Validate and save a suspicious QR/URL report with status='pending'."""
    if not isinstance(reason, str) or len(reason.strip()) < 5:
        raise ReportError("invalid_reason", "Please provide a brief reason (at least 5 characters).", 400)
    clean_reason = reason.strip()
    if len(clean_reason) > MAX_REASON_LENGTH:
        raise ReportError("reason_too_long", f"Reason must be {MAX_REASON_LENGTH} characters or fewer.", 400)

    linked_scan = None
    if scan_id is not None:
        try:
            numeric_scan_id = int(scan_id)
        except (TypeError, ValueError) as exc:
            raise ReportError("invalid_scan_id", "Invalid scan reference.", 400) from exc

        linked_scan = db.session.get(Scan, numeric_scan_id)
        if not linked_scan:
            raise ReportError("scan_not_found", "Referenced scan record was not found.", 404)
        # Allow reporting your own scan, a guest scan you just ran, or any scan if admin
        if linked_scan.user_id is not None and linked_scan.user_id != user.id and not user.is_admin:
            raise ReportError("forbidden", "You can only report your own saved scans.", 403)

    final_type = (content_type or (linked_scan.content_type if linked_scan else "url")).strip().lower()
    if final_type not in VALID_CONTENT_TYPES:
        raise ReportError("invalid_content_type", "Content type must be url, wifi, payment, or text.", 400)

    raw_val = submitted_value
    if (not isinstance(raw_val, str) or not raw_val.strip()) and linked_scan:
        raw_val = linked_scan.extracted_url or linked_scan.raw_content

    if not isinstance(raw_val, str) or not raw_val.strip():
        raise ReportError("invalid_value", "Please provide the suspicious URL or QR content.", 400)
    if len(raw_val.strip()) > MAX_SUBMITTED_LENGTH:
        raise ReportError("value_too_long", f"Submitted value exceeds {MAX_SUBMITTED_LENGTH} characters.", 400)

    safe_value = _mask_if_wifi(final_type, raw_val)
    normalized = normalize_report_value(final_type, safe_value)

    duplicate = Report.query.filter_by(
        reporter_id=user.id,
        normalized_value=normalized,
        status="pending",
    ).first()
    if duplicate:
        raise ReportError(
            "duplicate_report",
            "You already have a pending report for this exact destination.",
            409,
        )

    report = Report(
        scan_id=linked_scan.id if linked_scan else None,
        reporter_id=user.id,
        content_type=final_type,
        submitted_value=safe_value,
        normalized_value=normalized,
        reason=clean_reason,
        status="pending",
    )
    db.session.add(report)
    db.session.commit()
    return report


def list_user_reports(user_id: int, page: int = 1, per_page: int = 10) -> dict:
    page = max(1, page)
    per_page = max(1, min(50, per_page))
    query = Report.query.filter_by(reporter_id=user_id).order_by(Report.created_at.desc(), Report.id.desc())
    total = query.count()
    items = query.offset((page - 1) * per_page).limit(per_page).all()

    return {
        "reports": [r.to_dict() for r in items],
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total,
            "pages": max(1, (total + per_page - 1) // per_page),
        },
    }


def get_report_for_user(report_id: int, user: User) -> Report:
    report = db.session.get(Report, report_id)
    if not report:
        raise ReportError("report_not_found", "Report not found.", 404)
    if not user.is_admin and report.reporter_id != user.id:
        raise ReportError("forbidden", "You do not have permission to view this report.", 403)
    return report
