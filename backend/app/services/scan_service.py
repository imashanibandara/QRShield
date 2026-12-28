"""
Scan orchestration service (QR image upload, manual URL check, history & ownership).

All business logic and database persistence live here so routes/scans.py stays thin.
"""

from __future__ import annotations

from flask import current_app

from app.extensions import db
from app.models.scan import Scan
from app.models.user import User
from app.services.analysis_service import run_static_analysis
from app.services.content_parser import ParsedContent, parse_qr_content
from app.services.external_intel import check_external_intel
from app.services.qr_decoder import decode_qr_image

MAX_MANUAL_URL_LENGTH = 2048


class ScanError(Exception):
    """Domain error with safe JSON error code and HTTP status."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _safe_raw_for_storage(parsed: ParsedContent) -> str:
    """Mask Wi-Fi passwords before persisting so raw secrets are never stored in DB."""
    if parsed.content_type == "wifi":
        meta = parsed.metadata or {}
        ssid = meta.get("ssid") or ""
        auth = meta.get("auth_type") or "NOPASS"
        pw_state = "[MASKED]" if meta.get("password_present") else ""
        hidden = "true" if meta.get("hidden_network") else "false"
        return f"WIFI:T:{auth};S:{ssid};P:{pw_state};H:{hidden};;"
    return parsed.raw_content


def _persist_scan(
    source_type: str,
    parsed: ParsedContent,
    analysis_dict: dict,
    user_id: int | None,
    external_intel: dict | None = None,
) -> Scan:
    scan = Scan(
        user_id=user_id,
        source_type=source_type,
        content_type=parsed.content_type,
        raw_content=_safe_raw_for_storage(parsed),
        extracted_url=parsed.extracted_url,
        normalized_host=parsed.normalized_host,
        parsed_metadata=parsed.metadata,
        risk_score=analysis_dict["risk_score"],
        risk_level=analysis_dict["risk_level"],
        triggered_rules=analysis_dict["triggered_rules"],
        recommendations=analysis_dict["recommendations"],
        external_intel=external_intel,
    )
    db.session.add(scan)
    return scan


def scan_qr_image(filename: str | None, image_bytes: bytes, user_id: int | None) -> dict:
    """
    Full primary QRShield flow:
    upload QR image -> OpenCV decode -> identify content type -> extract data
    -> static rule analysis -> persist scan(s) -> return structured JSON.
    """
    max_bytes = int(current_app.config.get("MAX_CONTENT_LENGTH", 5 * 1024 * 1024))
    decode_result = decode_qr_image(filename, image_bytes, max_bytes=max_bytes)

    saved_scans: list[Scan] = []
    for payload in decode_result.payloads:
        parsed = parse_qr_content(payload)
        analysis = run_static_analysis(parsed, check_verified_threats=True)
        # Only URLs (never Wi-Fi passwords or payment payloads) go to optional external APIs
        ext_intel = check_external_intel(parsed.extracted_url) if parsed.extracted_url else None
        saved_scans.append(_persist_scan("qr_image", parsed, analysis.to_dict(), user_id, external_intel=ext_intel))

    db.session.commit()

    primary = saved_scans[0].to_dict()
    additional = [s.to_dict() for s in saved_scans[1:]]

    return {
        "scan": primary,
        "multiple_detected": decode_result.multiple_detected,
        "additional_scans": additional,
        "decode_info": {
            "decoded_count": len(decode_result.payloads),
            "preprocessing_step": decode_result.preprocessing_step,
            "image_width": decode_result.image_width,
            "image_height": decode_result.image_height,
            "blur_score": round(decode_result.blur_score, 2),
            "warnings": decode_result.warnings,
        },
    }


def scan_manual_url(raw_url: str | None, user_id: int | None) -> dict:
    """Secondary manual URL check using the exact same parser and rule engine."""
    if not isinstance(raw_url, str):
        raise ScanError("invalid_url", "Please enter a URL to check.", 400)

    cleaned = raw_url.strip()
    if not cleaned:
        raise ScanError("invalid_url", "URL cannot be empty.", 400)
    if len(cleaned) > MAX_MANUAL_URL_LENGTH:
        raise ScanError(
            "url_too_long",
            f"URL exceeds the maximum allowed length of {MAX_MANUAL_URL_LENGTH} characters.",
            400,
        )
    if any(ch.isspace() for ch in cleaned):
        raise ScanError("invalid_url", "Please enter a single URL without spaces.", 400)

    parsed = parse_qr_content(cleaned)
    if parsed.content_type != "url":
        raise ScanError(
            "not_a_url",
            "That does not look like a web URL (example: https://example.com).",
            400,
        )

    analysis = run_static_analysis(parsed, check_verified_threats=True)
    ext_intel = check_external_intel(parsed.extracted_url)
    scan = _persist_scan("manual_url", parsed, analysis.to_dict(), user_id, external_intel=ext_intel)
    db.session.commit()

    return {"scan": scan.to_dict()}


def list_user_scans(
    user_id: int,
    page: int = 1,
    per_page: int = 10,
    risk_level: str | None = None,
    content_type: str | None = None,
) -> dict:
    """Return paginated scan history strictly scoped to one user."""
    page = max(1, page)
    per_page = max(1, min(50, per_page))

    query = Scan.query.filter_by(user_id=user_id)
    if risk_level in {"Low", "Medium", "High"}:
        query = query.filter_by(risk_level=risk_level)
    if content_type in {"url", "wifi", "payment", "text"}:
        query = query.filter_by(content_type=content_type)

    query = query.order_by(Scan.created_at.desc(), Scan.id.desc())
    total = query.count()
    items = query.offset((page - 1) * per_page).limit(per_page).all()

    return {
        "scans": [item.to_dict() for item in items],
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total,
            "pages": max(1, (total + per_page - 1) // per_page),
        },
    }


def get_scan_for_user(scan_id: int, user: User) -> Scan:
    """Fetch a scan and strictly enforce ownership (owner or admin only)."""
    scan = db.session.get(Scan, scan_id)
    if not scan:
        raise ScanError("scan_not_found", "Scan record not found.", 404)
    if not user.is_admin and scan.user_id != user.id:
        raise ScanError("forbidden", "You do not have permission to view this scan.", 403)
    return scan


def delete_scan_for_user(scan_id: int, user: User) -> None:
    """Delete a scan only if owned by the requester (or admin)."""
    scan = get_scan_for_user(scan_id, user)
    db.session.delete(scan)
    db.session.commit()
