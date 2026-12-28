# QRShield REST API Documentation

Base URL (local development): `http://127.0.0.1:5000`  
All endpoints return `application/json`. Flask serves `frontend/` on the same origin.

## Security Rules
- **Session auth:** Flask-Login (`HttpOnly`, `SameSite=Lax` cookie).
- **CSRF protection:** Every `POST`, `PATCH`, and `DELETE` request MUST include header `X-CSRF-Token: <token>` obtained from `GET /api/csrf-token` (or refreshed from `csrf_token` returned by register/login/logout).
- **Rate limiting:** Login, register, QR scan, URL scan, and report submission return `429 Too Many Requests` with `Retry-After` when exceeded.
- **Role & ownership checks:**
  - `GET/DELETE /api/scans/<id>` and `GET /api/reports/<id>` require ownership or `admin` role (`403`).
  - `/api/admin/*` requires `role === 'admin'` (`401` guest, `403` normal user).

---

## System & Authentication

| Method | Endpoint | Auth / CSRF | Description |
|---|---|---|---|
| `GET` | `/api/health` | Public | Server & Supabase PostgreSQL connectivity check |
| `GET` | `/api/csrf-token` | Public | Issue session-bound CSRF token |
| `POST` | `/api/auth/register` | Public + CSRF + RL | Create a `user` account (ignores client-supplied `role`) |
| `POST` | `/api/auth/login` | Public + CSRF + RL | Sign in, rotate session & CSRF token |
| `POST` | `/api/auth/logout` | Login + CSRF | End session, rotate CSRF token |
| `GET` | `/api/auth/me` | Login | Current user profile (never includes `password_hash`) |

## QR Scanning & Manual URL Analysis

| Method | Endpoint | Auth / CSRF | Description |
|---|---|---|---|
| `POST` | `/api/scans/qr` | Public/Login + CSRF + RL | Multipart `file` upload (`.png/.jpg/.jpeg/.webp/.bmp`, max 5 MB) → OpenCV decode → content parse → static rule engine |
| `POST` | `/api/scans/url` | Public/Login + CSRF + RL | JSON `{ "url": "..." }` → static rule engine |
| `GET` | `/api/scans` | Login | Paginated scan history (`?page=&per_page=&risk_level=&content_type=`) |
| `GET` | `/api/scans/<id>` | Owner/Admin | Full scan record |
| `DELETE` | `/api/scans/<id>` | Owner/Admin + CSRF | Delete scan record |

## Threat Reporting

| Method | Endpoint | Auth / CSRF | Description |
|---|---|---|---|
| `POST` | `/api/reports` | Login + CSRF + RL | Submit suspicious QR/URL (`scan_id?`, `content_type`, `submitted_value`, `reason`) |
| `GET` | `/api/reports/mine` | Login | Current user's submitted reports & review status |
| `GET` | `/api/reports/<id>` | Owner/Admin | Single report details |

## Admin & Verified Threats

| Method | Endpoint | Auth / CSRF | Description |
|---|---|---|---|
| `GET` | `/api/admin/stats` | Admin | KPI totals, risk/content distributions, and 14-day scan series |
| `GET` | `/api/admin/reports` | Admin | Filterable review queue (`?status=pending\|approved\|rejected`) |
| `PATCH` | `/api/admin/reports/<id>/review` | Admin + CSRF | `{ "decision": "approved"\|"rejected", "review_note": "...", "severity": "High" }` |
| `GET` | `/api/admin/threats` | Admin | List verified threats (`?active=true\|false`) |
| `POST` | `/api/admin/threats` | Admin + CSRF | Manually add a verified threat indicator |
| `PATCH` | `/api/admin/threats/<id>` | Admin + CSRF | Update severity, description, or toggle `is_active` |
| `DELETE` | `/api/admin/threats/<id>` | Admin + CSRF | Delete verified threat |

---

## Common Error Codes

| HTTP Status | `error` field | Meaning |
|---|---|---|
| `400` | `invalid_json`, `invalid_file_type`, `invalid_image_content`, `not_a_url`, `weak_password`, `invalid_reason` | Invalid client input |
| `401` | `authentication_required`, `invalid_credentials` | Not signed in or bad credentials |
| `403` | `csrf_invalid`, `forbidden`, `account_disabled` | Missing CSRF, wrong role/owner, or disabled user |
| `404` | `not_found`, `scan_not_found`, `report_not_found`, `threat_not_found` | Resource missing |
| `409` | `email_exists`, `duplicate_report`, `already_reviewed`, `threat_exists` | Conflict with existing state |
| `413` | `file_too_large` | Uploaded image exceeds size limit |
| `422` | `no_qr_found`, `qr_unreadable_blurry` | Valid image but no readable QR decoded |
| `429` | `rate_limit_exceeded` | Too many requests (check `Retry-After` header) |
