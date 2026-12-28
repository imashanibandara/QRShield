# QRShield

A web-based **QR Code and URL Phishing (Quishing) Detection & Threat Intelligence Platform** built for the general public as a university Software Engineering individual project.

> **Important disclaimer:** QRShield performs **static analysis only**. It never opens, fetches, DNS-resolves, or redirects to submitted URLs. It does not verify payment recipients or guarantee detection of every threat.

## Architecture (3 Layers)
- `frontend/` — HTML5, CSS3, vanilla JS, Bootstrap 5, Chart.js (communicates only with `/api/...` via `js/api.js`)
- `backend/` — Python, Flask, Flask-Login, Flask-SQLAlchemy, OpenCV (`routes/`, `services/`, `models/`, `rules/`, `utils/`)
- `database/` — Supabase PostgreSQL (`schema.sql` with RLS enabled and no public policies)
- `evaluation/` — Evaluation dataset template, metrics script, and QR decode test generator
- `docs/` — API docs (`api.md`), Postman collection (`postman_collection.json`), comparison table (`comparison.md`), and diagrams folder

## Build Status
- [x] **Phase 1:** Project structure, config, Flask app factory, `/api/health`, Supabase SQL schema
- [x] **Phase 2:** Authentication & security utilities (Flask-Login, CSRF, RBAC, rate limiting)
- [x] **Phase 3:** QR decoding (OpenCV) & content parsing (URL, Wi-Fi, EMVCo/LANKAQR, Text)
- [x] **Phase 4:** Static rule engine, thresholds config, scan models & `/api/scans` endpoints
- [x] **Phase 5:** Modern UI design system (light/dark mode), QR upload flow, result page, auth & history
- [x] **Phase 6:** Threat reporting, admin approval queue, `verified_threats` CRUD & Chart.js dashboard
- [x] **Phase 7:** Evaluation framework (`dataset.csv`, `evaluate.py`, `generate_qr_tests.py`) & official comparison table
- [x] **Phase 8:** Optional Google Safe Browsing / VirusTotal integrations (off by default, cached, rate-limit safe) & final docs

## Quick Start

1. **Database:** follow [`database/README.md`](./database/README.md) to run `database/schema.sql` in Supabase and get your **Session pooler** `DATABASE_URL`.
2. **Backend & Frontend:**
   ```powershell
   cd backend
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   Copy-Item ..\.env.example ..\.env
   # Fill SECRET_KEY and DATABASE_URL in ..\.env
   python run.py
   ```
3. Open `http://127.0.0.1:5000/`.
4. **Tests:** `python -m pytest -v` (inside `backend/`).
5. **Optional External APIs:** leave `ENABLE_EXTERNAL_APIS=false` for core use and evaluation. To enable later (non-commercial use only per Google Safe Browsing v4 & VirusTotal v3 terms), set `ENABLE_EXTERNAL_APIS=true` and add your API keys to `.env`.
