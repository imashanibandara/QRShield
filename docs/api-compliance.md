# External Threat-Intelligence API Compliance Audit

> **Audit date:**2026-12-29
> **Scope:** Full backend (`backend/`) and frontend (`frontend/`) source audit. No new external APIs were added in this task.

---

## 1. Current Codebase Status (Honest Audit Finding)

**Does the codebase contain code that calls external threat-intelligence APIs?**
- **Yes — optional integration code already exists**, **but it is strictly disabled by default.**

Exact locations inspected:

| File | Role | Current Default |
|---|---|---|
| `backend/app/services/external_intel.py` | Implements optional **Google Safe Browsing API v4** (`POST threatMatches:find`) and **VirusTotal API v3** (`GET /api/v3/urls/{id}`) lookups with a 1-hour in-memory TTL cache and `HTTP 429` handling | Inactive unless enabled + API keys provided |
| `backend/app/services/scan_service.py` | Calls `check_external_intel(parsed.extracted_url)` during QR & manual URL scans (never sends Wi-Fi passwords or EMVCo/LANKAQR payloads) | Returns `None` immediately when disabled |
| `backend/config.py` | Reads `ENABLE_EXTERNAL_APIS`, `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY` from `.env` | `ENABLE_EXTERNAL_APIS = False`, both keys `""` |
| `.env.example` | Documents environment flags | `ENABLE_EXTERNAL_APIS=false`, keys blank |
| `frontend/js/api.js` | Single frontend HTTP module | Only calls same-origin `/api/...` routes; **never** calls external APIs or Supabase directly |
| `evaluation/evaluate.py` | Standalone rule-engine evaluation | Calls `analyze_content(..., check_verified_threats=False)` directly — **never** imports `external_intel.py` |

**Summary:** Out of the box (and during all academic evaluation runs), QRShield makes **zero** external threat-intelligence API calls. Submitting a URL never fetches or visits the target URL itself.

---

## 2. Terms, Restrictions & Rate Limits to Follow If Enabled Later

If you enable `ENABLE_EXTERNAL_APIS=true` (or integrate URLScan.io in the future), you **must** comply with the provider's official terms:

### A. Google Safe Browsing API v4
- **Pricing / Terms:** Free **strictly for non-commercial use** ("not for sale or revenue-generating purposes"). Commercial products must migrate to **Google Cloud Web Risk API**.
- **Quota & Limits:** Allocated a default usage quota in the Google Developer Console; monitor consumption there and request extra quota if needed for non-commercial deployment.
- **Compliance Checklist:**
  - Keep `GOOGLE_SAFE_BROWSING_API_KEY` strictly in `.env` (never commit to Git or expose in frontend JS).
  - Cache responses (already implemented: 1-hour TTL in `external_intel.py`).
  - Handle `HTTP 429` and network failures gracefully without blocking core static analysis.
- **Docs:** https://developers.google.com/safe-browsing/v4/usage-limits and https://developers.google.com/safe-browsing/v4/lookup-api

### B. VirusTotal Public API (v3)
- **Pricing / Terms:** **Non-commercial, personal, or academic use only.** Must **not** be used in commercial products/services or business workflows that do not contribute new files back to VirusTotal. Creating multiple free accounts to bypass limits is prohibited.
- **Rate Limits:**
  - **4 requests per minute**
  - **500 requests per day**
  - Returns **`HTTP 429 Too Many Requests`** when exceeded.
- **Compliance Checklist:**
  - Prefer `GET /api/v3/urls/{url_id}` cache lookups (already implemented) rather than forcing repeated fresh `POST /urls` submissions.
  - Keep `VIRUSTOTAL_API_KEY` server-side only (`.env`).
  - Respect `HTTP 429` (`status: "rate_limited"`) without retry storms.
  - Never submit sensitive internal URLs, Wi-Fi passwords, or payment payloads.
- **Docs:** https://docs.virustotal.com/reference/public-vs-premium-api and https://docs.virustotal.com/reference/scan-url

### C. URLScan.io *(Not implemented — reference if considered later)*
- **Behavior Warning:** Unlike static lookups, URLScan.io **actually visits** submitted URLs in a headless browser and defaults to `public` visibility unless `unlisted` or `private` is specified (never submit private/internal/payment URLs publicly).
- **Rate Limits:** Fixed-window per-minute, per-hour, and per-day quotas (`HTTP 429`). Monitor `X-Rate-Limit-Limit`, `X-Rate-Limit-Remaining`, `X-Rate-Limit-Reset-After`, and `GET /api/v1/quotas`.
- **Docs:** https://docs.urlscan.io/ and https://urlscan.io/docs/api/

---

## 3. Caching, Error Handling & Privacy Rules (Implemented in Code)
- **Caching (`external_intel.py` → `_TTLCache`):**
  - Thread-safe in-memory TTL cache keyed by `(provider, normalized_url)`.
  - Standard cache TTL: **`3600 s` (1 hour)** (`DEFAULT_CACHE_TTL_SECONDS = 3600`) to avoid wasting API quota on repeated scans.
  - VirusTotal `404 not_indexed` negative cache TTL: **`600 s` (10 minutes)**.
- **Error Handling & Timeouts:**
  - Request timeout: **`5 s`** (`REQUEST_TIMEOUT_SECONDS = 5`).
  - `HTTP 429` → returns `{"status": "rate_limited"}` with **no retry storm**.
  - `HTTP 404` (VirusTotal) → returns `{"status": "not_indexed"}`.
  - Other HTTP or network errors / timeouts → returns `{"status": "unavailable"}`; core static scan completes normally.
- **Privacy & Secret Handling:**
  - APIs stay **disabled by default** (`ENABLE_EXTERNAL_APIS=false` in `config.py` and `.env.example`).
  - API keys are loaded **only** from `.env` (gitignored by `.gitignore`); never hardcoded or exposed to `frontend/`.
  - Wi-Fi passwords are **masked** before storage and never passed to `check_external_intel()`.
  - EMVCo / LANKAQR payment payloads without embedded URLs are never sent externally.
  - Core QR decoding, parsing, static rule scoring, reporting, and admin dashboards work **100% offline** with `ENABLE_EXTERNAL_APIS=false`.
