/* ==========================================================================
   QRShield Single REST API Client (frontend/js/api.js)

   ALL communication between frontend and Flask backend goes through this file.
   - Same-origin /api/... calls using Flask session cookies
   - Automatically fetches and attaches X-CSRF-Token on mutating requests
   - Never connects to Supabase directly
   ========================================================================== */

(function () {
  let cachedCsrfToken = null;

  class ApiError extends Error {
    constructor(message, code = "api_error", status = 0, payload = null) {
      super(message);
      this.name = "ApiError";
      this.code = code;
      this.status = status;
      this.payload = payload;
    }
  }

  async function ensureCsrfToken(forceRefresh = false) {
    if (cachedCsrfToken && !forceRefresh) return cachedCsrfToken;
    const response = await fetch("/api/csrf-token", {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    if (!response.ok) {
      throw new ApiError("Could not initialize security token. Please refresh the page.", "csrf_fetch_failed", response.status);
    }
    const data = await response.json();
    cachedCsrfToken = data.csrf_token;
    return cachedCsrfToken;
  }

  async function request(path, options = {}, _retriedCsrf = false) {
    const method = (options.method || "GET").toUpperCase();
    const isMutating = ["POST", "PUT", "PATCH", "DELETE"].includes(method);
    const headers = new Headers(options.headers || {});
    headers.set("Accept", "application/json");

    if (isMutating) {
      const token = await ensureCsrfToken();
      headers.set("X-CSRF-Token", token);
    }

    let body = options.body;
    if (body && !(body instanceof FormData) && typeof body === "object") {
      headers.set("Content-Type", "application/json");
      body = JSON.stringify(body);
    }

    let response;
    try {
      response = await fetch(path, {
        method,
        headers,
        body,
        credentials: "same-origin",
      });
    } catch (_) {
      throw new ApiError(
        "Unable to reach the QRShield server. Please check that the backend is running.",
        "network_error",
        0
      );
    }

    let data = null;
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      data = await response.json().catch(() => null);
    }

    // If a session CSRF token rotated in another tab, refresh once and retry
    if (isMutating && response.status === 403 && data && data.error === "csrf_invalid" && !_retriedCsrf) {
      await ensureCsrfToken(true);
      return request(path, options, true);
    }

    if (data && data.csrf_token) {
      cachedCsrfToken = data.csrf_token;
    }

    if (!response.ok) {
      const message = (data && data.message) || `Request failed (${response.status}).`;
      const code = (data && data.error) || "request_failed";
      throw new ApiError(message, code, response.status, data);
    }

    return data;
  }

  window.QRShieldAPI = {
    ApiError,

    // Auth
    getMe() {
      return request("/api/auth/me", { method: "GET" });
    },
    register({ full_name, email, password }) {
      return request("/api/auth/register", {
        method: "POST",
        body: { full_name, email, password },
      });
    },
    login({ email, password }) {
      return request("/api/auth/login", {
        method: "POST",
        body: { email, password },
      });
    },
    logout() {
      return request("/api/auth/logout", { method: "POST" });
    },

    // Scanning (primary QR flow + secondary manual URL flow)
    scanQrImage(file) {
      const formData = new FormData();
      formData.append("file", file);
      return request("/api/scans/qr", { method: "POST", body: formData });
    },
    scanUrl(url) {
      return request("/api/scans/url", { method: "POST", body: { url } });
    },
    listScans({ page = 1, per_page = 10, risk_level = "", content_type = "" } = {}) {
      const params = new URLSearchParams({ page: String(page), per_page: String(per_page) });
      if (risk_level) params.set("risk_level", risk_level);
      if (content_type) params.set("content_type", content_type);
      return request(`/api/scans?${params.toString()}`, { method: "GET" });
    },
    getScan(scanId) {
      return request(`/api/scans/${encodeURIComponent(scanId)}`, { method: "GET" });
    },
    deleteScan(scanId) {
      return request(`/api/scans/${encodeURIComponent(scanId)}`, { method: "DELETE" });
    },

    // Threat reports (user)
    submitReport(payload) {
      return request("/api/reports", { method: "POST", body: payload });
    },
    listMyReports({ page = 1, per_page = 10 } = {}) {
      const params = new URLSearchParams({ page: String(page), per_page: String(per_page) });
      return request(`/api/reports/mine?${params.toString()}`, { method: "GET" });
    },
    getReport(reportId) {
      return request(`/api/reports/${encodeURIComponent(reportId)}`, { method: "GET" });
    },

    // Admin dashboard, review queue & verified threats
    getAdminStats() {
      return request("/api/admin/stats", { method: "GET" });
    },
    listAdminReports({ status = "", page = 1, per_page = 15 } = {}) {
      const params = new URLSearchParams({ page: String(page), per_page: String(per_page) });
      if (status) params.set("status", status);
      return request(`/api/admin/reports?${params.toString()}`, { method: "GET" });
    },
    reviewReport(reportId, payload) {
      return request(`/api/admin/reports/${encodeURIComponent(reportId)}/review`, {
        method: "PATCH",
        body: payload,
      });
    },
    listThreats({ page = 1, per_page = 20, active = "" } = {}) {
      const params = new URLSearchParams({ page: String(page), per_page: String(per_page) });
      if (active !== "") params.set("active", String(active));
      return request(`/api/admin/threats?${params.toString()}`, { method: "GET" });
    },
    createThreat(payload) {
      return request("/api/admin/threats", { method: "POST", body: payload });
    },
    updateThreat(threatId, payload) {
      return request(`/api/admin/threats/${encodeURIComponent(threatId)}`, {
        method: "PATCH",
        body: payload,
      });
    },
    deleteThreat(threatId) {
      return request(`/api/admin/threats/${encodeURIComponent(threatId)}`, { method: "DELETE" });
    },
  };
})();
