/* ==========================================================================
   QRShield User Threat Reporting Page
   ========================================================================== */

document.addEventListener("DOMContentLoaded", async () => {
  const UI = window.QRShieldUI;
  const { el } = UI;

  UI.renderNavbar("reports");
  UI.renderFooter();

  const authBox = document.getElementById("reports-auth-required");
  const workspace = document.getElementById("reports-workspace");
  const form = document.getElementById("report-form");
  const scanIdInput = document.getElementById("report-scan-id");
  const typeSelect = document.getElementById("report-type");
  const valueInput = document.getElementById("report-value");
  const reasonInput = document.getElementById("report-reason");
  const errorBox = document.getElementById("report-error");
  const submitBtn = document.getElementById("btn-submit-report");
  const clearBtn = document.getElementById("btn-clear-report");
  const refreshBtn = document.getElementById("btn-refresh-reports");

  const loadingEl = document.getElementById("my-reports-loading");
  const emptyEl = document.getElementById("my-reports-empty");
  const tableWrap = document.getElementById("my-reports-table-wrap");
  const tbody = document.getElementById("my-reports-tbody");

  const user = await UI.getCurrentUser();
  if (!user) {
    authBox.classList.remove("d-none");
    return;
  }
  workspace.classList.remove("d-none");

  function statusPill(status) {
    const map = {
      pending: { cls: "risk-medium", label: "Pending" },
      approved: { cls: "risk-high", label: "Approved Threat" },
      rejected: { cls: "risk-low", label: "Rejected" },
    };
    const meta = map[status] || { cls: "", label: status };
    return el("span", { class: `status-pill ${meta.cls}`, text: meta.label });
  }

  function truncate(text, max = 48) {
    const str = String(text || "");
    return str.length > max ? `${str.slice(0, max - 1)}…` : str;
  }

  // Prefill from Result page redirect if present
  const params = new URLSearchParams(window.location.search);
  const queryScanId = params.get("scan_id");
  if (queryScanId) {
    scanIdInput.value = queryScanId;
    try {
      const prefill = JSON.parse(sessionStorage.getItem("qrshield_report_prefill") || "null");
      if (prefill && String(prefill.scan_id) === String(queryScanId)) {
        typeSelect.value = prefill.content_type || "url";
        valueInput.value = prefill.submitted_value || "";
      }
    } catch (_) {}
  }

  async function loadMyReports() {
    loadingEl.classList.remove("d-none");
    emptyEl.classList.add("d-none");
    tableWrap.classList.add("d-none");

    try {
      const data = await window.QRShieldAPI.listMyReports({ page: 1, per_page: 25 });
      const reports = data.reports || [];
      loadingEl.classList.add("d-none");

      if (!reports.length) {
        emptyEl.classList.remove("d-none");
        return;
      }

      tbody.replaceChildren();
      for (const rep of reports) {
        tbody.appendChild(
          el("tr", {}, [
            el("td", { class: "small text-muted-qs text-nowrap tabular-nums", text: UI.formatDate(rep.created_at) }),
            el("td", {}, [el("span", { class: "qs-type-badge", text: rep.content_type })]),
            el("td", { class: "small", title: rep.submitted_value }, [el("code", { text: truncate(rep.submitted_value) })]),
            el("td", { class: "small", text: truncate(rep.reason, 60) }),
            el("td", {}, [statusPill(rep.status)]),
            el("td", { class: "small text-muted-qs", text: rep.review_note || "—" }),
          ])
        );
      }
      tableWrap.classList.remove("d-none");
    } catch (err) {
      loadingEl.classList.add("d-none");
      emptyEl.classList.remove("d-none");
      UI.toast(err.message || "Could not load your reports.", "error");
    }
  }

  clearBtn.addEventListener("click", () => {
    scanIdInput.value = "";
    valueInput.value = "";
    reasonInput.value = "";
    errorBox.classList.add("d-none");
    sessionStorage.removeItem("qrshield_report_prefill");
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    errorBox.classList.add("d-none");

    const val = valueInput.value.trim();
    const reason = reasonInput.value.trim();
    if (!val) {
      errorBox.textContent = "Please provide the suspicious URL or decoded QR payload.";
      errorBox.classList.remove("d-none");
      return;
    }
    if (reason.length < 5) {
      errorBox.textContent = "Please describe briefly why it looks suspicious (at least 5 characters).";
      errorBox.classList.remove("d-none");
      return;
    }

    UI.setButtonLoading(submitBtn, true, "Submitting...");
    try {
      await window.QRShieldAPI.submitReport({
        scan_id: scanIdInput.value ? Number(scanIdInput.value) : null,
        content_type: typeSelect.value,
        submitted_value: val,
        reason,
      });
      UI.toast("Report submitted! An admin will review it soon.", "success");
      scanIdInput.value = "";
      valueInput.value = "";
      reasonInput.value = "";
      sessionStorage.removeItem("qrshield_report_prefill");
      loadMyReports();
    } catch (err) {
      errorBox.textContent = err.message || "Could not submit report.";
      errorBox.classList.remove("d-none");
      UI.toast(err.message || "Report submission failed.", "error");
    } finally {
      UI.setButtonLoading(submitBtn, false);
    }
  });

  refreshBtn.addEventListener("click", loadMyReports);
  loadMyReports();
});
