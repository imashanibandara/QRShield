/* ==========================================================================
   QRShield Scan History Page (Logged-in users)
   ========================================================================== */

document.addEventListener("DOMContentLoaded", async () => {
  const UI = window.QRShieldUI;
  const { el } = UI;

  UI.renderNavbar("history");
  UI.renderFooter();

  const authBox = document.getElementById("history-auth-required");
  const loadingBox = document.getElementById("history-loading");
  const emptyBox = document.getElementById("history-empty");
  const tableCard = document.getElementById("history-table-card");
  const tbody = document.getElementById("history-tbody");
  const summaryEl = document.getElementById("history-summary");
  const filterRisk = document.getElementById("filter-risk");
  const filterType = document.getElementById("filter-type");
  const btnRefresh = document.getElementById("btn-refresh-history");
  const btnPrev = document.getElementById("btn-prev-page");
  const btnNext = document.getElementById("btn-next-page");

  let currentPage = 1;
  let totalPages = 1;

  function truncate(text, max = 56) {
    const str = String(text || "");
    return str.length > max ? `${str.slice(0, max - 1)}…` : str;
  }

  async function loadScans(page = 1) {
    currentPage = page;
    loadingBox.classList.remove("d-none");
    emptyBox.classList.add("d-none");
    tableCard.classList.add("d-none");

    try {
      const data = await window.QRShieldAPI.listScans({
        page: currentPage,
        per_page: 10,
        risk_level: filterRisk.value,
        content_type: filterType.value,
      });

      const scans = data.scans || [];
      const pag = data.pagination || { page: 1, pages: 1, total: 0 };
      totalPages = pag.pages;

      loadingBox.classList.add("d-none");

      if (scans.length === 0) {
        emptyBox.classList.remove("d-none");
        return;
      }

      tbody.replaceChildren();
      for (const scan of scans) {
        const dest = scan.extracted_url || scan.raw_content || "";
        const deleteBtn = el("button", {
          type: "button",
          class: "btn btn-sm btn-qs-outline",
          text: "Delete",
          onClick: async () => {
            if (!window.confirm("Delete this scan from your history?")) return;
            UI.setButtonLoading(deleteBtn, true, "Deleting...");
            try {
              await window.QRShieldAPI.deleteScan(scan.id);
              UI.toast("Scan deleted.", "success");
              loadScans(currentPage);
            } catch (err) {
              UI.toast(err.message || "Could not delete scan.", "error");
              UI.setButtonLoading(deleteBtn, false);
            }
          },
        });

        tbody.appendChild(
          el("tr", {}, [
            el("td", { class: "small text-muted-qs text-nowrap tabular-nums", text: UI.formatDate(scan.created_at) }),
            el("td", { class: "small text-nowrap", text: scan.source_type === "qr_image" ? "QR Image" : "Manual URL" }),
            el("td", {}, [el("span", { class: "qs-type-badge", text: scan.content_type })]),
            el("td", { class: "small", title: dest }, [el("code", { text: truncate(dest) })]),
            el("td", {}, [UI.createRiskBadge(scan.risk_level)]),
            el("td", { class: "text-end fw-semibold tabular-nums", text: `${scan.risk_score}` }),
            el("td", { class: "text-end text-nowrap" }, [
              el("div", { class: "d-inline-flex gap-1" }, [
                el("a", {
                  class: "btn btn-sm btn-qs-outline",
                  href: `/pages/result.html?id=${encodeURIComponent(scan.id)}`,
                  text: "View",
                }),
                deleteBtn,
              ]),
            ]),
          ])
        );
      }

      summaryEl.textContent = `Page ${pag.page} of ${pag.pages} • ${pag.total} scan${pag.total === 1 ? "" : "s"}`;
      btnPrev.disabled = pag.page <= 1;
      btnNext.disabled = pag.page >= pag.pages;
      tableCard.classList.remove("d-none");
    } catch (err) {
      loadingBox.classList.add("d-none");
      if (err.status === 401) {
        authBox.classList.remove("d-none");
      } else {
        UI.toast(err.message || "Could not load scan history.", "error");
        emptyBox.classList.remove("d-none");
      }
    }
  }

  const user = await UI.getCurrentUser();
  if (!user) {
    loadingBox.classList.add("d-none");
    authBox.classList.remove("d-none");
    return;
  }

  filterRisk.addEventListener("change", () => loadScans(1));
  filterType.addEventListener("change", () => loadScans(1));
  btnRefresh.addEventListener("click", () => loadScans(currentPage));
  btnPrev.addEventListener("click", () => { if (currentPage > 1) loadScans(currentPage - 1); });
  btnNext.addEventListener("click", () => { if (currentPage < totalPages) loadScans(currentPage + 1); });

  loadScans(1);
});
