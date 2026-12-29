/* ==========================================================================
   QRShield Admin Dashboard (Chart.js + Report Review + Verified Threats)
   Real authorization is enforced on the server by @admin_required.
   ========================================================================== */

document.addEventListener("DOMContentLoaded", async () => {
  const UI = window.QRShieldUI;
  const { el } = UI;

  UI.renderNavbar("admin");
  UI.renderFooter();

  const deniedBox = document.getElementById("admin-denied");
  const workspace = document.getElementById("admin-workspace");
  const kpiRow = document.getElementById("admin-kpi-row");
  const refreshBtn = document.getElementById("btn-admin-refresh");

  const tabReports = document.getElementById("tab-reports");
  const tabThreats = document.getElementById("tab-threats");
  const panelReports = document.getElementById("panel-reports");
  const panelThreats = document.getElementById("panel-threats");

  const reportFilter = document.getElementById("admin-report-filter");
  const reportsEmpty = document.getElementById("admin-reports-empty");
  const reportsWrap = document.getElementById("admin-reports-wrap");
  const reportsTbody = document.getElementById("admin-reports-tbody");

  const addThreatForm = document.getElementById("add-threat-form");
  const threatsEmpty = document.getElementById("admin-threats-empty");
  const threatsWrap = document.getElementById("admin-threats-wrap");
  const threatsTbody = document.getElementById("admin-threats-tbody");

  const recentEmpty = document.getElementById("admin-recent-empty");
  const recentWrap = document.getElementById("admin-recent-wrap");
  const recentTbody = document.getElementById("admin-recent-tbody");

  let charts = {};
  let lastStats = null;

  const user = await UI.getCurrentUser();
  if (!user || user.role !== "admin") {
    deniedBox.classList.remove("d-none");
    return;
  }
  workspace.classList.remove("d-none");

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function destroyCharts() {
    Object.values(charts).forEach((chart) => { if (chart) chart.destroy(); });
    charts = {};
  }

  function renderCharts(stats) {
    if (!window.Chart) return;
    destroyCharts();

    const isDark = window.QRShieldTheme ? window.QRShieldTheme.current() === "dark" : true;
    const textColor = cssVar("--text-muted") || "#a1a1b5";
    const mainText = cssVar("--text") || "#f5f3ff";
    const gridColor = cssVar("--border") || "#332a4d";
    const lowColor = cssVar("--risk-low-bar") || "#34d399";
    const medColor = cssVar("--risk-med-bar") || "#fbbf24";
    const highColor = cssVar("--risk-high-bar") || "#f87171";
    const accent = cssVar("--accent") || "#a78bfa";
    const neonPink = cssVar("--neon-pink") || "#e879f9";
    const surfaceBg = cssVar("--surface-elevated") || "#241d3a";
    const monoFont = cssVar("--font-mono") || "monospace";

    const tooltipStyle = {
      backgroundColor: surfaceBg,
      titleColor: mainText,
      bodyColor: textColor,
      borderColor: gridColor,
      borderWidth: 1,
      padding: 10,
      cornerRadius: 8,
    };

    const rd = stats.risk_distribution || { Low: 0, Medium: 0, High: 0 };
    const totalRisk = rd.Low + rd.Medium + rd.High;
    charts.risk = new Chart(document.getElementById("chart-risk"), {
      type: "doughnut",
      data: {
        labels: ["Low Risk", "Medium Risk", "High Risk"],
        datasets: [{
          data: [rd.Low, rd.Medium, rd.High],
          backgroundColor: [lowColor, medColor, highColor],
          hoverOffset: 6,
          borderWidth: 2,
          borderColor: cssVar("--surface") || "#1b1630",
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "68%",
        plugins: {
          tooltip: tooltipStyle,
          legend: { position: "bottom", labels: { color: textColor, usePointStyle: true, padding: 14 } },
        },
      },
      plugins: [{
        id: "centerTotal",
        afterDraw(chart) {
          const { ctx, chartArea } = chart;
          if (!chartArea) return;
          const cx = (chartArea.left + chartArea.right) / 2;
          const cy = (chartArea.top + chartArea.bottom) / 2;
          ctx.save();
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillStyle = mainText;
          ctx.font = "700 24px 'Space Grotesk', sans-serif";
          ctx.fillText(String(totalRisk), cx, cy - 6);
          ctx.fillStyle = textColor;
          ctx.font = `500 11px ${monoFont}`;
          ctx.fillText("TOTAL SCANS", cx, cy + 16);
          ctx.restore();
        },
      }],
    });

    const daily = stats.daily_scans || [];
    const dailyCanvas = document.getElementById("chart-daily");
    const dCtx = dailyCanvas.getContext("2d");
    const purpleGrad = dCtx.createLinearGradient(0, 0, 0, 220);
    purpleGrad.addColorStop(0, isDark ? "rgba(167, 139, 250, 0.30)" : "rgba(124, 58, 237, 0.22)");
    purpleGrad.addColorStop(0.65, isDark ? "rgba(232, 121, 249, 0.08)" : "rgba(217, 70, 239, 0.06)");
    purpleGrad.addColorStop(1, "rgba(167, 139, 250, 0.0)");

    charts.daily = new Chart(dailyCanvas, {
      type: "line",
      data: {
        labels: daily.map((d) => d.date.slice(5)),
        datasets: [
          {
            label: "Total Scans",
            data: daily.map((d) => d.count),
            borderColor: accent,
            backgroundColor: purpleGrad,
            fill: true,
            borderWidth: 2.2,
            pointBackgroundColor: neonPink,
            pointBorderColor: accent,
            pointRadius: 3,
            pointHoverRadius: 5.5,
            tension: 0.35,
          },
          {
            label: "High Risk",
            data: daily.map((d) => d.high_risk),
            borderColor: highColor,
            backgroundColor: highColor,
            borderWidth: 2,
            borderDash: [4, 4],
            pointRadius: 2.5,
            pointHoverRadius: 5,
            tension: 0.35,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        scales: {
          x: { ticks: { color: textColor, font: { family: monoFont, size: 11 } }, grid: { color: gridColor } },
          y: { beginAtZero: true, ticks: { precision: 0, color: textColor, font: { family: monoFont, size: 11 } }, grid: { color: gridColor } },
        },
        plugins: {
          tooltip: tooltipStyle,
          legend: { position: "bottom", labels: { color: textColor, usePointStyle: true, padding: 14 } },
        },
      },
    });

    const ct = stats.content_type_distribution || { url: 0, payment: 0, wifi: 0, text: 0 };
    charts.types = new Chart(document.getElementById("chart-types"), {
      type: "bar",
      data: {
        labels: ["URL", "Payment (EMVCo/LANKAQR)", "Wi-Fi", "Plain Text"],
        datasets: [{
          label: "Scans",
          data: [ct.url, ct.payment, ct.wifi, ct.text],
          backgroundColor: [accent, medColor, lowColor, neonPink],
          borderRadius: 8,
          maxBarThickness: 56,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { ticks: { color: textColor }, grid: { display: false } },
          y: { beginAtZero: true, ticks: { precision: 0, color: textColor, font: { family: monoFont, size: 11 } }, grid: { color: gridColor } },
        },
        plugins: { tooltip: tooltipStyle, legend: { display: false } },
      },
    });
  }

  function renderKpis(totals) {
    const cards = [
      { label: "Total Scans", value: totals.total_scans, tone: "", spark: "0,18 18,14 34,15 52,9 68,11 86,5 100,3", stroke: "var(--accent)" },
      { label: "High Risk Signal", value: totals.high_risk_scans, tone: "kpi-high", spark: "0,15 18,17 34,10 52,13 68,7 86,8 100,4", stroke: "var(--risk-high-bar)" },
      { label: "Pending Triage", value: totals.pending_reports, tone: "kpi-med", spark: "0,12 18,14 34,9 52,12 68,10 86,7 100,9", stroke: "var(--risk-med-bar)" },
      { label: "Verified Threats", value: totals.active_verified_threats, tone: "kpi-low", spark: "0,19 18,16 34,13 52,11 68,9 86,6 100,4", stroke: "var(--risk-low-bar)" },
      { label: "Analysts / Users", value: totals.total_users, tone: "", spark: "0,18 18,15 34,14 52,11 68,9 86,7 100,5", stroke: "var(--neon-pink)" },
    ];
    kpiRow.replaceChildren();
    cards.forEach((c) => {
      const valEl = el("div", { class: "qs-kpi-value tabular-nums", text: "0" });
      const spark = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      spark.setAttribute("viewBox", "0 0 100 22");
      spark.setAttribute("width", "100%");
      spark.setAttribute("height", "22");
      spark.setAttribute("aria-hidden", "true");
      spark.style.marginTop = "0.55rem";
      spark.style.opacity = "0.72";
      const line = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
      line.setAttribute("fill", "none");
      line.setAttribute("stroke", c.stroke);
      line.setAttribute("stroke-width", "1.8");
      line.setAttribute("stroke-linecap", "round");
      line.setAttribute("stroke-linejoin", "round");
      line.setAttribute("points", c.spark);
      spark.appendChild(line);

      kpiRow.appendChild(
        el("div", { class: "col-6 col-lg" }, [
          el("div", { class: `qs-kpi-card qs-spotlight ${c.tone} h-100` }, [
            el("div", { class: "small text-muted-qs font-mono mb-1", style: "font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.06em;", text: c.label }),
            valEl,
            spark,
          ]),
        ])
      );
      UI.animateNumber(valEl, c.value, 650);
    });
  }

  function renderRecentScans(recent) {
    if (!recentTbody || !recentEmpty || !recentWrap) return;
    recentTbody.replaceChildren();
    if (!recent || !recent.length) {
      recentEmpty.classList.remove("d-none");
      recentWrap.classList.add("d-none");
      return;
    }
    recentEmpty.classList.add("d-none");
    recentWrap.classList.remove("d-none");
    for (const scan of recent) {
      const rawDest = String(scan.extracted_url || scan.raw_content || "");
      const dest = rawDest.length > 52 ? `${rawDest.slice(0, 51)}…` : rawDest;
      recentTbody.appendChild(
        el("tr", {}, [
          el("td", { class: "small text-muted-qs text-nowrap font-mono tabular-nums", text: UI.formatDate(scan.created_at) }),
          el("td", { class: "small text-nowrap", text: scan.source_type === "qr_image" ? "QR Image" : "Manual URL" }),
          el("td", {}, [el("span", { class: "qs-type-badge", text: scan.content_type })]),
          el("td", { class: "small", title: rawDest }, [el("code", { text: dest })]),
          el("td", {}, [UI.createRiskBadge(scan.risk_level)]),
          el("td", { class: "text-end fw-semibold font-mono tabular-nums", text: String(scan.risk_score) }),
        ])
      );
    }
  }

  async function loadStats() {
    try {
      const stats = await window.QRShieldAPI.getAdminStats();
      lastStats = stats;
      renderKpis(stats.totals);
      renderCharts(stats);
      renderRecentScans(stats.recent_scans || []);
    } catch (err) {
      UI.toast(err.message || "Could not load dashboard stats.", "error");
    }
  }

  async function loadReports() {
    try {
      const data = await window.QRShieldAPI.listAdminReports({ status: reportFilter.value });
      const reports = data.reports || [];
      reportsTbody.replaceChildren();
      if (!reports.length) {
        reportsEmpty.classList.remove("d-none");
        reportsWrap.classList.add("d-none");
        return;
      }
      reportsEmpty.classList.add("d-none");
      reportsWrap.classList.remove("d-none");

      for (const rep of reports) {
        const actions = el("div", { class: "d-inline-flex gap-1" });
        if (rep.status === "pending") {
          const approveBtn = el("button", {
            type: "button",
            class: "btn btn-sm btn-qs-primary",
            text: "Approve",
            onClick: async () => {
              const note = window.prompt("Optional admin review note (shown as threat warning):", "Verified suspicious destination.");
              if (note === null) return;
              UI.setButtonLoading(approveBtn, true, "...");
              try {
                await window.QRShieldAPI.reviewReport(rep.id, {
                  decision: "approved",
                  review_note: note,
                  severity: "High",
                });
                UI.toast("Report approved and added to verified threats.", "success");
                loadAll();
              } catch (err) {
                UI.toast(err.message || "Could not approve report.", "error");
                UI.setButtonLoading(approveBtn, false);
              }
            },
          });
          const rejectBtn = el("button", {
            type: "button",
            class: "btn btn-sm btn-qs-outline",
            text: "Reject",
            onClick: async () => {
              const note = window.prompt("Optional reason for rejecting:", "Insufficient evidence.");
              if (note === null) return;
              UI.setButtonLoading(rejectBtn, true, "...");
              try {
                await window.QRShieldAPI.reviewReport(rep.id, {
                  decision: "rejected",
                  review_note: note,
                });
                UI.toast("Report rejected.", "info");
                loadAll();
              } catch (err) {
                UI.toast(err.message || "Could not reject report.", "error");
                UI.setButtonLoading(rejectBtn, false);
              }
            },
          });
          actions.append(approveBtn, rejectBtn);
        } else {
          actions.append(el("span", { class: "small text-muted-qs", text: "Reviewed" }));
        }

        const reporterLabel = rep.reporter ? rep.reporter.full_name : `User #${rep.reporter_id}`;
        reportsTbody.appendChild(
          el("tr", {}, [
            el("td", { class: "small text-muted-qs text-nowrap tabular-nums", text: UI.formatDate(rep.created_at) }),
            el("td", { class: "small", text: reporterLabel }),
            el("td", {}, [el("span", { class: "qs-type-badge", text: rep.content_type })]),
            el("td", { class: "small", style: "max-width: 240px; word-break: break-all;" }, [el("code", { text: rep.submitted_value })]),
            el("td", { class: "small", style: "max-width: 200px;", text: rep.reason }),
            el("td", {}, [el("span", { class: `status-pill ${rep.status === "approved" ? "risk-high" : rep.status === "rejected" ? "risk-low" : "risk-medium"}`, text: rep.status })]),
            el("td", { class: "text-end text-nowrap" }, [actions]),
          ])
        );
      }
    } catch (err) {
      UI.toast(err.message || "Could not load reports queue.", "error");
    }
  }

  async function loadThreats() {
    try {
      const data = await window.QRShieldAPI.listThreats({ page: 1, per_page: 50 });
      const threats = data.threats || [];
      threatsTbody.replaceChildren();
      if (!threats.length) {
        threatsEmpty.classList.remove("d-none");
        threatsWrap.classList.add("d-none");
        return;
      }
      threatsEmpty.classList.add("d-none");
      threatsWrap.classList.remove("d-none");

      for (const threat of threats) {
        const toggleBtn = el("button", {
          type: "button",
          class: "btn btn-sm btn-qs-outline",
          text: threat.is_active ? "Disable" : "Enable",
          onClick: async () => {
            try {
              await window.QRShieldAPI.updateThreat(threat.id, { is_active: !threat.is_active });
              UI.toast(threat.is_active ? "Threat disabled." : "Threat enabled.", "success");
              loadAll();
            } catch (err) {
              UI.toast(err.message || "Update failed.", "error");
            }
          },
        });
        const delBtn = el("button", {
          type: "button",
          class: "btn btn-sm btn-qs-outline",
          text: "Delete",
          onClick: async () => {
            if (!window.confirm("Remove this verified threat permanently?")) return;
            try {
              await window.QRShieldAPI.deleteThreat(threat.id);
              UI.toast("Verified threat removed.", "success");
              loadAll();
            } catch (err) {
              UI.toast(err.message || "Delete failed.", "error");
            }
          },
        });

        threatsTbody.appendChild(
          el("tr", {}, [
            el("td", {}, [el("span", { class: "qs-type-badge", text: threat.indicator_type })]),
            el("td", { class: "small", style: "max-width: 260px; word-break: break-all;" }, [el("code", { text: threat.normalized_indicator })]),
            el("td", {}, [UI.createRiskBadge(threat.severity)]),
            el("td", { class: "small", text: threat.description }),
            el("td", { class: "small", text: threat.is_active ? "Active" : "Inactive" }),
            el("td", { class: "text-end text-nowrap" }, [el("div", { class: "d-inline-flex gap-1" }, [toggleBtn, delBtn])]),
          ])
        );
      }
    } catch (err) {
      UI.toast(err.message || "Could not load verified threats.", "error");
    }
  }

  function loadAll() {
    loadStats();
    loadReports();
    loadThreats();
  }

  // Tab switching
  tabReports.addEventListener("click", () => {
    tabReports.className = "btn btn-sm btn-qs-primary";
    tabThreats.className = "btn btn-sm btn-qs-outline";
    panelReports.classList.remove("d-none");
    panelThreats.classList.add("d-none");
  });
  tabThreats.addEventListener("click", () => {
    tabThreats.className = "btn btn-sm btn-qs-primary";
    tabReports.className = "btn btn-sm btn-qs-outline";
    panelThreats.classList.remove("d-none");
    panelReports.classList.add("d-none");
  });

  // Add threat form
  addThreatForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("btn-add-threat");
    UI.setButtonLoading(btn, true, "Adding...");
    try {
      await window.QRShieldAPI.createThreat({
        indicator_type: document.getElementById("threat-type").value,
        indicator_value: document.getElementById("threat-value").value.trim(),
        severity: document.getElementById("threat-severity").value,
        description: document.getElementById("threat-desc").value.trim(),
      });
      UI.toast("Verified threat added.", "success");
      addThreatForm.reset();
      loadAll();
    } catch (err) {
      UI.toast(err.message || "Could not add threat.", "error");
    } finally {
      UI.setButtonLoading(btn, false);
    }
  });

  // Re-render Chart.js palettes when theme switches between light & dark
  window.addEventListener("qrshield:theme-changed", () => {
    if (lastStats) renderCharts(lastStats);
  });

  reportFilter.addEventListener("change", loadReports);
  refreshBtn.addEventListener("click", loadAll);
  loadAll();
});
