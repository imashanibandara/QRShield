/* ==========================================================================
   QRShield Threat Investigation Workbench (Result Page)
   - Reticle SVG radial risk gauge + count-up score
   - Defanged evidence copy (hxxps:// / [.]) + URL anatomy chips
   - Filterable expandable rule accordions
   - Strictly safe textContent rendering (zero innerHTML on untrusted data)
   ========================================================================== */

document.addEventListener("DOMContentLoaded", async () => {
  const UI = window.QRShieldUI;
  const { el } = UI;

  UI.renderNavbar("scan");
  UI.renderFooter();

  const loadingEl = document.getElementById("result-loading");
  const emptyEl = document.getElementById("result-empty");
  const emptyMsg = document.getElementById("result-empty-msg");
  const contentEl = document.getElementById("result-content");
  const workbenchId = document.getElementById("workbench-id");
  const sourceChip = document.getElementById("source-chip");
  const multiBanner = document.getElementById("multi-qr-banner");
  const warningsWrap = document.getElementById("decode-warnings");
  const tabsWrap = document.getElementById("qr-tabs");

  const badgeSlot = document.getElementById("risk-badge-slot");
  const scoreVal = document.getElementById("risk-score-val");
  const gaugeArc = document.getElementById("risk-gauge-arc");
  const meterTrack = document.getElementById("risk-meter-track");
  const meterFill = document.getElementById("risk-meter-fill");
  const signalSummary = document.getElementById("signal-summary");
  const scanMetaLine = document.getElementById("scan-meta-line");
  const reportBtn = document.getElementById("btn-report-threat");

  const typeBadge = document.getElementById("content-type-badge");
  const payloadDisplay = document.getElementById("payload-display");
  const copyBtn = document.getElementById("btn-copy-payload");
  const copyDefangedBtn = document.getElementById("btn-copy-defanged");
  const anatomyWrap = document.getElementById("anatomy-wrap");
  const anatomyStrip = document.getElementById("anatomy-strip");

  const detailsCard = document.getElementById("parsed-details-card");
  const detailsBody = document.getElementById("parsed-details-body");
  const payDisclaimer = document.getElementById("payment-disclaimer");

  const rulesCountLabel = document.getElementById("rules-count-label");
  const rulesFilterBar = document.getElementById("rules-filter-bar");
  const rulesList = document.getElementById("rules-list");
  const recsList = document.getElementById("recommendations-list");
  const recsCol = document.getElementById("recs-col");
  const extCol = document.getElementById("external-intel-col");
  const extBody = document.getElementById("external-intel-body");

  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 50;
  let activeScan = null;
  let activeRuleFilter = "all";

  function showEmpty(message) {
    loadingEl.classList.add("d-none");
    contentEl.classList.add("d-none");
    emptyMsg.textContent = message;
    emptyEl.classList.remove("d-none");
  }

  function addMetaItem(label, value, mono = false) {
    if (value === null || value === undefined || value === "") return;
    detailsBody.appendChild(
      el("div", { class: "col-sm-6 col-lg-4" }, [
        el("div", { class: "p-2 px-3 rounded border h-100", style: "background: var(--surface-subtle); border-color: var(--border) !important;" }, [
          el("div", { class: "small text-muted-qs font-mono", style: "font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.05em;", text: label }),
          el("div", { class: `fw-medium text-break mt-1${mono ? " qs-mono-val small" : " small"}`, text: String(value) }),
        ]),
      ])
    );
  }

  function renderAnatomyChips(scan) {
    anatomyStrip.replaceChildren();
    const meta = scan.parsed_metadata || {};
    if (scan.content_type !== "url") {
      anatomyWrap.classList.add("d-none");
      return;
    }

    const scheme = meta.missing_scheme ? "MISSING" : (meta.scheme || "unknown");
    const schemeRisk = meta.missing_scheme || scheme.toLowerCase() !== "https";
    const addChip = (lbl, val, cls = "") => {
      if (!val) return;
      anatomyStrip.appendChild(
        el("div", { class: `qs-anatomy-chip ${cls}` }, [
          el("span", { class: "lbl", text: lbl }),
          el("span", { class: "val", text: String(val) }),
        ])
      );
    };
    addChip("Scheme", scheme, schemeRisk ? "is-scheme-risk" : "");
    addChip("Host / Domain", meta.host, "is-host");
    if (meta.port) addChip("Port", meta.port, [80, 443].includes(Number(meta.port)) ? "" : "is-scheme-risk");
    if (meta.path && meta.path !== "/") addChip("Path", meta.path);

    anatomyWrap.classList.toggle("d-none", anatomyStrip.children.length === 0);
  }

  function renderParsedDetails(scan) {
    detailsBody.replaceChildren();
    payDisclaimer.classList.add("d-none");
    payDisclaimer.textContent = "";
    const meta = scan.parsed_metadata || {};

    if (scan.content_type === "wifi") {
      addMetaItem("Network Name (SSID)", meta.ssid || "(missing)", true);
      addMetaItem("Security Type", meta.auth_type || "NOPASS", true);
      addMetaItem("Password", meta.password_present ? `${meta.password_masked} (masked)` : "None (open network)");
      addMetaItem("Hidden Network", meta.hidden_network ? "Yes" : "No");
    } else if (scan.content_type === "payment") {
      addMetaItem("Standard", meta.payment_standard || "Payment QR");
      addMetaItem("Merchant / Payee", meta.merchant_name || "(not provided)");
      addMetaItem("City / Country", [meta.merchant_city, meta.country_code].filter(Boolean).join(", ") || "—");
      if (meta.amount) addMetaItem("Amount", `${meta.amount} ${meta.currency || ""}`.trim(), true);
      if (meta.currency && !meta.amount) addMetaItem("Currency", meta.currency, true);
      if (meta.qr_mode) addMetaItem("QR Mode", meta.qr_mode);
      if (typeof meta.crc_valid === "boolean") {
        addMetaItem("CRC-16 Checksum", meta.crc_valid ? "VALID" : "MISMATCH / INVALID", true);
      }
      if (meta.payee_address) addMetaItem("Payee Address", meta.payee_address, true);
      if (meta.verification_disclaimer) {
        payDisclaimer.textContent = meta.verification_disclaimer;
        payDisclaimer.classList.remove("d-none");
      }
    } else if (scan.content_type === "text") {
      addMetaItem("Character Length", meta.length, true);
      if (Array.isArray(meta.embedded_urls) && meta.embedded_urls.length) {
        addMetaItem("Embedded URL", meta.embedded_urls[0], true);
      }
    }

    detailsCard.classList.toggle("d-none", detailsBody.children.length === 0 && payDisclaimer.classList.contains("d-none"));
  }

  function renderFilteredRules(allRules) {
    rulesList.replaceChildren();
    const filtered = allRules.filter((r) => {
      if (activeRuleFilter === "all") return true;
      if (activeRuleFilter === "high") return r.weight >= 30;
      return String(r.category || "").toLowerCase() === activeRuleFilter;
    });

    if (allRules.length === 0) {
      rulesList.appendChild(
        el("div", { class: "p-3 rounded border small", style: "background: var(--risk-low-bg); border-color: var(--risk-low-border) !important; color: var(--risk-low-fg);" }, [
          el("span", { text: "No static risk rules triggered. Still verify the physical source before trusting this QR." }),
        ])
      );
      return;
    }

    if (filtered.length === 0) {
      rulesList.appendChild(el("div", { class: "p-3 small text-muted-qs text-center", text: "No rules match this filter." }));
      return;
    }

    filtered.forEach((rule, index) => {
      const wClass = rule.weight >= 35 ? "weight-high" : rule.weight <= 15 ? "weight-low" : "";
      const pillCls = rule.weight >= 35 ? "risk-high" : rule.weight <= 15 ? "risk-low" : "risk-medium";
      rulesList.appendChild(
        el("details", { class: `qs-rule-accordion ${wClass}`, open: index < 2 }, [
          el("summary", { class: "qs-rule-summary" }, [
            el("div", { class: "d-flex align-items-center gap-2 flex-wrap" }, [
              el("span", { class: "qs-type-badge", text: rule.rule_id }),
              el("strong", { class: "small", text: rule.name }),
              rule.category ? el("span", { class: "small text-muted-qs font-mono d-none d-sm-inline", style: "font-size: 0.7rem;", text: `[${rule.category}]` }) : null,
            ]),
            el("div", { class: "d-flex align-items-center gap-2 ms-auto" }, [
              el("span", { class: `status-pill ${pillCls} tabular-nums`, text: `+${rule.weight} pts` }),
              el("span", { class: "qs-rule-chevron", "aria-hidden": "true" }, [UI.iconSpan("chevronDown")]),
            ]),
          ]),
          el("div", { class: "qs-rule-body" }, [
            el("p", { class: "small mb-2 text-muted-qs", text: rule.reason }),
            rule.evidence
              ? el("div", { class: "small" }, [
                  el("span", { class: "text-muted-qs font-mono", text: "Evidence: " }),
                  el("code", { text: rule.evidence }),
                ])
              : null,
          ]),
        ])
      );
    });
  }

  function renderScan(scan) {
    activeScan = scan;
    activeRuleFilter = "all";
    const meta = UI.riskMeta(scan.risk_level);
    const clampedScore = Math.max(0, Math.min(100, Number(scan.risk_score) || 0));
    const rules = Array.isArray(scan.triggered_rules) ? scan.triggered_rules : [];

    workbenchId.textContent = scan.id ? `CASE // SCAN-${String(scan.id).padStart(4, "0")}` : "";
    sourceChip.textContent = scan.source_type === "qr_image" ? "QR IMAGE" : "MANUAL URL";

    badgeSlot.replaceChildren(UI.createRiskBadge(scan.risk_level, true));
    UI.animateNumber(scoreVal, clampedScore, 720);
    meterTrack.setAttribute("aria-valuenow", String(clampedScore));
    meterFill.className = `qs-meter-fill ${meta.bar}`;
    meterFill.style.width = "0%";
    gaugeArc.setAttribute("class", `qs-gauge-arc ${meta.bar}`);
    gaugeArc.style.strokeDasharray = String(GAUGE_CIRCUMFERENCE);
    gaugeArc.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE);
    window.requestAnimationFrame(() => {
      meterFill.style.width = `${Math.max(4, clampedScore)}%`;
      gaugeArc.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE * (1 - clampedScore / 100));
    });

    const highHits = rules.filter((r) => r.weight >= 30).length;
    signalSummary.textContent = `${rules.length} signal${rules.length === 1 ? "" : "s"} • ${highHits} high-weight`;
    scanMetaLine.textContent = `Analysed ${UI.formatDate(scan.created_at)}`;

    const displayValue = scan.extracted_url || scan.raw_content || "";
    typeBadge.textContent = scan.content_type.toUpperCase();
    payloadDisplay.textContent = displayValue;
    copyDefangedBtn.classList.toggle("d-none", !scan.extracted_url);

    renderAnatomyChips(scan);
    renderParsedDetails(scan);

    rulesCountLabel.textContent = `${rules.length} rule${rules.length === 1 ? "" : "s"} triggered • click any finding to inspect`;
    rulesFilterBar.replaceChildren();
    if (rules.length > 0) {
      const categories = Array.from(new Set(rules.map((r) => String(r.category || "").toLowerCase()).filter(Boolean)));
      const filters = [
        { key: "all", label: `All (${rules.length})` },
        ...(highHits > 0 ? [{ key: "high", label: `High Weight (${highHits})` }] : []),
        ...categories.map((c) => ({ key: c, label: c })),
      ];
      filters.forEach((f) => {
        rulesFilterBar.appendChild(
          el("button", {
            type: "button",
            class: `qs-filter-pill${f.key === activeRuleFilter ? " is-active" : ""}`,
            text: f.label,
            onClick: () => {
              activeRuleFilter = f.key;
              Array.from(rulesFilterBar.children).forEach((btn, i) => {
                btn.classList.toggle("is-active", filters[i].key === f.key);
              });
              renderFilteredRules(rules);
            },
          })
        );
      });
    }
    renderFilteredRules(rules);

    const recs = Array.isArray(scan.recommendations) ? scan.recommendations : [];
    recsList.replaceChildren(...recs.map((item) => el("li", { class: "small", text: item })));

    const ext = scan.external_intel;
    if (ext && Array.isArray(ext.providers) && ext.providers.length > 0) {
      extBody.replaceChildren();
      for (const p of ext.providers) {
        const badgeCls = p.status === "flagged" ? "risk-high" : p.status === "clean" ? "risk-low" : "risk-medium";
        let detail = p.status;
        if (p.status === "flagged" && Array.isArray(p.threat_types) && p.threat_types.length) detail = `Flagged: ${p.threat_types.join(", ")}`;
        else if (p.status === "flagged" && typeof p.malicious_count === "number") detail = `Flagged (${p.malicious_count} malicious)`;
        else if (p.status === "clean") detail = "No match found";
        else if (p.status === "rate_limited") detail = "Quota reached";
        else if (p.status === "not_indexed") detail = "Not indexed";
        else detail = "Unavailable";
        extBody.appendChild(
          el("div", { class: "d-flex justify-content-between align-items-center flex-wrap gap-2 p-2 rounded border", style: "background: var(--surface-subtle); border-color: var(--border) !important;" }, [
            el("span", { class: "small fw-medium", text: `${p.provider}${p.cached ? " (cached)" : ""}` }),
            el("span", { class: `status-pill ${badgeCls}`, text: detail }),
          ])
        );
      }
      recsCol.className = "col-lg-7";
      extCol.classList.remove("d-none");
    } else {
      recsCol.className = "col-lg-12";
      extCol.classList.add("d-none");
    }
  }

  function renderBundle(bundle) {
    const allScans = [bundle.scan, ...(bundle.additional_scans || [])].filter(Boolean);
    if (!allScans.length) { showEmpty("No scan data found."); return; }

    warningsWrap.replaceChildren();
    const decodeWarnings = (bundle.decode_info && bundle.decode_info.warnings) || [];
    if (bundle.multiple_detected) {
      multiBanner.textContent = `${allScans.length} QR codes were detected in that image. Switch tabs below to investigate every destination.`;
      multiBanner.classList.remove("d-none");
    } else {
      multiBanner.classList.add("d-none");
    }
    for (const warning of decodeWarnings) {
      if (bundle.multiple_detected && warning.includes("different QR codes")) continue;
      warningsWrap.appendChild(el("div", { class: "alert risk-medium small mb-2", role: "note", text: warning }));
    }

    tabsWrap.replaceChildren();
    if (allScans.length > 1) {
      allScans.forEach((scan, index) => {
        tabsWrap.appendChild(
          el("button", {
            type: "button",
            class: `btn btn-sm ${index === 0 ? "btn-qs-primary" : "btn-qs-outline"}`,
            text: `QR #${index + 1} • ${scan.risk_level}`,
            onClick: () => {
              Array.from(tabsWrap.children).forEach((c, i) => {
                c.className = `btn btn-sm ${i === index ? "btn-qs-primary" : "btn-qs-outline"}`;
              });
              renderScan(scan);
            },
          })
        );
      });
    }

    renderScan(allScans[0]);
    loadingEl.classList.add("d-none");
    emptyEl.classList.add("d-none");
    contentEl.classList.remove("d-none");
  }

  copyBtn.addEventListener("click", () => {
    if (!activeScan) return;
    UI.copyText(activeScan.extracted_url || activeScan.raw_content || "");
  });
  copyDefangedBtn.addEventListener("click", () => {
    if (!activeScan || !activeScan.extracted_url) return;
    UI.copyText(UI.defangText(activeScan.extracted_url), "Copied defanged URL (safe for reports/notes).");
  });

  reportBtn.addEventListener("click", async () => {
    if (!activeScan) return;
    const user = await UI.getCurrentUser();
    if (!user) {
      UI.toast("Please sign in to submit a threat report for admin review.", "info");
      window.setTimeout(() => { window.location.href = "/pages/login.html"; }, 600);
      return;
    }
    sessionStorage.setItem("qrshield_report_prefill", JSON.stringify({
      scan_id: activeScan.id,
      content_type: activeScan.content_type,
      submitted_value: activeScan.extracted_url || activeScan.raw_content || "",
    }));
    window.location.href = `/pages/reports.html?scan_id=${encodeURIComponent(activeScan.id)}`;
  });

  const params = new URLSearchParams(window.location.search);
  const scanId = params.get("id");
  if (scanId) {
    loadingEl.classList.remove("d-none");
    try {
      const res = await window.QRShieldAPI.getScan(scanId);
      renderBundle({ scan: res.scan, additional_scans: [], multiple_detected: false });
    } catch (err) {
      showEmpty(err.status === 401 ? "Please sign in to view saved scan records." : (err.message || "Could not load that scan."));
    }
    return;
  }

  const rawStored = sessionStorage.getItem("qrshield_last_scan");
  if (!rawStored) {
    showEmpty("Upload a QR code image or check a URL to launch the Threat Investigation Workbench.");
    return;
  }
  try { renderBundle(JSON.parse(rawStored)); }
  catch (_) { showEmpty("Saved scan data could not be read. Please scan the QR code again."); }
});
