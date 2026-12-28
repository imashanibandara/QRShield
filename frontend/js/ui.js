/* ==========================================================================
   QRShield Shared UI, SOC App Shell & Command Palette (Ctrl+K)
   - Collapsible left sidebar + mobile drawer + glass topbar
   - Quick Command Palette (Ctrl+K / Cmd+K) for instant SaaS navigation
   - Cursor spotlight micro-interaction on .qs-spotlight cards
   - Safe defangUrl() helper (hxxps:// / [.]) for analyst copy
   - Zero innerHTML with untrusted data (strictly el() + textContent)
   ========================================================================== */

(function () {
  const ICONS = {
    shield: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    shieldCheck: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
    warning: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
    octagon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>',
    qr: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM20 14v3M14 20h6"/></svg>',
    link: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>',
    history: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/></svg>',
    flag: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" y1="22" x2="4" y2="15"/></svg>',
    dashboard: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>',
    search: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>',
    menu: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="20" y2="18"/></svg>',
    chevronDown: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>',
    sidebarToggle: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/></svg>',
    sun: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>',
    moon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>',
    info: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>',
    logout: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>',
  };

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = String(value);
      else if (key === "onClick" && typeof value === "function") node.addEventListener("click", value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === null || child === undefined || child === false) continue;
      node.appendChild(
        typeof child === "string" || typeof child === "number"
          ? document.createTextNode(String(child))
          : child
      );
    }
    return node;
  }

  function iconSpan(name, cls = "") {
    const wrap = document.createElement("span");
    wrap.className = `d-inline-flex align-items-center ${cls}`.trim();
    wrap.innerHTML = ICONS[name] || ""; // Constant static SVG only
    return wrap;
  }

  function riskMeta(level) {
    const norm = String(level || "Low").toLowerCase();
    if (norm === "high") return { key: "high", label: "High Risk", icon: "octagon", cls: "risk-high", bar: "fill-high" };
    if (norm === "medium") return { key: "medium", label: "Medium Risk", icon: "warning", cls: "risk-medium", bar: "fill-medium" };
    return { key: "low", label: "Low Risk", icon: "shieldCheck", cls: "risk-low", bar: "fill-low" };
  }

  function createRiskBadge(level, large = false) {
    const meta = riskMeta(level);
    return el("span", { class: `risk-badge ${meta.cls}${large ? " risk-badge-lg" : ""}` }, [
      iconSpan(meta.icon),
      el("span", { text: meta.label }),
    ]);
  }

  function animateNumber(node, target, durationMs = 680) {
    if (!node) return;
    const end = Number(target) || 0;
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced || durationMs <= 0 || end === 0) {
      node.textContent = String(end);
      return;
    }
    const startTime = performance.now();
    function tick(now) {
      const progress = Math.min(1, (now - startTime) / durationMs);
      const eased = 1 - Math.pow(1 - progress, 3);
      node.textContent = String(Math.round(end * eased));
      if (progress < 1) window.requestAnimationFrame(tick);
      else node.textContent = String(end);
    }
    window.requestAnimationFrame(tick);
  }

  function defangText(value) {
    return String(value || "")
      .replace(/^https:\/\//i, "hxxps://")
      .replace(/^http:\/\//i, "hxxp://")
      .replace(/\./g, "[.]");
  }

  function ensureToastContainer() {
    let container = document.getElementById("qs-toast-container");
    if (!container) {
      container = el("div", {
        id: "qs-toast-container",
        class: "qs-toast-container",
        "aria-live": "polite",
        "aria-atomic": "true",
      });
      document.body.appendChild(container);
    }
    return container;
  }

  function toast(message, type = "info", durationMs = 4000) {
    const container = ensureToastContainer();
    const iconName = type === "success" ? "shieldCheck" : type === "error" ? "octagon" : type === "warning" ? "warning" : "info";
    const closeBtn = el("button", {
      type: "button",
      class: "btn btn-sm p-0 ms-auto text-muted-qs border-0 bg-transparent",
      "aria-label": "Dismiss notification",
      text: "×",
      onClick: () => node.remove(),
    });
    closeBtn.style.fontSize = "1.2rem";
    closeBtn.style.lineHeight = "1";

    const node = el("div", { class: `qs-toast toast-${type}`, role: "status" }, [
      iconSpan(iconName),
      el("div", { class: "small flex-grow-1", text: message }),
      closeBtn,
    ]);
    container.appendChild(node);
    window.setTimeout(() => { if (node.parentNode) node.remove(); }, durationMs);
  }

  function setButtonLoading(button, isLoading, loadingLabel = "Working...") {
    if (!button) return;
    if (isLoading) {
      if (!button.dataset.originalText) button.dataset.originalText = button.textContent;
      button.disabled = true;
      button.replaceChildren(
        el("span", { class: "spinner-border spinner-border-sm me-2", role: "status", "aria-hidden": "true" }),
        el("span", { text: loadingLabel })
      );
    } else {
      button.disabled = false;
      button.textContent = button.dataset.originalText || "Submit";
    }
  }

  function formatDate(isoString) {
    if (!isoString) return "—";
    const date = new Date(isoString);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function formatBytes(bytes) {
    if (!bytes && bytes !== 0) return "";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function getInitials(name) {
    const parts = String(name || "U").trim().split(/\s+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
    return (parts[0] || "U").slice(0, 2).toUpperCase();
  }

  async function copyText(text, successMsg = "Copied text safely to clipboard.") {
    try {
      await navigator.clipboard.writeText(String(text || ""));
      toast(successMsg, "success", 2500);
    } catch (_) {
      toast("Could not copy automatically. Select the text box and copy manually.", "warning");
    }
  }

  // Subtle cursor-tracking spotlight for .qs-spotlight cards
  function bindSpotlights() {
    document.addEventListener("pointermove", (e) => {
      const card = e.target.closest && e.target.closest(".qs-spotlight");
      if (!card) return;
      const rect = card.getBoundingClientRect();
      card.style.setProperty("--mx", `${e.clientX - rect.left}px`);
      card.style.setProperty("--my", `${e.clientY - rect.top}px`);
    });
  }
  bindSpotlights();

  let currentUserPromise = null;
  function getCurrentUser(force = false) {
    if (!currentUserPromise || force) {
      currentUserPromise = window.QRShieldAPI.getMe()
        .then((res) => res.user)
        .catch(() => null);
    }
    return currentUserPromise;
  }

  function updateThemeToggleIcon(btn) {
    if (!btn || !window.QRShieldTheme) return;
    const isDark = window.QRShieldTheme.current() === "dark";
    btn.replaceChildren(iconSpan(isDark ? "sun" : "moon"));
    btn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
    btn.setAttribute("title", isDark ? "Switch to light mode" : "Switch to dark mode");
  }

  function buildThemeButton() {
    const btn = el("button", {
      type: "button",
      class: "qs-icon-btn",
      id: "qs-theme-toggle-btn",
      onClick: () => {
        window.QRShieldTheme.toggle();
        updateThemeToggleIcon(btn);
      },
    });
    updateThemeToggleIcon(btn);
    return btn;
  }

  async function handleSignOut(triggerBtn) {
    if (triggerBtn) triggerBtn.disabled = true;
    try {
      await window.QRShieldAPI.logout();
      currentUserPromise = Promise.resolve(null);
      toast("Signed out safely.", "success");
      window.location.href = "/index.html";
    } catch (err) {
      toast(err.message || "Could not sign out.", "error");
      if (triggerBtn) triggerBtn.disabled = false;
    }
  }

  // Quick Command Palette (Ctrl+K / Cmd+K)
  let commandPaletteOpen = false;
  let cachedUserForPalette = null;

  function openCommandPalette() {
    if (commandPaletteOpen) return;
    commandPaletteOpen = true;

    const actions = [
      { label: "Scan QR Code", hint: "Primary", icon: "qr", run: () => { window.location.href = "/index.html"; } },
      { label: "Check URL Manually", hint: "Secondary", icon: "link", run: () => { window.location.href = "/pages/manual-check.html"; } },
    ];
    if (cachedUserForPalette) {
      actions.push(
        { label: "Scan History", hint: "Workspace", icon: "history", run: () => { window.location.href = "/pages/history.html"; } },
        { label: "Threat Reports", hint: "Workspace", icon: "flag", run: () => { window.location.href = "/pages/reports.html"; } }
      );
      if (cachedUserForPalette.role === "admin") {
        actions.push({ label: "SOC Admin Dashboard", hint: "Admin", icon: "dashboard", run: () => { window.location.href = "/pages/admin.html"; } });
      }
    } else {
      actions.push(
        { label: "Sign In", hint: "Auth", icon: "shield", run: () => { window.location.href = "/pages/login.html"; } },
        { label: "Create Account", hint: "Auth", icon: "shieldCheck", run: () => { window.location.href = "/pages/register.html"; } }
      );
    }
    actions.push({
      label: "Toggle Dark / Light Theme",
      hint: "Theme",
      icon: window.QRShieldTheme.current() === "dark" ? "sun" : "moon",
      run: () => {
        window.QRShieldTheme.toggle();
        updateThemeToggleIcon(document.getElementById("qs-theme-toggle-btn"));
      },
    });

    const input = el("input", {
      type: "text",
      class: "qs-cmd-input",
      placeholder: "Jump to a console or action...",
      "aria-label": "Command palette search",
    });
    const list = el("div", { class: "qs-cmd-list", role: "listbox" });
    let filtered = actions.slice();
    let selectedIdx = 0;

    function close() {
      commandPaletteOpen = false;
      overlay.remove();
      document.removeEventListener("keydown", onKey);
    }

    function renderList() {
      list.replaceChildren();
      if (!filtered.length) {
        list.appendChild(el("div", { class: "p-3 small text-muted-qs text-center", text: "No matching command." }));
        return;
      }
      filtered.forEach((act, idx) => {
        list.appendChild(
          el("button", {
            type: "button",
            class: `qs-cmd-item${idx === selectedIdx ? " is-selected" : ""}`,
            onClick: () => { close(); act.run(); },
          }, [
            el("span", { class: "d-inline-flex align-items-center gap-2" }, [
              iconSpan(act.icon),
              el("span", { text: act.label }),
            ]),
            el("span", { class: "qs-kbd", text: act.hint }),
          ])
        );
      });
    }

    function onKey(e) {
      if (e.key === "Escape") { e.preventDefault(); close(); }
      else if (e.key === "ArrowDown" && filtered.length) {
        e.preventDefault();
        selectedIdx = (selectedIdx + 1) % filtered.length;
        renderList();
      } else if (e.key === "ArrowUp" && filtered.length) {
        e.preventDefault();
        selectedIdx = (selectedIdx - 1 + filtered.length) % filtered.length;
        renderList();
      } else if (e.key === "Enter" && filtered[selectedIdx]) {
        e.preventDefault();
        const act = filtered[selectedIdx];
        close();
        act.run();
      }
    }

    input.addEventListener("input", () => {
      const q = input.value.trim().toLowerCase();
      filtered = actions.filter((a) => a.label.toLowerCase().includes(q) || a.hint.toLowerCase().includes(q));
      selectedIdx = 0;
      renderList();
    });

    const overlay = el("div", {
      class: "qs-cmd-overlay",
      onClick: (e) => { if (e.target === overlay) close(); },
    }, [
      el("div", { class: "qs-cmd-dialog", role: "dialog", "aria-modal": "true", "aria-label": "Quick commands" }, [
        input,
        list,
        el("div", { class: "px-3 py-2 border-top d-flex justify-content-between small text-muted-qs font-mono", style: "border-color: var(--border) !important; font-size: 0.68rem;" }, [
          el("span", { text: "↑↓ Navigate  •  Enter Open" }),
          el("span", { text: "Esc Close" }),
        ]),
      ]),
    ]);

    document.body.appendChild(overlay);
    document.addEventListener("keydown", onKey);
    renderList();
    input.focus();
  }

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCommandPalette();
    }
  });

  function buildProfileDropdown(user) {
    const toggleBtn = el("button", {
      type: "button",
      class: "qs-profile-btn dropdown-toggle border-1",
      "data-bs-toggle": "dropdown",
      "aria-expanded": "false",
      "aria-label": "Account menu",
    }, [
      el("span", { class: "qs-avatar", text: getInitials(user.full_name) }),
      el("span", { class: "d-none d-sm-inline text-truncate", style: "max-width: 130px;", text: user.full_name }),
      iconSpan("chevronDown", "text-muted-qs"),
    ]);

    const menuItems = [
      el("div", { class: "px-2 py-2 border-bottom mb-1", style: "border-color: var(--border) !important;" }, [
        el("div", { class: "fw-semibold small text-truncate", text: user.full_name }),
        el("div", { class: "text-muted-qs font-mono text-truncate", style: "font-size: 0.72rem;", text: user.email }),
        el("span", { class: "qs-type-badge mt-1", text: user.role === "admin" ? "Admin" : "User" }),
      ]),
      el("a", { class: "qs-dropdown-item", href: "/pages/history.html" }, [
        iconSpan("history"),
        el("span", { text: "Scan History" }),
      ]),
      el("a", { class: "qs-dropdown-item", href: "/pages/reports.html" }, [
        iconSpan("flag"),
        el("span", { text: "My Reports" }),
      ]),
    ];

    if (user.role === "admin") {
      menuItems.push(
        el("a", { class: "qs-dropdown-item", href: "/pages/admin.html" }, [
          iconSpan("dashboard"),
          el("span", { text: "SOC Dashboard" }),
        ])
      );
    }

    const logoutBtn = el("button", {
      type: "button",
      class: "qs-dropdown-item is-danger mt-1 border-top pt-2",
      style: "border-color: var(--border) !important; border-radius: 0 0 8px 8px;",
      onClick: () => handleSignOut(logoutBtn),
    }, [
      iconSpan("logout"),
      el("span", { text: "Sign Out" }),
    ]);
    menuItems.push(logoutBtn);

    return el("div", { class: "dropdown" }, [
      toggleBtn,
      el("div", { class: "dropdown-menu dropdown-menu-end qs-dropdown-menu" }, menuItems),
    ]);
  }

  async function renderNavbar(activeKey = "scan", options = {}) {
    const root = document.getElementById("qs-navbar-root");
    if (!root) return;

    const themeBtn = buildThemeButton();

    if (options.layout === "minimal") {
      document.body.classList.remove("qs-has-sidebar");
      root.replaceChildren(
        el("header", { class: "qs-auth-header" }, [
          el("a", { class: "qs-brand", href: "/index.html" }, [
            el("span", { class: "qs-brand-icon" }, [iconSpan("shield")]),
            el("span", { class: "qs-brand-meta" }, [
              el("span", { text: "QRShield" }),
              el("span", { class: "qs-brand-sub", text: "Threat Intel" }),
            ]),
          ]),
          el("div", { class: "d-flex align-items-center gap-2" }, [
            themeBtn,
            el("a", { class: "btn btn-sm btn-qs-outline", href: "/index.html", text: "Back to Console" }),
          ]),
        ])
      );
      return;
    }

    document.body.classList.add("qs-has-sidebar");
    const user = await getCurrentUser();
    cachedUserForPalette = user;

    const makeLink = (key, label, href, icon) =>
      el("a", {
        class: `qs-side-link${activeKey === key ? " active" : ""}`,
        href,
        title: label,
        "aria-current": activeKey === key ? "page" : false,
      }, [
        el("span", { class: "qs-side-icon" }, [iconSpan(icon)]),
        el("span", { class: "qs-nav-label", text: label }),
      ]);

    const navContent = [
      el("div", { class: "qs-nav-section-label", text: "Detection" }),
      makeLink("scan", "QR Threat Console", "/index.html", "qr"),
      makeLink("manual", "URL Inspector", "/pages/manual-check.html", "link"),
    ];

    if (user) {
      navContent.push(
        el("div", { class: "qs-nav-section-label mt-2", text: "Workspace" }),
        makeLink("history", "Scan History", "/pages/history.html", "history"),
        makeLink("reports", "Threat Reports", "/pages/reports.html", "flag")
      );
      if (user.role === "admin") {
        navContent.push(
          el("div", { class: "qs-nav-section-label mt-2", text: "SOC Admin" }),
          makeLink("admin", "SOC Dashboard", "/pages/admin.html", "dashboard")
        );
      }
    }

    const collapseBtn = el("button", {
      type: "button",
      class: "qs-collapse-btn",
      "aria-label": "Toggle sidebar width",
      onClick: () => {
        window.QRShieldTheme.setSidebarCollapsed(!window.QRShieldTheme.isSidebarCollapsed());
      },
    }, [
      iconSpan("sidebarToggle"),
      el("span", { class: "qs-collapse-label", text: "Collapse" }),
    ]);

    const sidebar = el("aside", { class: "qs-sidebar", id: "qs-sidebar", "aria-label": "Sidebar navigation" }, [
      el("div", { class: "qs-sidebar-head" }, [
        el("a", { class: "qs-brand", href: "/index.html" }, [
          el("span", { class: "qs-brand-icon" }, [iconSpan("shield")]),
          el("span", { class: "qs-brand-meta" }, [
            el("span", { text: "QRShield" }),
            el("span", { class: "qs-brand-sub", text: "Threat Intel" }),
          ]),
        ]),
      ]),
      el("nav", { class: "qs-sidebar-nav" }, navContent),
      el("div", { class: "qs-sidebar-foot" }, [
        el("div", { class: "qs-engine-badge", title: "Static analysis only — zero URL fetches" }, [
          el("span", { class: "qs-pulse-dot" }),
          el("span", { class: "qs-engine-text", text: "Engine Air-Gapped" }),
        ]),
        collapseBtn,
      ]),
    ]);

    const backdrop = el("div", {
      class: "qs-backdrop",
      id: "qs-backdrop",
      onClick: () => {
        sidebar.classList.remove("is-mobile-open");
        backdrop.classList.remove("is-open");
      },
    });

    const mobileMenuBtn = el("button", {
      type: "button",
      class: "qs-icon-btn d-lg-none",
      "aria-label": "Open navigation menu",
      onClick: () => {
        sidebar.classList.toggle("is-mobile-open");
        backdrop.classList.toggle("is-open");
      },
    }, [iconSpan("menu")]);

    const cmdBtn = el("button", {
      type: "button",
      class: "qs-cmd-trigger d-none d-md-inline-flex",
      onClick: openCommandPalette,
      "aria-label": "Open command palette",
    }, [
      iconSpan("search"),
      el("span", { text: "Quick jump..." }),
      el("span", { class: "qs-kbd", text: "Ctrl K" }),
    ]);

    const authSlot = user
      ? buildProfileDropdown(user)
      : el("div", { class: "d-flex align-items-center gap-2" }, [
          el("a", { class: "btn btn-sm btn-qs-outline", href: "/pages/login.html", text: "Sign In" }),
          el("a", { class: "btn btn-sm btn-qs-primary d-none d-sm-inline-flex", href: "/pages/register.html", text: "Register" }),
        ]);

    const topbar = el("header", { class: "qs-topbar" }, [
      el("div", { class: "d-flex align-items-center gap-2 gap-sm-3" }, [
        mobileMenuBtn,
        cmdBtn,
        el("span", { class: "qs-topbar-status d-none d-xl-inline-flex" }, [
          el("span", { class: "qs-pulse-dot" }),
          el("span", { text: "STATIC ANALYSIS • ZERO URL FETCHES" }),
        ]),
      ]),
      el("div", { class: "d-flex align-items-center gap-2" }, [
        themeBtn,
        authSlot,
      ]),
    ]);

    root.replaceChildren(sidebar, backdrop, topbar);
  }

  function renderFooter() {
    const footer = document.getElementById("qs-footer-root");
    if (!footer) return;
    const isMinimal = !document.body.classList.contains("qs-has-sidebar");
    footer.className = isMinimal ? "" : "qs-footer-outer";
    footer.replaceChildren(
      el("footer", { class: "qs-footer" }, [
        el("div", { class: "container d-flex flex-column flex-md-row justify-content-between align-items-start align-items-md-center gap-2" }, [
          el("div", {}, [
            el("strong", { class: "font-display", text: "QRShield" }),
            document.createTextNode(" — Advanced Threat Intelligence & Quishing Defence Platform."),
          ]),
          el("div", { class: "small font-mono", text: "Static Only • Cannot verify payment recipients" }),
        ]),
      ])
    );
  }

  window.QRShieldUI = {
    el,
    iconSpan,
    riskMeta,
    createRiskBadge,
    animateNumber,
    defangText,
    toast,
    setButtonLoading,
    formatDate,
    formatBytes,
    copyText,
    getCurrentUser,
    renderNavbar,
    renderFooter,
  };
})();
