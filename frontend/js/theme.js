/* ==========================================================================
   QRShield Theme Controller — Obsidian + Electric Purple Default + Light Mode
   Loaded in <head> to prevent theme flash on page load.
   ========================================================================== */

(function () {
  const THEME_KEY = "qrshield_theme";
  const SIDEBAR_KEY = "qrshield_sidebar_collapsed";

  function getPreferredTheme() {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch (_) {
      // Ignore storage access errors
    }
    // Midnight Cyber dark theme is the default product experience
    return "dark";
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.setAttribute("data-bs-theme", theme);
  }

  function isSidebarCollapsed() {
    try {
      return localStorage.getItem(SIDEBAR_KEY) === "1";
    } catch (_) {
      return false;
    }
  }

  applyTheme(getPreferredTheme());
  if (isSidebarCollapsed()) {
    document.documentElement.setAttribute("data-sidebar-collapsed", "1");
  }

  window.QRShieldTheme = {
    current() {
      return document.documentElement.getAttribute("data-theme") || "dark";
    },
    toggle() {
      const next = this.current() === "dark" ? "light" : "dark";
      applyTheme(next);
      try {
        localStorage.setItem(THEME_KEY, next);
      } catch (_) {}
      window.dispatchEvent(new CustomEvent("qrshield:theme-changed", { detail: { theme: next } }));
      return next;
    },
    isSidebarCollapsed,
    setSidebarCollapsed(collapsed) {
      if (collapsed) {
        document.documentElement.setAttribute("data-sidebar-collapsed", "1");
      } else {
        document.documentElement.removeAttribute("data-sidebar-collapsed");
      }
      try {
        localStorage.setItem(SIDEBAR_KEY, collapsed ? "1" : "0");
      } catch (_) {}
    },
  };
})();
