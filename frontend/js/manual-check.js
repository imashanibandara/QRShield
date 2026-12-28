/* ==========================================================================
   QRShield Manual URL Check Page (Secondary feature)
   ========================================================================== */

document.addEventListener("DOMContentLoaded", () => {
  const UI = window.QRShieldUI;
  UI.renderNavbar("manual");
  UI.renderFooter();

  const form = document.getElementById("manual-url-form");
  const urlInput = document.getElementById("url-input");
  const submitBtn = document.getElementById("btn-check-url");
  const errorBox = document.getElementById("manual-error");

  function showError(msg) {
    errorBox.textContent = msg;
    errorBox.classList.remove("d-none");
  }

  function clearError() {
    errorBox.textContent = "";
    errorBox.classList.add("d-none");
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearError();

    const value = urlInput.value.trim();
    if (!value) {
      showError("Please enter a URL to analyse.");
      urlInput.focus();
      return;
    }
    if (/\s/.test(value)) {
      showError("Please enter a single URL without spaces.");
      urlInput.focus();
      return;
    }

    UI.setButtonLoading(submitBtn, true, "Analysing...");
    try {
      const result = await window.QRShieldAPI.scanUrl(value);
      sessionStorage.setItem("qrshield_last_scan", JSON.stringify(result));
      window.location.href = "/pages/result.html";
    } catch (err) {
      showError(err.message || "Could not analyse that URL.");
      UI.toast(err.message || "URL analysis failed.", "error");
      UI.setButtonLoading(submitBtn, false);
    }
  });
});
