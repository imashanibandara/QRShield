/* ==========================================================================
   QRShield Login & Registration Page Logic
   ========================================================================== */

document.addEventListener("DOMContentLoaded", () => {
  const UI = window.QRShieldUI;
  UI.renderNavbar("", { layout: "minimal" });
  UI.renderFooter();

  function wirePasswordToggle(btnId, inputId) {
    const btn = document.getElementById(btnId);
    const input = document.getElementById(inputId);
    if (!btn || !input) return;
    btn.addEventListener("click", () => {
      const showing = input.type === "text";
      input.type = showing ? "password" : "text";
      btn.textContent = showing ? "Show" : "Hide";
      btn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    });
  }

  function showError(box, msg) {
    box.textContent = msg;
    box.classList.remove("d-none");
  }

  // Login form
  const loginForm = document.getElementById("login-form");
  if (loginForm) {
    wirePasswordToggle("toggle-login-pw", "login-password");
    const emailEl = document.getElementById("login-email");
    const pwEl = document.getElementById("login-password");
    const errEl = document.getElementById("login-error");
    const btn = document.getElementById("btn-login-submit");

    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      errEl.classList.add("d-none");
      if (!emailEl.value.trim() || !pwEl.value) {
        showError(errEl, "Please enter both your email address and password.");
        return;
      }

      UI.setButtonLoading(btn, true, "Signing in...");
      try {
        await window.QRShieldAPI.login({
          email: emailEl.value.trim(),
          password: pwEl.value,
        });
        UI.toast("Welcome back!", "success");
        window.location.href = "/index.html";
      } catch (err) {
        showError(errEl, err.message || "Sign in failed.");
        UI.setButtonLoading(btn, false);
      }
    });
  }

  // Register form
  const regForm = document.getElementById("register-form");
  if (regForm) {
    wirePasswordToggle("toggle-reg-pw", "reg-password");
    const nameEl = document.getElementById("reg-name");
    const emailEl = document.getElementById("reg-email");
    const pwEl = document.getElementById("reg-password");
    const errEl = document.getElementById("reg-error");
    const btn = document.getElementById("btn-reg-submit");

    regForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      errEl.classList.add("d-none");

      if (nameEl.value.trim().length < 2) {
        showError(errEl, "Please enter your full name (at least 2 characters).");
        return;
      }
      if (!emailEl.value.trim()) {
        showError(errEl, "Please enter a valid email address.");
        return;
      }
      if (pwEl.value.length < 8) {
        showError(errEl, "Password must be at least 8 characters with a letter and a number.");
        return;
      }

      UI.setButtonLoading(btn, true, "Creating account...");
      try {
        await window.QRShieldAPI.register({
          full_name: nameEl.value.trim(),
          email: emailEl.value.trim(),
          password: pwEl.value,
        });
        UI.toast("Account created! You are now signed in.", "success");
        window.location.href = "/index.html";
      } catch (err) {
        showError(errEl, err.message || "Could not create your account.");
        UI.setButtonLoading(btn, false);
      }
    });
  }
});
