/* ==========================================================================
   QRShield Home Command Center
   - Primary QR upload, preview, laser scan beam & 4-stage pipeline
   - Interactive Detection Module Matrix hover/click inspector
   ========================================================================== */

document.addEventListener("DOMContentLoaded", () => {
  const UI = window.QRShieldUI;
  UI.renderNavbar("scan");
  UI.renderFooter();

  // Interactive detection matrix (highlights real rules from app/rules/rule_definitions.py)
  const MODULES = [
    { id: "URL-02", label: "IP Host", weight: "+35 pts", cls: "risk-high", title: "Raw IP Address Hostname", desc: "Flags links using raw IPv4/IPv6 addresses (e.g. 192.168.x.x) instead of a recognisable public domain name." },
    { id: "URL-03", label: "Punycode", weight: "+40 pts", cls: "risk-high", title: "Punycode / Lookalike Domain", desc: "Detects xn-- encoded and non-ASCII homograph characters often used to imitate trusted banking or university sites." },
    { id: "URL-04", label: "@ Disguise", weight: "+30 pts", cls: "risk-medium", title: "'@' Authority Trick", desc: "Detects userinfo before '@' where browsers silently ignore the fake brand name and navigate to the real host after '@'." },
    { id: "URL-07", label: "Shorteners", weight: "+25 pts", cls: "risk-medium", title: "URL Shortener Obfuscation", desc: "Warns on bit.ly, tinyurl.com, t.co, and similar shorteners that hide the true destination from the user." },
    { id: "PAY-01", label: "CRC-16", weight: "+50 pts", cls: "risk-high", title: "EMVCo / LANKAQR Integrity", desc: "Validates the EMVCo Tag 63 CRC-16/CCITT-FALSE checksum offline to spot corrupted or tampered payment QR payloads." },
    { id: "WIFI-01", label: "Open Wi-Fi", weight: "+25 pts", cls: "risk-medium", title: "Unencrypted Wi-Fi Config", desc: "Flags open/WEP Wi-Fi QR codes and masks real passwords so secrets are never stored or echoed back." },
    { id: "TI-01", label: "Verified DB", weight: "+80 pts", cls: "risk-high", title: "Admin-Verified Threat Intel", desc: "Matches domains, URLs, and payloads approved through QRShield's community reporting & admin review queue." },
  ];

  const chipGrid = document.getElementById("module-chip-grid");
  const inspId = document.getElementById("mod-insp-id");
  const inspWeight = document.getElementById("mod-insp-weight");
  const inspTitle = document.getElementById("mod-insp-title");
  const inspDesc = document.getElementById("mod-insp-desc");

  function selectModule(idx) {
    const mod = MODULES[idx];
    if (!mod || !chipGrid) return;
    Array.from(chipGrid.children).forEach((c, i) => c.classList.toggle("is-active", i === idx));
    inspId.textContent = mod.id;
    inspWeight.textContent = mod.weight;
    inspWeight.className = `status-pill ${mod.cls} tabular-nums`;
    inspTitle.textContent = mod.title;
    inspDesc.textContent = mod.desc;
  }

  if (chipGrid) {
    MODULES.forEach((mod, idx) => {
      const chip = UI.el("button", {
        type: "button",
        class: `qs-module-chip${idx === 0 ? " is-active" : ""}`,
        onClick: () => selectModule(idx),
      }, [
        UI.el("span", { class: "chip-dot", "aria-hidden": "true" }),
        UI.el("span", { text: mod.label }),
      ]);
      chip.addEventListener("mouseenter", () => selectModule(idx));
      chipGrid.appendChild(chip);
    });
  }

  // QR Scanner Logic
  const MAX_BYTES = 5 * 1024 * 1024;
  const ALLOWED_EXT = [".png", ".jpg", ".jpeg", ".webp", ".bmp"];

  const dropzone = document.getElementById("qr-dropzone");
  const fileInput = document.getElementById("qr-file-input");
  const cameraInput = document.getElementById("qr-camera-input");
  const idleView = document.getElementById("dropzone-idle");
  const previewView = document.getElementById("dropzone-preview");
  const previewWrap = document.getElementById("qr-preview-wrap");
  const previewImg = document.getElementById("qr-preview-img");
  const fileMeta = document.getElementById("qr-file-meta");
  const btnChoose = document.getElementById("btn-choose-file");
  const btnCamera = document.getElementById("btn-use-camera");
  const btnChange = document.getElementById("btn-change-file");
  const btnScan = document.getElementById("btn-scan-now");
  const errorBox = document.getElementById("scan-error");
  const progressBox = document.getElementById("scan-progress");
  const progressText = document.getElementById("scan-progress-text");
  const stepEls = Array.from(progressBox.querySelectorAll(".qs-step"));

  let selectedFile = null;
  let previewObjectUrl = null;
  let stepTimer = null;

  function showError(msg) {
    errorBox.textContent = msg;
    errorBox.classList.remove("d-none");
  }

  function clearError() {
    errorBox.textContent = "";
    errorBox.classList.add("d-none");
  }

  function resetPreview() {
    selectedFile = null;
    if (previewObjectUrl) {
      URL.revokeObjectURL(previewObjectUrl);
      previewObjectUrl = null;
    }
    previewImg.removeAttribute("src");
    idleView.classList.remove("d-none");
    previewView.classList.add("d-none");
    if (previewWrap) previewWrap.classList.remove("is-scanning");
    dropzone.classList.remove("has-file");
    fileInput.value = "";
    cameraInput.value = "";
    clearError();
  }

  function selectFile(file) {
    clearError();
    if (!file) return;
    const lowerName = (file.name || "").toLowerCase();
    const validExt = ALLOWED_EXT.some((ext) => lowerName.endsWith(ext));
    const isImageMime = (file.type || "").startsWith("image/");

    if (!validExt && !isImageMime) {
      showError("Unsupported file type. Please choose a PNG, JPG, WebP, or BMP image.");
      return;
    }
    if (file.size === 0) {
      showError("That file appears to be empty. Please choose a valid QR image.");
      return;
    }
    if (file.size > MAX_BYTES) {
      showError("Image exceeds the 5 MB limit. Please upload a smaller screenshot or photo.");
      return;
    }

    selectedFile = file;
    if (previewObjectUrl) URL.revokeObjectURL(previewObjectUrl);
    previewObjectUrl = URL.createObjectURL(file);
    previewImg.src = previewObjectUrl;
    fileMeta.textContent = `${file.name || "camera-capture.jpg"} • ${UI.formatBytes(file.size)}`;
    idleView.classList.add("d-none");
    previewView.classList.remove("d-none");
    dropzone.classList.add("has-file");
  }

  function setStep(activeIndex, message) {
    stepEls.forEach((stepEl, idx) => {
      stepEl.classList.toggle("is-done", idx < activeIndex);
      stepEl.classList.toggle("is-active", idx === activeIndex);
    });
    if (message) progressText.textContent = message;
  }

  function startProgressAnimation() {
    if (previewWrap) previewWrap.classList.add("is-scanning");
    progressBox.classList.remove("d-none");
    const messages = [
      "[01/04] Decoding QR matrix in memory with OpenCV...",
      "[02/04] Classifying payload (URL / Wi-Fi / EMVCo LANKAQR / text)...",
      "[03/04] Evaluating static heuristic rules & verified threat DB...",
      "[04/04] Compiling analyst verdict...",
    ];
    let current = 0;
    setStep(0, messages[0]);
    stepTimer = window.setInterval(() => {
      if (current < 2) {
        current += 1;
        setStep(current, messages[current]);
      }
    }, 320);
  }

  function stopProgressAnimation(succeeded) {
    if (previewWrap) previewWrap.classList.remove("is-scanning");
    if (stepTimer) {
      window.clearInterval(stepTimer);
      stepTimer = null;
    }
    if (succeeded) {
      setStep(3, "Verdict ready — opening Investigation Workbench...");
      stepEls[3].classList.add("is-done");
    } else {
      progressBox.classList.add("d-none");
    }
  }

  btnChoose.addEventListener("click", (e) => { e.stopPropagation(); fileInput.click(); });
  btnCamera.addEventListener("click", (e) => { e.stopPropagation(); cameraInput.click(); });
  btnChange.addEventListener("click", (e) => { e.stopPropagation(); resetPreview(); });

  dropzone.addEventListener("click", () => { if (!selectedFile) fileInput.click(); });
  dropzone.addEventListener("keydown", (e) => {
    if (!selectedFile && (e.key === "Enter" || e.key === " ")) {
      e.preventDefault();
      fileInput.click();
    }
  });

  fileInput.addEventListener("change", () => {
    if (fileInput.files && fileInput.files[0]) selectFile(fileInput.files[0]);
  });
  cameraInput.addEventListener("change", () => {
    if (cameraInput.files && cameraInput.files[0]) selectFile(cameraInput.files[0]);
  });

  ["dragenter", "dragover"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      if (!selectedFile) dropzone.classList.add("is-dragover");
    });
  });
  ["dragleave", "drop"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.remove("is-dragover");
    });
  });
  dropzone.addEventListener("drop", (e) => {
    const files = e.dataTransfer && e.dataTransfer.files;
    if (files && files[0]) selectFile(files[0]);
  });

  btnScan.addEventListener("click", async (e) => {
    e.stopPropagation();
    if (!selectedFile) return;

    clearError();
    UI.setButtonLoading(btnScan, true, "Analysing...");
    btnChange.disabled = true;
    startProgressAnimation();

    try {
      const result = await window.QRShieldAPI.scanQrImage(selectedFile);
      stopProgressAnimation(true);
      sessionStorage.setItem("qrshield_last_scan", JSON.stringify(result));
      window.setTimeout(() => {
        window.location.href = "/pages/result.html";
      }, 280);
    } catch (err) {
      stopProgressAnimation(false);
      showError(err.message || "Could not decode this QR code image.");
      UI.toast(err.message || "QR scan failed.", "error");
      UI.setButtonLoading(btnScan, false);
      btnChange.disabled = false;
    }
  });
});
