document.addEventListener("DOMContentLoaded", () => {
  // 14 Curated Real & Phishing Test URLs
  const PRESET_LINKS = [
    // Real / Legitimate (7)
    { label: "Google", url: "https://www.google.com", type: "safe" },
    { label: "GitHub", url: "https://github.com", type: "safe" },
    { label: "LinkedIn Feed", url: "https://www.linkedin.com/feed/foryou/", type: "safe" },
    { label: "Wikipedia", url: "https://www.wikipedia.org", type: "safe" },
    { label: "Stack Overflow", url: "https://stackoverflow.com", type: "safe" },
    { label: "McAfee India", url: "https://www.mcafee.com/en-in/index.html", type: "safe" },
    { label: "Foundit Career", url: "https://www.foundit.in/career-services/profile-highlighter", type: "safe" },

    // Phishing / Suspicious (7)
    { label: "Billing Update", url: "http://secure-billing-update.com/account?id=4921&verify=true", type: "risk" },
    { label: "IP + Obfuscated", url: "http://192.168.1.1/login?user=%61%64%6d%69%6e&pass=123", type: "risk" },
    { label: "Spoofed PayPal", url: "https://www.paypal.com.verify-account.xyz/login", type: "risk" },
    { label: "Fake Bank Login", url: "http://hdfc-secure-kyc-update.top/verify?session=991", type: "risk" },
    { label: "Crypto Airdrop", url: "http://claim-free-btc-wallet-now.click/connect", type: "risk" },
    { label: "Amazon Refund", url: "http://amazon-support-refund.info/signin?ref=8821", type: "risk" },
    { label: "Microsoft Alert", url: "http://login.microsoftonline.verify-id.ru/auth?token=%20", type: "risk" },
  ];

  const GAUGE_CIRCUMFERENCE = 270.18;

  // State
  let activeTier = "url"; // "url" (Tier 1) | "dom" (Tier 2)
  let activeFilter = "all";
  let currentFeatures = {};
  let historyItems = [];
  let isScanning = false;

  // Elements
  const htmlEl = document.documentElement;
  const themeToggle = document.getElementById("themeToggle");
  const sunIcon = document.getElementById("sunIcon");
  const moonIcon = document.getElementById("moonIcon");

  const form = document.getElementById("scanForm");
  const urlInput = document.getElementById("urlInput");
  const inputWrap = urlInput ? urlInput.closest(".input-wrap") : null;
  const clearBtn = document.getElementById("clearBtn");
  const scanBtn = document.getElementById("scanBtn");
  const btnLabel = scanBtn ? scanBtn.querySelector(".btn-label") : null;
  const errorBanner = document.getElementById("errorBanner");

  const tier1Btn = document.getElementById("tier1Btn");
  const tier2Btn = document.getElementById("tier2Btn");
  const presetGrid = document.getElementById("presetGrid");
  const filterPills = document.querySelectorAll(".filter-pill");
  const featureSearch = document.getElementById("featureSearch");
  const clearHistoryBtn = document.getElementById("clearHistoryBtn");

  // --- Strict URL Validation ---
  function isValidUrl(raw) {
    const s = (raw || "").trim();
    if (!s || /\s/.test(s)) return false;

    // Reject non-http(s) schemes like javascript:, ftp:, mailto:
    if (s.includes("://") && !/^https?:\/\//i.test(s)) return false;

    const candidate = /^https?:\/\//i.test(s) ? s : "https://" + s;
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch (_) {
      return false;
    }

    const host = (parsed.hostname || "").toLowerCase();
    if (!host) return false;

    // Allow IPv4 addresses (e.g., 192.168.1.1)
    const ipv4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
    if (ipv4.test(host)) return true;

    // Require a valid domain with at least one dot and a 2–24 letter TLD
    if (!host.includes(".") || host.startsWith(".") || host.endsWith(".") || host.includes("..")) {
      return false;
    }
    const labels = host.split(".");
    const tld = labels[labels.length - 1];
    if (!/^[a-z]{2,24}$/.test(tld)) return false;

    return labels.every((lbl) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(lbl));
  }

  function showError(msg) {
    if (!errorBanner) return;
    errorBanner.textContent = msg;
    errorBanner.classList.remove("hidden");
  }

  function hideError() {
    if (!errorBanner) return;
    errorBanner.classList.add("hidden");
  }

  function updateValidationState(showMessage = true) {
    if (!urlInput || !scanBtn) return false;
    const val = urlInput.value.trim();

    if (clearBtn) {
      clearBtn.classList.toggle("hidden", !val);
    }

    if (!val) {
      scanBtn.disabled = true;
      hideError();
      return false;
    }

    const valid = isValidUrl(val);
    scanBtn.disabled = !valid || isScanning;

    if (!valid && showMessage) {
      showError("This is not a valid URL. Enter a domain like https://example.com or an IP like http://192.168.1.1/login.");
    } else if (valid) {
      hideError();
    }
    return valid;
  }

  // --- Theme Handling ---
  function applyTheme(theme) {
    htmlEl.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("ps-theme", theme);
    } catch (_) {}
    const isDark = theme === "dark";
    if (sunIcon) sunIcon.classList.toggle("hidden", isDark);
    if (moonIcon) moonIcon.classList.toggle("hidden", !isDark);
  }

  let savedTheme = "light";
  try {
    savedTheme = localStorage.getItem("ps-theme") || "light";
  } catch (_) {}
  applyTheme(savedTheme);

  if (themeToggle) {
    themeToggle.addEventListener("click", () => {
      const next = htmlEl.getAttribute("data-theme") === "dark" ? "light" : "dark";
      applyTheme(next);
    });
  }

  // --- Tier Switch ---
  function setTier(tier) {
    activeTier = "url"; // Web UI is strictly Tier 1; Tier 2 is used by the Chrome extension
    if (tier1Btn) tier1Btn.classList.add("active");
    if (tier2Btn) tier2Btn.classList.remove("active");
    if (btnLabel) btnLabel.textContent = "Analyze URL";
  }

  if (tier1Btn) tier1Btn.addEventListener("click", () => setTier("url"));
  // if (tier2Btn) tier2Btn.addEventListener("click", () => setTier("dom"));

  // --- Presets Rendering ---
  function renderPresets() {
    if (!presetGrid) return;
    presetGrid.innerHTML = "";
    const list = PRESET_LINKS.filter((p) => activeFilter === "all" || p.type === activeFilter);

    list.forEach((p) => {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = `preset-chip ${p.type}`;
      chip.title = p.url;

      const dot = document.createElement("span");
      dot.className = `dot ${p.type === "safe" ? "dot-allow" : "dot-block"}`;

      const text = document.createElement("span");
      text.textContent = p.label;

      chip.appendChild(dot);
      chip.appendChild(text);
      chip.addEventListener("click", () => {
        urlInput.value = p.url;
        updateValidationState(false);
        runScan(p.url);
      });
      presetGrid.appendChild(chip);
    });
  }

  filterPills.forEach((pill) => {
    pill.addEventListener("click", () => {
      filterPills.forEach((b) => b.classList.remove("active"));
      pill.classList.add("active");
      activeFilter = pill.dataset.filter || "all";
      renderPresets();
    });
  });

  renderPresets();

  // --- Input Helpers ---
  if (urlInput) {
    urlInput.addEventListener("input", () => updateValidationState(true));
  }

  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      urlInput.value = "";
      updateValidationState(false);
      urlInput.focus();
    });
  }

  if (featureSearch) {
    featureSearch.addEventListener("input", () => {
      renderFeatures(currentFeatures, featureSearch.value.trim().toLowerCase());
    });
  }

  if (clearHistoryBtn) {
    clearHistoryBtn.addEventListener("click", () => {
      historyItems = [];
      renderHistory();
    });
  }

  // Initial disabled state for empty input
  updateValidationState(false);

  // --- Form Submit ---
  if (form) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!updateValidationState(true)) return;
      runScan(urlInput.value.trim());
    });
  }

  // --- API Scan ---
  async function runScan(url) {
    if (!isValidUrl(url)) {
      showError("This is not a valid URL. Enter a domain like https://example.com.");
      if (scanBtn) scanBtn.disabled = true;
      return;
    }

    hideError();
    isScanning = true;
    if (scanBtn) scanBtn.disabled = true;
    if (btnLabel) btnLabel.textContent = activeTier === "url" ? "Scanning..." : "Fetching DOM...";
    if (inputWrap) inputWrap.classList.add("scanning");

    const endpoint = activeTier === "url" ? "/predict/url" : "/predict/dom";
    const body = activeTier === "url" ? { url } : { url, redirects: 0 };

    try {
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });

      if (!res.ok) {
        let detail = `Server returned HTTP ${res.status}`;
        try {
          const err = await res.json();
          if (err.detail) {
            detail = typeof err.detail === "string" ? err.detail : JSON.stringify(err.detail);
          }
        } catch (_) {}
        throw new Error(detail);
      }

      const data = await res.json();
      renderResult(data);
    } catch (err) {
      showError(`Scan failed: ${err.message}`);
    } finally {
      isScanning = false;
      if (btnLabel) btnLabel.textContent = activeTier === "url" ? "Analyze URL" : "Scan URL + DOM";
      if (inputWrap) inputWrap.classList.remove("scanning");
      updateValidationState(false);
    }
  }

  // --- Render Result ---
  function renderResult(data) {
    const panel = document.getElementById("resultPanel");
    if (panel) panel.classList.remove("hidden");

    const phishPct = Math.min(Math.max(data.phishing_probability * 100, 0), 100);
    const legitPct = Math.min(Math.max(data.legitimate_probability * 100, 0), 100);

    const gauge = document.getElementById("gaugeProgress");
    if (gauge) {
      const offset = GAUGE_CIRCUMFERENCE * (1 - phishPct / 100);
      gauge.style.strokeDashoffset = offset;
      gauge.style.stroke =
        data.action === "BLOCK"
          ? "var(--block)"
          : data.action === "WARN"
          ? "var(--warn)"
          : "var(--allow)";
    }

    const badgeClass = data.action === "BLOCK" ? "block" : data.action === "WARN" ? "warn" : "allow";
    const badgeText =
      data.action === "BLOCK"
        ? "BLOCK — HIGH RISK"
        : data.action === "WARN"
        ? "WARN — SUSPICIOUS"
        : "ALLOW — SAFE";

    document.getElementById("probText").textContent = `${phishPct.toFixed(1)}%`;
    document.getElementById("legitText").textContent = `${legitPct.toFixed(1)}%`;
    document.getElementById("latencyText").textContent = `${data.latency_ms} ms`;
    document.getElementById("scannedUrl").textContent = data.url;

    const badge = document.getElementById("actionBadge");
    badge.className = `action-badge ${badgeClass}`;
    document.getElementById("actionLabel").textContent = badgeText;

    document.getElementById("tierBadge").textContent =
      data.tier === "tier2_full_dom" ? "Tier 2 · Full DOM" : "Tier 1 · URL-Only";

    document.getElementById("phishShareBar").style.width = `${phishPct}%`;
    document.getElementById("legitShareBar").style.width = `${legitPct}%`;

    currentFeatures = data.features || {};
    document.getElementById("signalCountText").textContent = Object.keys(currentFeatures).length;
    renderFeatures(currentFeatures, featureSearch ? featureSearch.value.trim().toLowerCase() : "");

    historyItems.unshift(data);
    if (historyItems.length > 10) historyItems.pop();
    renderHistory();
  }

  function renderFeatures(features, query) {
    const grid = document.getElementById("featuresGrid");
    if (!grid) return;
    grid.innerHTML = "";

    const entries = Object.entries(features).filter(([k]) => !query || k.toLowerCase().includes(query));
    if (!entries.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "No features match your filter.";
      grid.appendChild(empty);
      return;
    }

    entries.forEach(([key, val]) => {
      const card = document.createElement("div");
      card.className = "feat-card";

      const name = document.createElement("div");
      name.className = "feat-name";
      name.title = key;
      name.textContent = key;

      const value = document.createElement("div");
      value.className = "feat-val";
      value.textContent = val;

      card.appendChild(name);
      card.appendChild(value);
      grid.appendChild(card);
    });
  }

  function renderHistory() {
    const el = document.getElementById("historyList");
    if (!el) return;
    el.innerHTML = "";

    if (!historyItems.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "No URLs scanned yet. Pick any sample link above or paste a URL to begin.";
      el.appendChild(empty);
      return;
    }

    historyItems.forEach((item) => {
      const row = document.createElement("div");
      row.className = "history-row";
      row.title = "Click to re-scan";

      const urlSpan = document.createElement("span");
      urlSpan.className = "history-url";
      urlSpan.textContent = item.url;

      const meta = document.createElement("div");
      meta.className = "history-meta";

      const prob = document.createElement("span");
      prob.className = "history-prob";
      prob.textContent = `${(item.phishing_probability * 100).toFixed(1)}%`;

      const action = document.createElement("span");
      action.className = `history-action ${item.action.toLowerCase()}`;
      action.textContent = item.action;

      meta.appendChild(prob);
      meta.appendChild(action);
      row.appendChild(urlSpan);
      row.appendChild(meta);

      row.addEventListener("click", () => {
        urlInput.value = item.url;
        updateValidationState(false);
        runScan(item.url);
      });

      el.appendChild(row);
    });
  }
});