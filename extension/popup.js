const API_BASE = "http://127.0.0.1:8000";

function render(data) {
  const pct = (data.phishing_probability * 100).toFixed(1);
  const legit = (data.legitimate_probability * 100).toFixed(1);
  const lookalike = data.guardrails?.lookalike;
  const wasShortened = Boolean(data.guardrails?.was_shortened);
  const redirects = Number(data.redirects || 0);

  const badge = document.getElementById("actionBadge");
  const fill = document.getElementById("barFill");
  badge.className = `badge ${data.action.toLowerCase()}`;

  if (lookalike) {
    badge.textContent = `LOOKALIKE — ${lookalike.lookalike_of.toUpperCase()}`;
    badge.title = `Similarity: ${lookalike.similarity}${lookalike.is_punycode ? " (punycode)" : ""}`;
  } else if (data.action === "BLOCK") {
    badge.textContent = "BLOCK — HIGH RISK";
    badge.title = "";
  } else if (data.action === "WARN") {
    badge.textContent = redirects >= 3 ? `WARN — ${redirects} REDIRECTS` : "WARN — SUSPICIOUS";
    badge.title = "";
  } else {
    badge.textContent = "ALLOW — SAFE";
    badge.title = "";
  }

  fill.style.width = `${Math.max(Number(pct), 2)}%`;
  fill.style.background =
    data.action === "BLOCK" ? "#c92a4c" : data.action === "WARN" ? "#d97706" : "#1f8f66";

  document.getElementById("probValue").textContent = `${pct}%`;
  document.getElementById("legitScore").textContent = `${legit}%`;
  document.getElementById("latencyVal").textContent = `${data.latency_ms} ms`;
  document.getElementById("tabUrl").textContent = data.final_url || data.url;

  const tierPill = document.getElementById("tierPill");
  if (data.tier1_probability !== undefined && data.tier2_probability !== undefined) {
    const t1 = (data.tier1_probability * 100).toFixed(1);
    const t2 = (data.tier2_probability * 100).toFixed(1);
    tierPill.textContent = `T1: ${t1}% | T2: ${t2}%`;
  } else {
    tierPill.textContent =
      data.tier === "tier2_full_dom" ? "Tier 2 · DOM" : "Tier 1 · URL";
  }

  tierPill.title = wasShortened
    ? `Unrolled shortened URL (${redirects} redirect${redirects === 1 ? "" : "s"})`
    : "";
}

async function loadActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url) return;

  document.getElementById("tabUrl").textContent = tab.url;
  const cached = await chrome.storage.local.get(`tab_${tab.id}`);
  if (cached[`tab_${tab.id}`]) {
    render(cached[`tab_${tab.id}`]);
  }

  document.getElementById("rescanBtn").addEventListener("click", async () => {
    const res = await fetch(`${API_BASE}/predict/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: tab.url }),
    });
    if (res.ok) {
      const data = await res.json();
      await chrome.storage.local.set({ [`tab_${tab.id}`]: data });
      render(data);
    }
  });
}

document.addEventListener("DOMContentLoaded", loadActiveTab);