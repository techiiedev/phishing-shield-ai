const API_BASE = "http://127.0.0.1:8000";

function isScannableUrl(url) {
  return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

function updateBadge(tabId, action) {
  if (!tabId) return;
  if (action === "BLOCK") {
    chrome.action.setBadgeText({ tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#c92a4c" });
  } else if (action === "WARN") {
    chrome.action.setBadgeText({ tabId, text: "?" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#d97706" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "OK" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#1f8f66" });
  }
}

async function scanTier1(tabId, url) {
  if (!isScannableUrl(url)) return;
  try {
    const res = await fetch(`${API_BASE}/predict/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!res.ok) return;
    const data = await res.json();
    await chrome.storage.local.set({ [`tab_${tabId}`]: data });
    updateBadge(tabId, data.action);
  } catch (_) {
    chrome.action.setBadgeText({ tabId, text: "OFF" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#70544f" });
  }
}

// Tier 1: Fast URL check when a tab starts navigating
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && tab.url && isScannableUrl(tab.url)) {
    scanTier1(tabId, tab.url);
  }
});

// Tier 2: Receive live dom_features from content.js
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "SCAN_DOM" && sender.tab?.id) {
    const tabId = sender.tab.id;
    fetch(`${API_BASE}/predict/dom`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: message.url,
        dom_features: message.dom_features,
        redirects: 0,
      }),
    })
      .then((res) => (res.ok ? res.json() : null))
      .then(async (data) => {
        if (data) {
          await chrome.storage.local.set({ [`tab_${tabId}`]: data });
          updateBadge(tabId, data.action);
          sendResponse({ ok: true, data });
        } else {
          sendResponse({ ok: false });
        }
      })
      .catch(() => sendResponse({ ok: false }));
    return true; // keep async message channel open
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove(`tab_${tabId}`);
});