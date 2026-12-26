// (() => {
//   const url = window.location.href;
//   if (!url.startsWith("http://") && !url.startsWith("https://")) return;

//   const host = window.location.hostname.toLowerCase();
//   const rootName = host.split(".").slice(-2, -1)[0] || host;
//   const textLower = (document.body?.innerText || "").toLowerCase();
//   const title = (document.title || "").trim();

//   // Links breakdown directly from live DOM
//   let selfRef = 0, emptyRef = 0, extRef = 0;
//   document.querySelectorAll("a[href]").forEach((a) => {
//     const href = (a.getAttribute("href") || "").trim();
//     if (!href || href === "#" || href.toLowerCase().startsWith("javascript:")) {
//       emptyRef++;
//     } else if (href.startsWith("/") || (rootName && href.toLowerCase().includes(rootName))) {
//       selfRef++;
//     } else {
//       extRef++;
//     }
//   });

//   // External form submission check
//   const hasExternalFormSubmit = Array.from(document.querySelectorAll("form")).some((f) => {
//     const action = (f.getAttribute("action") || "").trim().toLowerCase();
//     return action.startsWith("http") && rootName && !action.includes(rootName);
//   }) ? 1 : 0;

//   const domFeatures = {
//     HasTitle: title ? 1 : 0,
//     HasFavicon: document.querySelector('link[rel*="icon" i]') ? 1 : 0,
//     IsResponsive: document.querySelector('meta[name="viewport"]') ? 1 : 0,
//     HasDescription: document.querySelector('meta[name="description"]') ? 1 : 0,
//     NoOfiFrame: document.querySelectorAll("iframe").length,
//     HasExternalFormSubmit: hasExternalFormSubmit,
//     HasSubmitButton: document.querySelector('input[type="submit"], button[type="submit"]') ? 1 : 0,
//     HasHiddenFields: document.querySelector('input[type="hidden"]') ? 1 : 0,
//     HasPasswordField: document.querySelector('input[type="password"]') ? 1 : 0,
//     HasSocialNet: ["facebook.com", "twitter.com", "x.com", "linkedin.com", "instagram.com"].some((s) =>
//       textLower.includes(s)
//     ) ? 1 : 0,
//     Bank: textLower.includes("bank") ? 1 : 0,
//     Pay: textLower.includes("pay") ? 1 : 0,
//     Crypto: textLower.includes("crypto") ? 1 : 0,
//     HasCopyrightInfo: (textLower.includes("copyright") || textLower.includes("©")) ? 1 : 0,
//     NoOfImage: document.querySelectorAll("img").length,
//     NoOfCSS: document.querySelectorAll('link[rel*="stylesheet" i]').length,
//     NoOfJS: document.querySelectorAll("script").length,
//     NoOfSelfRef: selfRef,
//     NoOfEmptyRef: emptyRef,
//     NoOfExternalRef: extRef,

//   };

//   chrome.runtime.sendMessage({ type: "SCAN_DOM", url, dom_features: domFeatures }, (response) => {
//     if (chrome.runtime.lastError) {
//       console.error("[Phishing Shield] runtime error:", chrome.runtime.lastError.message);
//       return;
//     }
//     if (!response?.ok) {
//       console.error("[Phishing Shield] API failed:", response);
//       return;
//     }
//     injectStatusBanner(response.data);
//   });

//   function injectStatusBanner(data) {
//     const existing = document.getElementById("phishing-shield-banner");
//     if (existing) existing.remove();

//     const pct = (data.phishing_probability * 100).toFixed(1);
//     const legit = (data.legitimate_probability * 100).toFixed(1);
//     const banner = document.createElement("div");
//     banner.id = "phishing-shield-banner";

//     let bg, msgText;
//     if (data.action === "BLOCK") {
//       bg = "linear-gradient(90deg, #b82348, #d6335c)";
//       msgText = `Phishing Shield AI Warning: High risk (${pct}% phishing). Avoid entering passwords or payment details.`;
//     } else if (data.action === "WARN") {
//       bg = "linear-gradient(90deg, #b45309, #d97706)";
//       msgText = `Phishing Shield AI Caution: Suspicious signals detected (${pct}% risk). Verify the domain before signing in.`;
//     } else {
//       bg = "linear-gradient(90deg, #166549, #1f8f66)";
//       msgText = `Phishing Shield AI Verified Safe: ${legit}% legitimate (${data.tier === "tier2_full_dom" ? "Tier 2 DOM" : "Tier 1 URL"} scan).`;
//     }

//     banner.style.cssText = [
//       "position: fixed",
//       "top: 0",
//       "left: 0",
//       "right: 0",
//       "z-index: 2147483647",
//       `background: ${bg}`,
//       "color: #ffffff",
//       "padding: 10px 18px",
//       "font-family: system-ui, -apple-system, sans-serif",
//       "font-size: 13px",
//       "font-weight: 500",
//       "display: flex",
//       "align-items: center",
//       "justify-content: space-between",
//       "box-shadow: 0 6px 20px rgba(0,0,0,0.22)",
//       "transition: opacity 0.4s ease",
//     ].join(";");

//     const msg = document.createElement("span");
//     msg.textContent = msgText;

//     const closeBtn = document.createElement("button");
//     closeBtn.textContent = "Dismiss";
//     closeBtn.style.cssText = [
//       "margin-left: 16px",
//       "background: rgba(255,255,255,0.2)",
//       "border: 1px solid rgba(255,255,255,0.45)",
//       "color: #fff",
//       "padding: 4px 11px",
//       "border-radius: 8px",
//       "cursor: pointer",
//       "font-weight: 600",
//       "font-size: 12px",
//     ].join(";");
//     closeBtn.addEventListener("click", () => banner.remove());

//     banner.appendChild(msg);
//     banner.appendChild(closeBtn);
//     document.body?.prepend(banner);

//     // Auto-dismiss green verified bar after 4.5s so browsing stays clean
//     if (data.action === "ALLOW") {
//       setTimeout(() => {
//         banner.style.opacity = "0";
//         setTimeout(() => banner.remove(), 400);
//       }, 4500);
//     }
//   }
// })();

(() => {
  const url = window.location.href;
  if (!url.startsWith("http://") && !url.startsWith("https://")) return;

  const host = window.location.hostname.toLowerCase();
  const rootName = host.split(".").slice(-2, -1)[0] || host;
  const textLower = (document.body?.innerText || "").toLowerCase();
  const title = (document.title || "").trim();

  // HTML structure metrics (missing earlier — prevented Tier 2 from seeing 0s)
  const htmlText = document.documentElement?.outerHTML || "";
  const lines = htmlText.split(/\r?\n/);
  const lineOfCode = lines.length;
  const largestLineLength = lines.reduce((max, line) => Math.max(max, line.length), 0);

  // Title-to-domain and title-to-URL overlap scores
  const titleWords = new Set(title.toLowerCase().match(/\w+/g) || []);
  const domainWords = new Set(rootName.toLowerCase().match(/\w+/g) || []);
  const urlWords = new Set(url.toLowerCase().match(/\w+/g) || []);
  const intersectCount = (a, b) => [...a].filter((word) => b.has(word)).length;

  const domainTitleMatchScore = domainWords.size
    ? (intersectCount(domainWords, titleWords) / domainWords.size) * 100
    : 0;
  const urlTitleMatchScore = urlWords.size
    ? (intersectCount(urlWords, titleWords) / urlWords.size) * 100
    : 0;

  // Links breakdown directly from live DOM
  let selfRef = 0,
    emptyRef = 0,
    extRef = 0;
  document.querySelectorAll("a[href]").forEach((a) => {
    const href = (a.getAttribute("href") || "").trim();
    if (!href || href === "#" || href.toLowerCase().startsWith("javascript:")) {
      emptyRef++;
    } else if (href.startsWith("/") || (rootName && href.toLowerCase().includes(rootName))) {
      selfRef++;
    } else {
      extRef++;
    }
  });

  // External form submission check
  const hasExternalFormSubmit = Array.from(document.querySelectorAll("form")).some((f) => {
    const action = (f.getAttribute("action") || "").trim().toLowerCase();
    return action.startsWith("http") && rootName && !action.includes(rootName);
  })
    ? 1
    : 0;

  const domFeatures = {
    LineOfCode: lineOfCode,
    LargestLineLength: largestLineLength,
    HasTitle: title ? 1 : 0,
    DomainTitleMatchScore: domainTitleMatchScore,
    URLTitleMatchScore: urlTitleMatchScore,
    HasFavicon: document.querySelector('link[rel*="icon" i]') ? 1 : 0,
    Robots: document.querySelector('meta[name="robots" i]') ? 1 : 0,
    IsResponsive: document.querySelector('meta[name="viewport"]') ? 1 : 0,
    HasDescription: document.querySelector('meta[name="description"]') ? 1 : 0,
    NoOfiFrame: document.querySelectorAll("iframe").length,
    HasExternalFormSubmit: hasExternalFormSubmit,
    HasSubmitButton: document.querySelector('input[type="submit"], button[type="submit"]') ? 1 : 0,
    HasHiddenFields: document.querySelector('input[type="hidden"]') ? 1 : 0,
    HasPasswordField: document.querySelector('input[type="password"]') ? 1 : 0,
    HasSocialNet: ["facebook.com", "twitter.com", "x.com", "linkedin.com", "instagram.com"].some(
      (s) => textLower.includes(s)
    )
      ? 1
      : 0,
    Bank: textLower.includes("bank") ? 1 : 0,
    Pay: textLower.includes("pay") ? 1 : 0,
    Crypto: textLower.includes("crypto") ? 1 : 0,
    HasCopyrightInfo: textLower.includes("copyright") || textLower.includes("©") ? 1 : 0,
    NoOfImage: document.querySelectorAll("img").length,
    NoOfCSS: document.querySelectorAll('link[rel*="stylesheet" i]').length,
    NoOfJS: document.querySelectorAll("script").length,
    NoOfSelfRef: selfRef,
    NoOfEmptyRef: emptyRef,
    NoOfExternalRef: extRef,
  };

  chrome.runtime.sendMessage({ type: "SCAN_DOM", url, dom_features: domFeatures }, (response) => {
    if (chrome.runtime.lastError) {
      console.error("[Phishing Shield] runtime error:", chrome.runtime.lastError.message);
      return;
    }
    if (!response?.ok) {
      console.error("[Phishing Shield] API failed:", response);
      return;
    }
    injectStatusBanner(response.data);
  });

  function injectStatusBanner(data) {
    const existing = document.getElementById("phishing-shield-banner");
    if (existing) existing.remove();

    const pct = (data.phishing_probability * 100).toFixed(1);
    const legit = (data.legitimate_probability * 100).toFixed(1);
    const banner = document.createElement("div");
    banner.id = "phishing-shield-banner";

    let bg, msgText;
    if (data.action === "BLOCK") {
      bg = "linear-gradient(90deg, #b82348, #d6335c)";
      msgText = `Phishing Shield AI Warning: High risk (${pct}% phishing). Avoid entering passwords or payment details.`;
    } else if (data.action === "WARN") {
      bg = "linear-gradient(90deg, #b45309, #d97706)";
      msgText = `Phishing Shield AI Caution: Suspicious signals detected (${pct}% risk). Verify the domain before signing in.`;
    } else {
      bg = "linear-gradient(90deg, #166549, #1f8f66)";
      msgText = `Phishing Shield AI Verified Safe: ${legit}% legitimate (${
        data.tier === "tier2_full_dom" ? "Tier 2 DOM" : "Tier 1 URL"
      } scan).`;
    }

    banner.style.cssText = [
      "position: fixed",
      "top: 0",
      "left: 0",
      "right: 0",
      "z-index: 2147483647",
      `background: ${bg}`,
      "color: #ffffff",
      "padding: 10px 18px",
      "font-family: system-ui, -apple-system, sans-serif",
      "font-size: 13px",
      "font-weight: 500",
      "display: flex",
      "align-items: center",
      "justify-content: space-between",
      "box-shadow: 0 6px 20px rgba(0,0,0,0.22)",
      "transition: opacity 0.4s ease",
    ].join(";");

    const msg = document.createElement("span");
    msg.textContent = msgText;

    const closeBtn = document.createElement("button");
    closeBtn.textContent = "Dismiss";
    closeBtn.style.cssText = [
      "margin-left: 16px",
      "background: rgba(255,255,255,0.2)",
      "border: 1px solid rgba(255,255,255,0.45)",
      "color: #fff",
      "padding: 4px 11px",
      "border-radius: 8px",
      "cursor: pointer",
      "font-weight: 600",
      "font-size: 12px",
    ].join(";");
    closeBtn.addEventListener("click", () => banner.remove());

    banner.appendChild(msg);
    banner.appendChild(closeBtn);
    document.body?.prepend(banner);

    // Auto-dismiss green verified bar after 4.5s so browsing stays clean
    if (data.action === "ALLOW") {
      setTimeout(() => {
        banner.style.opacity = "0";
        setTimeout(() => banner.remove(), 400);
      }, 4500);
    }
  }
})();