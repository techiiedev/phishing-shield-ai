<div align="center">

# 🛡️ Phishing Shield AI

**Real-Time Two-Tier Phishing URL & Live DOM Threat Detection System**

*Powered by Calibrated `LinearSVC`, FastAPI, a modern warm-themed web dashboard, and a Manifest V3 Chrome Extension.*

[![Live Demo](https://img.shields.io/badge/Live_Demo-Render-46E3B7?style=for-the-badge&logo=render&logoColor=black)](https://phishing-shield-ai-sxvh.onrender.com)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![scikit-learn](https://img.shields.io/badge/ML-scikit--learn-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org/)
[![Chrome Extension](https://img.shields.io/badge/Extension-Manifest_V3-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)](#chrome-extension-setup)
[![Dataset](https://img.shields.io/badge/Dataset-PhiUSIIL_(UCI_967)-003B57?style=for-the-badge)](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)

[Live Dashboard](https://phishing-shield-ai-sxvh.onrender.com) • [Installation & Setup](#local-setup) • [Chrome Extension](#chrome-extension-setup) • [Model Analysis & Charts](#visual-analysis--model-evaluation) • [Disclaimer & Bias](#disclaimer--known-dataset-bias)

</div>

---

## Table of Contents

1. [Overview](#overview)
2. [Live Demo & Links](#live-demo--links)
3. [System Architecture & ML Pipelines](#system-architecture--ml-pipelines)
4. [Why Calibrated LinearSVC?](#why-calibrated-linearsvc)
5. [Project Structure](#project-structure)
6. [Training Environment (Google Colab)](#training-environment-google-colab)
7. [Visual Analysis & Model Evaluation](#visual-analysis--model-evaluation)
8. [API Reference](#api-reference)
9. [Local Setup](#local-setup)
10. [Chrome Extension Setup](#chrome-extension-setup)
11. [Advantages & Current Drawbacks](#advantages--current-drawbacks)
12. [Disclaimer & Known Dataset Bias](#disclaimer--known-dataset-bias)
13. [Future Improvements & Roadmap](#future-improvements--roadmap)
14. [Model Selection & Known Real-World Limitations]
15. [Dataset Credit & Citation](#dataset-credit--citation)
16. [Author](#author)

---

## Overview

**Phishing Shield AI** is an end-to-end machine learning cybersecurity system designed to detect phishing websites using a **two-tier architecture**:

* **Tier 1 — Pre-Click URL-Only Lexical Analysis (`POST /predict/url`):** Inspects 23 lexical features extracted purely from the URL origin (`scheme + domain`) in just a few milliseconds—ideal for instant scoring before a page loads.
* **Tier 2 — Live Rendered DOM Analysis (`POST /predict/dom`):** Triggered directly by the **Manifest V3 Chrome Extension** content script (`content.js`), which extracts lightweight DOM signals (`forms`, `password inputs`, `external form actions`, `iframes`, `links`, `meta tags`, etc.) from the live rendered webpage and sends a tiny `~500-byte` JSON payload (instead of shipping `500 KB` of raw HTML).

Both tiers feed into a unified **Risk Policy Engine** that maps calibrated phishing probabilities to clear, actionable decisions:
* 🟢 **ALLOW (`< 50%`):** Safe to proceed.
* 🟠 **WARN (`50% – 90%`):** Suspicious signals detected; verify the domain before entering credentials.
* 🔴 **BLOCK (`> 90%`):** High phishing risk; triggers a warning badge and in-page alert banner.

---

## Live Demo & Links

* **🌐 Live Web Dashboard & API:** [https://phishing-shield-ai-sxvh.onrender.com](https://phishing-shield-ai-sxvh.onrender.com)
* **📖 Interactive API Docs (Swagger):** [https://phishing-shield-ai-sxvh.onrender.com/docs](https://phishing-shield-ai-sxvh.onrender.com/docs)
* **🩺 Health Endpoint:** [https://phishing-shield-ai-sxvh.onrender.com/health](https://phishing-shield-ai-sxvh.onrender.com/health)

> **Note:** The live demo is hosted on Render's free tier, so if the service has been idle for ~15 minutes, the first request may take **30–50 seconds** to wake up.

---

## System Architecture & ML Pipelines

![Phishing Shield AI — Two-Tier ML Pipeline Architecture](assets/07_pipeline_architecture.png)

* **Pipeline Flow (`07_pipeline_architecture.png`):** Raw URLs enter **Tier 1** (23 lexical signals using `tld_probs.json` and `char_probs.json`) and/or **Tier 2** (live DOM signals extracted in the browser). Both streams pass through a scikit-learn preprocessing pipeline (`PowerTransformer` → `RobustScaler`) into **Calibrated SVC** models (`Sigmoid CV=3`) before hitting the **Policy Engine** (`ALLOW < 50%`, `WARN 50–90%`, `BLOCK > 90%`).

![Final Production Pipeline](assets/final_pipeline.png)

* **End-to-End Pipeline Diagram (`final_pipeline.png`):** Illustrates the finalized production deployment flow connecting the user interface, FastAPI backend, serialized `.joblib` models, and Chrome extension.

---

## Why Calibrated LinearSVC?

Multiple classifiers—including **Logistic Regression**, **KNN**, **Decision Tree**, **LinearSVC**, and **Kernel SVC (RBF)**—were trained and benchmarked across F1 score, phishing recall (Class 0), and per-URL inference latency.

**`LinearSVC` wrapped in `CalibratedClassifierCV(method="sigmoid", cv=3)`** was selected for production because:
1. **Sub-millisecond inference latency:** Significantly faster than KNN and RBF Kernel SVC on live HTTP requests and browser tab navigation.
2. **Calibrated probabilities:** Standard `LinearSVC` only outputs raw decision margins; wrapping it with Platt/Sigmoid calibration (`cv=3`) produces well-behaved probability scores required for the `50% / 90%` policy thresholds.
3. **Strong generalization & compact footprint:** Delivers `~0.99+` F1 score and high phishing recall with a small memory footprint well-suited for free-tier cloud hosting (Render).
4. **Preprocessing robustness:** Paired with `PowerTransformer` and `RobustScaler`, it handles heavily skewed URL lengths and count ratios without being dominated by outliers.

---

## Project Structure

```text
phishing-shield-api/
├── assets/
│   ├── 01_class_distribution.png        # Target class balance (PhiUSIIL dataset)
│   ├── 02_leakage_check.png             # URLSimilarityIndex target leakage analysis
│   ├── 03_top_feature_correlations.png  # Top 15 clean features correlated with target
│   ├── 04_confusion_matrices.png        # Tier 1 vs Tier 2 confusion matrices (Kernel SVC)
│   ├── 04_model_comparison.png          # F1, Phishing Recall & Latency benchmark
│   ├── 05_confusion_matrices.png        # Tier 1 vs Tier 2 confusion matrices (LinearSVC)
│   ├── 05_roc_comparison.png            # ROC curve comparison (Tier 1 vs Tier 2)
│   ├── 07_pipeline_architecture.png     # Two-tier ML pipeline architecture diagram
│   ├── exported_models_report.csv       # Exported model evaluation metrics table
│   └── final_pipeline.png               # Final end-to-end production pipeline visual
├── extension/                           # Manifest V3 Chrome Extension
│   ├── manifest.json                    # Extension permissions & background/content config
│   ├── background.js                    # Service worker (Tier 1 nav scan & Tier 2 relay)
│   ├── content.js                       # Live DOM feature extractor & warning/verified banner
│   ├── popup.html                       # Extension popup UI
│   ├── popup.css                        # Warm peach-cherry styling
│   └── popup.js                         # Active tab risk rendering & re-scan handler
├── models/
│   ├── tier1_url_calibrated.joblib      # Calibrated Tier 1 URL-only model pipeline
│   ├── tier2_dom_calibrated.joblib      # Calibrated Tier 2 full URL+DOM model pipeline
│   ├── feature_schema.json              # Ordered feature lists for Tier 1 & Tier 2
│   ├── tld_probs.json                   # Precomputed TLD legitimate probability lookup map
│   └── char_probs.json                  # Precomputed character continuation probability map
├── notebook/
│   └── Phishing_Shield_Complete_Pipeline.ipynb  # Full EDA, tuning & export notebook
├── src/
│   ├── __init__.py
│   ├── extractor.py                     # Lexical (Tier 1) & HTML/DOM (Tier 2) feature extraction
│   └── main.py                          # FastAPI server, URL validation & risk policy API
├── static/                              # Web dashboard (HTML/CSS/JS) with Day/Night mode
├── .gitignore
├── requirements.txt
└── README.md
```

---

## Training Environment (Google Colab)

All exploratory data analysis, target leakage verification, feature engineering, model comparison, hyperparameter tuning, calibration, and artifact export (`*.joblib`, `*.json`, `assets/*.png`, `exported_models_report.csv`) were performed using **Google Colab** (`notebook/Phishing_Shield_Complete_Pipeline.ipynb`) to take advantage of cloud compute resources for processing the 235,795-row PhiUSIIL dataset.

---

## Visual Analysis & Model Evaluation

All evaluation charts and reports are stored in [`assets/`](assets/). A summary of each artifact is below:

### 1. Target Class Distribution
![Target Class Distribution](assets/01_class_distribution.png)
* Shows the class balance in the PhiUSIIL dataset: **100,945 Phishing (`0`, 42.8%)** and **134,850 Legitimate (`1`, 57.2%)** URLs—well-balanced for supervised classification without aggressive resampling.

### 2. Target Leakage Check (`URLSimilarityIndex`)
![Target Leakage Check](assets/02_leakage_check.png)
* Demonstrates why **`URLSimilarityIndex`** was intentionally **dropped** before training: nearly every legitimate URL sits at `100`, creating artificial target leakage that would inflate offline accuracy and fail on real-world unseen URLs.

### 3. Top Feature Correlations
![Top 15 Clean Features Correlated with Legitimate URLs](assets/03_top_feature_correlations.png)
* Pearson correlation of the top 15 clean features with legitimate (`1`) websites. Signals like `HasSocialNet`, `HasCopyrightInfo`, `HasDescription`, `IsHTTPS`, and `DomainTitleMatchScore` correlate strongly with legitimate sites, while `SpacialCharRatioInURL` and `DigitRatioInURL` correlate negatively (indicating higher phishing risk).

### 4. Model Comparison Benchmark (Tier 1)
![Model Comparison: F1, Phishing Recall, and Latency](assets/04_model_comparison.png)
* Compares **Logistic Regression**, **KNN**, **Decision Tree**, **LinearSVC**, and **SVC (RBF)** across Test F1 Score, Phishing Recall (Class 0), and Inference Latency (`ms/URL`). While RBF SVC achieves slightly higher raw F1, **KNN** has much higher latency (`~1.6+ ms/URL`). `LinearSVC` strikes the best balance of accuracy, speed, and calibration stability.

### 5. Confusion Matrices — Kernel SVC (Tier 1 vs. Tier 2)
![Kernel SVC Confusion Matrices](assets/04_confusion_matrices.png)
* Side-by-side confusion matrices for **Kernel SVC**: Tier 1 (URL-Only) records `89` false negatives and `4` false positives, while adding DOM features in Tier 2 cuts false negatives down to just `8` and false positives to **`0`**.

### 6. Confusion Matrices — LinearSVC (Tier 1 vs. Tier 2)
![LinearSVC Confusion Matrices](assets/05_confusion_matrices.png)
* Side-by-side confusion matrices for our deployed **LinearSVC**: Tier 1 records `334` false negatives and `181` false positives on URL features alone, while Tier 2 (Full URL + DOM) drops errors to just `6` false negatives and **`0`** false positives.

### 7. ROC Curve Comparison
![ROC Curve Comparison: Tier 1 vs Tier 2 Models](assets/05_roc_comparison.png)
* ROC curves comparing Tier 1 and Tier 2 `LinearSVC` and Kernel `SVC` models. All four achieve **`AUC = 1.00`** on the PhiUSIIL held-out test split, confirming strong separability between classes.

### 8. Exported Metrics Report
* [`assets/exported_models_report.csv`](assets/exported_models_report.csv) — Machine-readable summary CSV containing the exact benchmark scores and metadata for the exported Tier 1 and Tier 2 models.

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the interactive peach-cherry web dashboard |
| `GET` | `/health` | Returns API health status and loaded model filenames |
| `POST` | `/predict/url` | **Tier 1** fast lexical URL-only scan on the origin |
| `POST` | `/predict/dom` | **Tier 2** live DOM scan (expects `dom_features` from Chrome extension or `html`) |

### Example Request (`POST /predict/url`)
```json
{
  "url": "http://secure-billing-update.com/account?id=4921&verify=true"
}
```

### Example Response
```json
{
  "url": "http://secure-billing-update.com/account?id=4921&verify=true",
  "tier": "tier1_url_only",
  "phishing_probability": 1.0,
  "legitimate_probability": 0.0,
  "action": "BLOCK",
  "latency_ms": 2.41,
  "features": { ... }
}
```

---

## Local Setup

### Prerequisites
* Python **3.11** or **3.12** *(avoid Python 3.14 for wheel compatibility on Render/Linux)*
* Git

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/techiiedev/phishing-shield-ai.git
cd phishing-shield-ai

# 2. Create and activate a virtual environment
python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the FastAPI server
uvicorn src.main:app --reload
```

Open **`http://127.0.0.1:8000`** in your browser to use the dashboard.

---

## Chrome Extension Setup

1. To connect the extension to the **live Render API** instead of `localhost`, ensure `API_BASE` in `extension/background.js` and `extension/popup.js` points to:
   ```javascript
   const API_BASE = "https://phishing-shield-ai-sxvh.onrender.com";
   ```
   *(And keep `https://phishing-shield-ai-sxvh.onrender.com/*` in `host_permissions` inside `extension/manifest.json`.)*
2. Open Chrome and navigate to `chrome://extensions/`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the `extension/` folder from this repository.
5. Visit any `http://` or `https://` website:
   * The toolbar badge updates immediately via **Tier 1** (`OK` green / `?` amber / `!` red).
   * Once loaded, `content.js` runs **Tier 2** on the live rendered DOM and displays a status banner (**green Verified Safe** auto-dismissing after `4.5s`, **amber Caution**, or **cherry-red High Risk Warning**).
   * *(Note: Chrome blocks content scripts on unreachable error pages like `DNS_PROBE_FINISHED_NXDOMAIN`, where only the toolbar badge and popup will appear.)*

---

## Advantages & Current Drawbacks

### Advantages
* **Fast & lightweight:** Tier 1 runs in milliseconds without fetching external webpages.
* **Privacy-friendly:** Only a compact `~500-byte` JSON of DOM signals leaves the browser in Tier 2—not full page HTML or personal form values.
* **Leakage-free training:** Explicitly drops `URLSimilarityIndex` so the model learns real lexical and structural signals.
* **Full-stack delivery:** Combines reproducible notebook experiments, a FastAPI backend, a responsive dashboard (with day/night mode), and a Manifest V3 browser extension.

### Current Drawbacks
* **PhiUSIIL dataset bias on deep paths:** Legitimate URLs in the dataset are overwhelmingly bare homepages (detailed in the disclaimer below).
* **No real-time threat-intelligence feeds yet:** Does not cross-check Google Safe Browsing, VirusTotal, WHOIS domain age, or SSL certificate chains.
* **Cold start on free hosting:** Render's free tier sleeps after ~15 minutes of inactivity.

---

## Disclaimer & Known Dataset Bias

> **Educational & Portfolio Disclaimer:** Phishing Shield AI is built for **research, educational, and portfolio demonstration purposes**. It is **not** a replacement for enterprise web gateways, antivirus software, or browser built-in Safe Browsing protection.

### Important Finding: PhiUSIIL Bare-Homepage / Path Bias
During live testing on real-world URLs, we discovered an important distribution bias inside the **PhiUSIIL (UCI 967)** dataset:
* Almost every **legitimate (`1`)** URL in the dataset is a **bare homepage** (e.g., `https://www.google.com`, `https://github.com`, `https://www.wikipedia.org`).
* Almost every URL containing a **deep path** (`/feed/foryou/`, `/en-in/index.html`), **hyphens** (`-`), or certain country-code TLDs (`.in`) is labeled **phishing (`0`)**.
* As a result, a naive Tier 1 model penalizes harmless deep paths on legitimate domains as `100% phishing`, and Tier 2 trained on precomputed HTML line counts (`LineOfCode`, `LargestLineLength`) can suffer train/serve skew on modern minified SPAs.

### How We Mitigated It
1. **Origin Normalization (Tier 1):** `extract_tier1_features()` scores the normalized **origin (`scheme + domain`)** rather than deep benign paths, eliminating false positives like `linkedin.com/feed/foryou/` and `mcafee.com/en-in/index.html` **without hardcoding any domain allowlist**.
2. **Browser-Side Live DOM Features (Tier 2):** The Chrome extension computes live DOM risk signals directly in JavaScript inside `content.js` and pairs them with additive risk checks (external form submissions, HTTP password fields, suspicious hidden inputs/popups) rather than relying on fragile `requests.get()` fetches or single-line minified HTML.
3. **Web Dashboard Scoping:** The web dashboard runs **Tier 1** exclusively to avoid bot-blocking walls encountered when fetching third-party websites from a backend server; **Tier 2** is reserved for the Chrome extension where the real rendered DOM is available.

---
## Model Selection & Known Real-World Limitations

### Why Calibrated `LinearSVC`?
**Phishing Shield AI** uses a calibrated `LinearSVC` pipeline for both tiers because it is fast (~1 ms inference), lightweight in memory (ideal for free-tier deployment on Render), and handles high-dimensional lexical signals cleanly.

### Known Challenges (Train/Serve Skew on the Live Web)
While both models perform well on offline PhiUSIIL benchmarks, testing the **Manifest V3 Chrome Extension** on live 2026 websites surfaced two classic ML deployment challenges:

* **Tier 2 Linear Margin Saturation:** Modern single-page apps (SPAs) and minified production sites produce DOM metrics (`LargestLineLength`, `LineOfCode`, `NoOfJS`) far larger than those in the PhiUSIIL training set. Because a linear model multiplies raw feature values by learned weights, out-of-distribution counts push the margin far from the boundary—causing the calibrated probability to saturate at **`100.0%`** or **`0.0%`** on some legitimate pages.
* **Bare-Homepage & OAuth Bias:** Legitimate URLs in PhiUSIIL are heavily skewed toward clean homepages rather than deep app routes (e.g., `github.com/user/repo`), search queries, or `.gov.in` OAuth redirect URLs.

### How We Mitigate This (No Hardcoded Allowlists)
1. **Origin Normalization:** Both Tier 1 and Tier 2 normalize lexical feature extraction to the URL origin (`scheme://netloc`) so long query strings and OAuth tokens don't skew predictions.
2. **Weighted Fusion (`0.7 × T1 + 0.3 × T2`):** Because Tier 1 is far more stable on real-world URLs, the backend weights the final score as:
   ```text
   final_phishing_probability = (0.7 * tier1_probability) + (0.3 * tier2_probability)
---
## Future Improvements & Roadmap

* **Retrain on a diverse, path-balanced dataset:** Combine PhiUSIIL with deep legitimate URLs (e.g., Common Crawl / Tranco top domains with real subpaths) and fresh phishing feeds (PhishTank, OpenPhish, URLhaus) to eliminate bare-homepage bias.
* **Domain age & TLS enrichment:** Integrate asynchronous WHOIS domain-age lookups and SSL/TLS certificate issuer/validity checks.
* **Explainability (SHAP / LIME):** Show per-URL feature attribution charts directly inside the web dashboard and extension popup explaining *why* a URL was flagged.
* **Model monitoring & drift detection:** Log anonymized prediction distributions and feedback reports to track precision/recall over time.
* **Containerization & zero-sleep hosting:** Add a `Dockerfile` for one-click deployment on Hugging Face Spaces or cloud container platforms.
* **Chrome Web Store publication:** Package and publish the extension with an official store listing.

---

## Dataset Credit & Citation

This project uses the **PhiUSIIL Phishing URL (Website) Dataset** hosted by the UCI Machine Learning Repository:

* **Dataset Link:** [https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
* **Citation:**
  > Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)* [Dataset]. UCI Machine Learning Repository. [https://doi.org/10.1016/j.cose.2023.103545](https://doi.org/10.1016/j.cose.2023.103545).

---

## Author

**Devesh (`techiiedev`)**
* **LinkedIn:** [https://www.linkedin.com/in/techiedev/](https://www.linkedin.com/in/techiedev/)
* **GitHub:** [https://github.com/techiiedev/phishing-shield-ai](https://github.com/techiiedev/phishing-shield-ai)
* **Live App:** [https://phishing-shield-ai-sxvh.onrender.com](https://phishing-shield-ai-sxvh.onrender.com)

---

*If you found this project helpful, feel free to star the repository or connect on LinkedIn!*
