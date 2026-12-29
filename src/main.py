import ipaddress
import re
import time
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import joblib
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.extractor import extract_tier1_features, extract_tier2_features
from src.guardrails import detect_lookalike, is_shortener, unroll_url

BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_DIR = BASE_DIR / "models"
STATIC_DIR = BASE_DIR / "static"

tier1_model = joblib.load(MODEL_DIR / "tier1_url_calibrated.joblib")
tier2_model = joblib.load(MODEL_DIR / "tier2_dom_calibrated.joblib")


def _class_indices(model) -> tuple[int, int]:
    classes = list(model.classes_)
    if 0 not in classes:
        raise RuntimeError(f"Expected phishing class 0 in model.classes_, got {classes}")
    phish_idx = classes.index(0)
    legit_idx = classes.index(1) if 1 in classes else 1 - phish_idx
    return phish_idx, legit_idx


T1_PHISH_IDX, T1_LEGIT_IDX = _class_indices(tier1_model)
T2_PHISH_IDX, T2_LEGIT_IDX = _class_indices(tier2_model)

app = FastAPI(title="Phishing Shield AI API", version="2.3.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


class URLRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="URL to inspect")


class DOMRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="Page URL")
    html: Optional[str] = Field(default=None, description="Optional raw HTML fallback")
    dom_features: Optional[dict] = Field(
        default=None, description="Pre-extracted live DOM signals from extension/content.js"
    )
    redirects: int = Field(default=0, ge=0, description="Number of redirects observed")


def is_valid_url(raw: str) -> bool:
    """Checks that the input is a real URL (domain with TLD or IPv4/IPv6), not plain text."""
    s = raw.strip()
    if not s or any(ch.isspace() for ch in s):
        return False

    if "://" in s and not re.match(r"^https?://", s, flags=re.IGNORECASE):
        return False

    candidate = s if re.match(r"^https?://", s, flags=re.IGNORECASE) else "https://" + s
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return False

    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass

    if "." not in host or host.startswith(".") or host.endswith(".") or ".." in host:
        return False

    labels = host.split(".")
    tld = labels[-1]
    if not re.match(r"^[a-z]{2,24}$", tld):
        return False

    return all(re.match(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", lbl) for lbl in labels)


def risk_policy(prob: float) -> str:
    if prob > 0.90:
        return "BLOCK"
    if prob >= 0.50:
        return "WARN"
    return "ALLOW"


def _format_features(features_df) -> dict:
    raw_feats = features_df.iloc[0].to_dict()
    return {
        k: (round(v, 4) if isinstance(v, float) else int(v))
        for k, v in raw_feats.items()
    }


@app.get("/")
def serve_dashboard():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health():
    return {
        "status": "ok",
        "version": "2.3.0",
        "tier1_model": "tier1_url_calibrated.joblib",
        "tier2_model": "tier2_dom_calibrated.joblib",
        "guardrails": ["redirect_unroller", "lookalike_detector"],
    }


@app.post("/predict/url")
def predict_url(payload: URLRequest):
    raw_url = payload.url.strip()
    if not is_valid_url(raw_url):
        raise HTTPException(
            status_code=400,
            detail="Invalid input: please enter a valid URL (e.g., https://example.com or http://192.168.1.1/login).",
        )

    t0 = time.perf_counter()

    # 1. Guardrail: Unroll URL shorteners safely before feature extraction
    final_url = raw_url
    redirects = 0
    was_shortened = is_shortener(raw_url)
    if was_shortened:
        final_url, redirects = unroll_url(raw_url)

    # 2. Tier 1: URL-only model on final destination
    features_df = extract_tier1_features(final_url)
    probs = tier1_model.predict_proba(features_df)[0]
    phish_prob = float(probs[T1_PHISH_IDX])

    # 3. Guardrail: Lookalike / Punycode / Typosquatting check
    lookalike = detect_lookalike(final_url)
    if lookalike:
        phish_prob = max(phish_prob, 0.85)
    elif redirects >= 3:
        phish_prob = max(phish_prob, 0.55)

    legit_prob = max(1.0 - phish_prob, 0.0)
    latency_ms = (time.perf_counter() - t0) * 1000

    return {
        "url": raw_url,
        "final_url": final_url,
        "redirects": redirects,
        "tier": "tier1_url_only",
        "phishing_probability": round(phish_prob, 4),
        "legitimate_probability": round(legit_prob, 4),
        "action": risk_policy(phish_prob),
        "guardrails": {
            "was_shortened": was_shortened,
            "lookalike": lookalike,
        },
        "latency_ms": round(latency_ms, 2),
        "features": _format_features(features_df),
    }


@app.post("/predict/dom")
def predict_dom(payload: DOMRequest):
    raw_url = payload.url.strip()
    if not is_valid_url(raw_url):
        raise HTTPException(
            status_code=400,
            detail="Invalid input: please enter a valid URL (e.g., https://example.com).",
        )
    if not payload.dom_features and (not payload.html or len(payload.html.strip()) < 20):
        raise HTTPException(
            status_code=400,
            detail="Tier 2 requires either dom_features or live rendered HTML from the Chrome extension.",
        )

    t0 = time.perf_counter()

    # 1. Normalize to origin so long query strings/OAuth tokens don't skew lexical features
    parsed = urlparse(raw_url if raw_url.startswith(("http://", "https://")) else "https://" + raw_url)
    origin_url = f"{parsed.scheme}://{parsed.netloc}"

    # 2. Tier 1: URL-only model (origin-normalized)
    t1_df = extract_tier1_features(origin_url)
    t1_probs = tier1_model.predict_proba(t1_df)[0]
    t1_phish = float(t1_probs[T1_PHISH_IDX])

    # 3. Tier 2: Full URL (origin-normalized) + live DOM model
    if payload.dom_features:
        t2_df = extract_tier2_features(origin_url, html="", redirects=payload.redirects)
        for k, v in payload.dom_features.items():
            if k in t2_df.columns:
                t2_df.at[0, k] = v

        # Recompute derived Tier 2 scores from live dom_features
        has_pwd = int(t2_df.at[0, "HasPasswordField"])
        bank = int(t2_df.at[0, "Bank"])
        pay = int(t2_df.at[0, "Pay"])
        crypto = int(t2_df.at[0, "Crypto"])
        ext_form = int(t2_df.at[0, "HasExternalFormSubmit"])
        t2_df.at[0, "CredentialTrapScore"] = has_pwd * (bank + pay + crypto + ext_form)

        self_ref = float(t2_df.at[0, "NoOfSelfRef"])
        ext_ref = float(t2_df.at[0, "NoOfExternalRef"])
        empty_ref = float(t2_df.at[0, "NoOfEmptyRef"])
        t2_df.at[0, "ExternalRefRatio"] = ext_ref / (self_ref + ext_ref + empty_ref + 1e-5)

        combined_feats = _format_features(t2_df)
    else:
        t2_df = extract_tier2_features(origin_url, html=payload.html, redirects=payload.redirects)
        combined_feats = _format_features(t2_df)

    t2_probs = tier2_model.predict_proba(t2_df)[0]
    t2_phish = float(t2_probs[T2_PHISH_IDX])

    # 4. Weighted fusion: Tier 1 leads (70%) + Tier 2 live DOM (30%)
    combined_phish = (0.7 * t1_phish) + (0.3 * t2_phish)

    # 5. Guardrail: Lookalike / Punycode / Typosquatting check
    lookalike = detect_lookalike(origin_url)
    if lookalike:
        combined_phish = max(combined_phish, 0.85)

    legit_prob = max(1.0 - combined_phish, 0.0)
    latency_ms = (time.perf_counter() - t0) * 1000

    return {
        "url": raw_url,
        "tier": "tier2_full_dom",
        "tier1_probability": round(t1_phish, 4),
        "tier2_probability": round(t2_phish, 4),
        "phishing_probability": round(combined_phish, 4),
        "legitimate_probability": round(legit_prob, 4),
        "action": risk_policy(combined_phish),
        "guardrails": {
            "lookalike": lookalike,
        },
        "latency_ms": round(latency_ms, 2),
        "features": combined_feats,
    }