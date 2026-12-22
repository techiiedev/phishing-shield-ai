import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd
import requests
from bs4 import BeautifulSoup

MODEL_DIR = Path(__file__).resolve().parent.parent / "models"

with open(MODEL_DIR / "feature_schema.json", "r", encoding="utf-8") as f:
    SCHEMA = json.load(f)

with open(MODEL_DIR / "tld_probs.json", "r", encoding="utf-8") as f:
    TLD_PROBS = json.load(f)

with open(MODEL_DIR / "char_probs.json", "r", encoding="utf-8") as f:
    CHAR_PROBS = json.load(f)


def _extract_lexical_row(url: str) -> tuple[dict, str, str, str]:
    """Exact match to extract_lexical_row() in Phishing_Shield_Complete_Pipeline.ipynb."""
    u = url.strip()
    if not u.startswith(("http://", "https://")):
        u = "https://" + u

    parsed = urlparse(u)
    host = (parsed.hostname or "").lower()
    parts = host.split(".")
    tld = parts[-1] if len(parts) > 1 else ""
    subdomains = max(len(parts) - 2, 0)

    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0

    url_len = max(len(u), 1)
    letters = sum(c.isalpha() for c in u)
    digits = sum(c.isdigit() for c in u)
    obf = len(re.findall(r"%[0-9a-fA-F]{2}", u))
    specials = url_len - letters - digits
    eq, qm, amp = u.count("="), u.count("?"), u.count("&")
    other_sp = max(specials - (eq + qm + amp), 0)

    probs = [CHAR_PROBS.get(ch, 0.0005) for ch in u.lower()]
    url_char_prob = sum(probs) / len(probs)

    base = host[4:] if host.startswith("www.") else host
    if tld and base.endswith("." + tld):
        base = base[: -len(tld) - 1]
    if base:
        max_a = max((len(m) for m in re.findall(r"[a-z]+", base)), default=0)
        max_d = max((len(m) for m in re.findall(r"\d+", base)), default=0)
        max_s = max((len(m) for m in re.findall(r"[^a-z0-9]+", base)), default=0)
        ccr = min((max_a + max_d + max_s) / len(base), 1.0)
    else:
        ccr = 1.0

    # Root domain name without subdomain/TLD (used for DOM title/link matching)
    root_name = parts[-2] if len(parts) >= 2 else host

    lexical = {
        "URLLength": len(u),
        "DomainLength": len(host),
        "IsDomainIP": is_ip,
        "CharContinuationRate": ccr,
        "TLDLegitimateProb": float(TLD_PROBS.get(tld, 0.0001)),
        "URLCharProb": url_char_prob,
        "TLDLength": len(tld),
        "NoOfSubDomain": subdomains,
        "HasObfuscation": int(obf > 0),
        "NoOfObfuscatedChar": obf,
        "ObfuscationRatio": obf / url_len,
        "NoOfLettersInURL": letters,
        "LetterRatioInURL": round(letters / url_len, 3),
        "NoOfDegitsInURL": digits,
        "DegitRatioInURL": round(digits / url_len, 3),
        "NoOfEqualsInURL": eq,
        "NoOfQMarkInURL": qm,
        "NoOfAmpersandInURL": amp,
        "NoOfOtherSpecialCharsInURL": other_sp,
        "SpacialCharRatioInURL": round(specials / url_len, 3),
        "IsHTTPS": int(parsed.scheme.lower() == "https"),
        "DomainToURLRatio": len(host) / (len(u) + 1e-5),
        "QuerySpecialCharCount": qm + eq + amp,
    }
    return lexical, u, host, root_name


# def extract_tier1_features(url: str) -> pd.DataFrame:
#     """Fast pre-click URL-only feature extraction (23 signals)."""
#     lexical, _, _, _ = _extract_lexical_row(url)
#     return pd.DataFrame([lexical])[SCHEMA["tier1_features"]]

def extract_tier1_features(url: str) -> pd.DataFrame:
    """Fast pre-click URL-only feature extraction on the origin (23 signals)."""
    u = url.strip()
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    parsed = urlparse(u)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    lexical, _, _, _ = _extract_lexical_row(origin)
    return pd.DataFrame([lexical])[SCHEMA["tier1_features"]]


def extract_tier2_features(url: str, html: str | None = None, redirects: int = 0) -> pd.DataFrame:
    """
    Full URL + DOM feature extraction (53 signals) for Tier 2 calibrated model.
    If `html` is not passed (e.g., from a standalone URL check), fetches HTML safely via requests.
    """
    features, normalized, _, root_name = _extract_lexical_row(url)

    if html is None:
        html = ""
        try:
            resp = requests.get(
                normalized,
                timeout=5,
                allow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0"},
            )
            html = resp.text
            redirects = len(resp.history)
        except requests.RequestException:
            pass

    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else ""
    text_lower = html.lower()
    lines = html.splitlines()

    title_words = set(re.findall(r"\w+", title.lower()))
    domain_words = set(re.findall(r"\w+", root_name.lower()))
    url_words = set(re.findall(r"\w+", normalized.lower()))
    domain_title_score = (len(domain_words & title_words) / len(domain_words) * 100) if domain_words else 0.0
    url_title_score = (len(url_words & title_words) / len(url_words) * 100) if url_words else 0.0

    self_ref = empty_ref = ext_ref = 0
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href in ("", "#") or href.startswith("javascript:"):
            empty_ref += 1
        elif (root_name and root_name in href) or href.startswith("/"):
            self_ref += 1
        else:
            ext_ref += 1

    has_pwd = int(bool(soup.find("input", {"type": "password"})))
    bank = int("bank" in text_lower)
    pay = int("pay" in text_lower)
    crypto = int("crypto" in text_lower)
    ext_form = int(
        any(
            f.get("action", "").startswith("http") and root_name not in f.get("action", "")
            for f in soup.find_all("form")
        )
    )
    total_refs = self_ref + ext_ref + empty_ref + 1e-5

    features.update({
        "LineOfCode": len(lines),
        "LargestLineLength": max((len(line) for line in lines), default=0),
        "HasTitle": int(bool(title)),
        "DomainTitleMatchScore": domain_title_score,
        "URLTitleMatchScore": url_title_score,
        "HasFavicon": int(bool(soup.find("link", rel=lambda r: r and "icon" in " ".join(r).lower()))),
        "Robots": int("robots" in text_lower),
        "IsResponsive": int(bool(soup.find("meta", attrs={"name": "viewport"}))),
        "NoOfURLRedirect": redirects,
        "NoOfSelfRedirect": 0,
        "HasDescription": int(bool(soup.find("meta", attrs={"name": "description"}))),
        "NoOfPopup": len(re.findall(r"window\.open", html, re.IGNORECASE)),
        "NoOfiFrame": len(soup.find_all("iframe")),
        "HasExternalFormSubmit": ext_form,
        "HasSocialNet": int(any(s in text_lower for s in ["facebook.com", "twitter.com", "x.com", "linkedin.com", "instagram.com"])),
        "HasSubmitButton": int(bool(soup.find("input", {"type": "submit"}) or soup.find("button", {"type": "submit"}))),
        "HasHiddenFields": int(bool(soup.find("input", {"type": "hidden"}))),
        "HasPasswordField": has_pwd,
        "Bank": bank,
        "Pay": pay,
        "Crypto": crypto,
        "HasCopyrightInfo": int("copyright" in text_lower or "©" in html),
        "NoOfImage": len(soup.find_all("img")),
        "NoOfCSS": len(soup.find_all("link", rel=lambda r: r and "stylesheet" in " ".join(r).lower())),
        "NoOfJS": len(soup.find_all("script")),
        "NoOfSelfRef": self_ref,
        "NoOfEmptyRef": empty_ref,
        "NoOfExternalRef": ext_ref,
        "CredentialTrapScore": has_pwd * (bank + pay + crypto + ext_form),
        "ExternalRefRatio": ext_ref / total_refs,
    })

    return pd.DataFrame([features])[SCHEMA["tier2_features"]]