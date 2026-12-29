import ipaddress
import socket
import unicodedata
from difflib import SequenceMatcher
from urllib.parse import urljoin, urlparse

import requests

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "lnkd.in",
}

PROTECTED_BRANDS = {
    "google": {"google.com", "google.co.in"},
    "github": {"github.com"},
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com"},
    "amazon": {"amazon.com", "amazon.in"},
    "apple": {"apple.com", "icloud.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "digilocker": {"digilocker.gov.in", "meripehchaan.gov.in"},
    "sbi": {"onlinesbi.sbi", "sbi.co.in"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
}

CONFUSABLES = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "5": "s",
    "@": "a",
    "а": "a",  # Cyrillic
    "е": "e",  # Cyrillic
    "о": "o",  # Cyrillic
    "р": "p",  # Cyrillic
    "с": "c",  # Cyrillic
    "х": "x",  # Cyrillic
    "і": "i",  # Cyrillic
})


def _normalize_url(url: str) -> str:
    u = url.strip()
    if not u.startswith(("http://", "https://")):
        return "https://" + u
    return u


def is_safe_public_host(hostname: str) -> bool:
    """Prevents SSRF by blocking private, loopback, and reserved IP ranges."""
    try:
        infos = socket.getaddrinfo(hostname, None)
        if not infos:
            return False
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if not ip.is_global:
                return False
        return True
    except (socket.gaierror, ValueError):
        return False


def is_shortener(url: str) -> bool:
    """Returns True if the URL's host matches a known URL shortener."""
    parsed = urlparse(_normalize_url(url))
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host in SHORTENER_DOMAINS


def unroll_url(url: str, max_hops: int = 5, timeout: float = 2.0) -> tuple[str, int]:
    """
    Safely follows HTTP 3xx redirects without downloading the full page body.
    Returns (final_url, redirect_count).
    """
    current = _normalize_url(url)
    redirects = 0
    seen = {current}

    for _ in range(max_hops):
        parsed = urlparse(current)
        host = (parsed.hostname or "").lower()
        if not host or not is_safe_public_host(host):
            break

        try:
            resp = requests.head(
                current,
                allow_redirects=False,
                timeout=timeout,
                headers={"User-Agent": "PhishingShield-Unroller/1.0"},
            )
            # Some servers block HEAD; fall back to a zero-body GET stream
            if resp.status_code in (403, 405):
                resp = requests.get(
                    current,
                    allow_redirects=False,
                    stream=True,
                    timeout=timeout,
                    headers={"User-Agent": "PhishingShield-Unroller/1.0"},
                )
                resp.close()
        except requests.RequestException:
            break

        if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
            next_url = _normalize_url(urljoin(current, resp.headers["location"]))
            if next_url in seen:
                break
            seen.add(next_url)
            current = next_url
            redirects += 1
        else:
            break

    return current, redirects


def detect_lookalike(host_or_url: str) -> dict | None:
    """
    Checks a URL or hostname for punycode/IDN homoglyphs and typosquatting
    against PROTECTED_BRANDS. Returns a finding dict if suspicious, else None.
    """
    parsed = urlparse(_normalize_url(host_or_url))
    host = (parsed.hostname or host_or_url).lower().strip(".")
    if not host:
        return None

    is_punycode = "xn--" in host

    # Decode punycode to Unicode if present
    try:
        decoded = host.encode("ascii").decode("idna")
    except UnicodeError:
        decoded = host

    parts = decoded.split(".")
    sld = parts[-2] if len(parts) >= 2 else decoded
    base_domain = ".".join(parts[-2:]) if len(parts) >= 2 else decoded

    # Normalize confusable characters to an ASCII skeleton
    skeleton = unicodedata.normalize("NFKD", sld).encode("ascii", "ignore").decode("ascii")
    skeleton = skeleton.translate(CONFUSABLES)

    for brand, valid_domains in PROTECTED_BRANDS.items():
        # Check exact authentic domain (including legitimate subdomains like accounts.google.com)
        if base_domain in valid_domains or any(host.endswith("." + d) for d in valid_domains):
            return None

        ratio = SequenceMatcher(None, skeleton, brand).ratio()
        if (0.80 <= ratio <= 1.0 and skeleton != "") or (brand in skeleton and len(sld) > len(brand)):
            return {
                "lookalike_of": brand,
                "is_punycode": is_punycode,
                "similarity": round(ratio, 3),
                "reason": "homoglyph_or_typosquat",
            }

    return None
