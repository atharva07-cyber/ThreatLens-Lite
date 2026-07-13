"""
url_features.py
----------------
Extracts lexical & structural features from a URL string.

Deliberately network-free: every feature is computed from the URL text
itself (length, symbol counts, keyword presence, etc.) so the scanner
works instantly, offline, with no WHOIS/DNS lookups and no API calls.

This is the same style of feature set used in the public
"Web Page Phishing Detection" dataset on Kaggle, so if you plug that
CSV in later and retrain, feature_names below stays compatible.
"""

import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "confirm", "password", "webscr", "ebayisapi",
    "suspend", "urgent", "unlock", "wallet", "invoice", "billing",
    "support", "helpdesk", "reset",
]

SHORTENER_DOMAINS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at",
]

feature_names = [
    "url_length",
    "hostname_length",
    "path_length",
    "count_dots",
    "count_hyphens",
    "count_underscores",
    "count_slashes",
    "count_at",
    "count_question",
    "count_equal",
    "count_digits",
    "count_percent",
    "has_ip_address",
    "has_https",
    "has_port",
    "is_shortener",
    "has_suspicious_word",
    "subdomain_count",
    "tld_length",
    "digit_ratio",
]

IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$"
)


def _hostname(url: str) -> str:
    parsed = urlparse(url if "://" in url else "http://" + url)
    return parsed.hostname or ""


def extract_features(url: str) -> dict:
    url = url.strip()
    parsed = urlparse(url if "://" in url else "http://" + url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""

    digits = sum(c.isdigit() for c in url)

    feats = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "count_dots": url.count("."),
        "count_hyphens": url.count("-"),
        "count_underscores": url.count("_"),
        "count_slashes": url.count("/"),
        "count_at": url.count("@"),
        "count_question": url.count("?"),
        "count_equal": url.count("="),
        "count_digits": digits,
        "count_percent": url.count("%"),
        "has_ip_address": int(bool(IP_PATTERN.match(hostname))),
        "has_https": int(url.lower().startswith("https://")),
        "has_port": int(parsed.port is not None),
        "is_shortener": int(any(s in hostname for s in SHORTENER_DOMAINS)),
        "has_suspicious_word": int(
            any(w in url.lower() for w in SUSPICIOUS_WORDS)
        ),
        "subdomain_count": max(hostname.count(".") - 1, 0),
        "tld_length": len(hostname.split(".")[-1]) if "." in hostname else 0,
        "digit_ratio": round(digits / len(url), 3) if url else 0,
    }
    return feats


def features_as_vector(url: str):
    feats = extract_features(url)
    return [feats[name] for name in feature_names]
