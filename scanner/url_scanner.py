"""
url_scanner.py
---------------
Scans a URL and returns a verdict.

- If model/phishing_model.joblib exists (run train_model.py first),
  uses the trained Gradient Boosting classifier.
- Otherwise falls back to a transparent rule-based score, so the app
  still works out of the box before you've trained anything.
"""

import os

import joblib

from scanner.url_features import extract_features, feature_names

MODEL_PATH = "model/phishing_model.joblib"

_model = None
_model_loaded = False


def _get_model():
    global _model, _model_loaded
    if not _model_loaded:
        if os.path.exists(MODEL_PATH):
            _model = joblib.load(MODEL_PATH)
        _model_loaded = True
    return _model


# Weights for the heuristic fallback — used only when no trained model
# is available yet. Each triggered signal adds to a 0-100 risk score.
HEURISTIC_WEIGHTS = {
    "has_ip_address": 25,
    "count_at": 20,
    "is_shortener": 15,
    "has_suspicious_word": 15,
    "has_https": -10,  # presence of https lowers risk
    "count_hyphens": 3,   # per hyphen, capped
    "subdomain_count": 5,  # per extra subdomain, capped
}


def _heuristic_score(feats: dict):
    score = 10  # baseline
    reasons = []

    if feats["has_ip_address"]:
        score += HEURISTIC_WEIGHTS["has_ip_address"]
        reasons.append("Hostname is a raw IP address")
    if feats["count_at"] > 0:
        score += HEURISTIC_WEIGHTS["count_at"]
        reasons.append("Contains '@' symbol (common redirect trick)")
    if feats["is_shortener"]:
        score += HEURISTIC_WEIGHTS["is_shortener"]
        reasons.append("Uses a known URL shortener domain")
    if feats["has_suspicious_word"]:
        score += HEURISTIC_WEIGHTS["has_suspicious_word"]
        reasons.append("Contains phishing-associated keyword")
    if not feats["has_https"]:
        reasons.append("Not served over HTTPS")
    else:
        score += HEURISTIC_WEIGHTS["has_https"]

    hyphens = min(feats["count_hyphens"], 5)
    if hyphens:
        score += hyphens * HEURISTIC_WEIGHTS["count_hyphens"]
        if feats["count_hyphens"] >= 3:
            reasons.append("Unusually many hyphens in domain/path")

    subs = min(feats["subdomain_count"], 4)
    if subs:
        score += subs * HEURISTIC_WEIGHTS["subdomain_count"]
        if feats["subdomain_count"] >= 2:
            reasons.append("Multiple nested subdomains")

    if feats["url_length"] > 75:
        score += 10
        reasons.append("Unusually long URL")

    score = max(0, min(100, score))
    return score, reasons


def scan_url(url: str) -> dict:
    feats = extract_features(url)
    model = _get_model()

    if model is not None:
        vector = [[feats[name] for name in feature_names]]
        proba = model.predict_proba(vector)[0][1]  # P(phishing)
        risk_score = round(float(proba) * 100, 1)
        engine = "ml_model"
        reasons = _explain_top_features(feats)
    else:
        risk_score, reasons = _heuristic_score(feats)
        engine = "heuristic_fallback"

    if risk_score >= 70:
        verdict = "Malicious"
    elif risk_score >= 35:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    return {
        "url": url,
        "verdict": verdict,
        "risk_score": risk_score,
        "engine": engine,
        "reasons": reasons or ["No strong phishing indicators detected"],
        "features": feats,
    }


def _explain_top_features(feats: dict):
    """Human-readable flags to accompany an ML verdict."""
    reasons = []
    if feats["has_ip_address"]:
        reasons.append("Hostname is a raw IP address")
    if feats["count_at"] > 0:
        reasons.append("Contains '@' symbol (common redirect trick)")
    if feats["is_shortener"]:
        reasons.append("Uses a known URL shortener domain")
    if feats["has_suspicious_word"]:
        reasons.append("Contains phishing-associated keyword")
    if not feats["has_https"]:
        reasons.append("Not served over HTTPS")
    if feats["count_hyphens"] >= 3:
        reasons.append("Unusually many hyphens in domain/path")
    if feats["subdomain_count"] >= 2:
        reasons.append("Multiple nested subdomains")
    if feats["url_length"] > 75:
        reasons.append("Unusually long URL")
    return reasons
