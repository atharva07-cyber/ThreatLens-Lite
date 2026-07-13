"""
email_scanner.py
-----------------
Analyzes raw email text (paste headers + body) for phishing indicators:
urgency language, brand impersonation, mismatched/suspicious links,
and generic-greeting / credential-harvesting phrasing.

Pure text analysis — no external calls, works instantly offline.
"""

import re

URGENCY_PHRASES = [
    "act now", "immediately", "urgent action", "verify your account",
    "your account will be suspended", "within 24 hours", "final notice",
    "immediate attention", "failure to respond", "account has been locked",
    "unusual activity", "confirm your identity", "click here immediately",
]

CREDENTIAL_HARVEST_PHRASES = [
    "enter your password", "confirm your password", "update your billing",
    "verify your payment", "re-enter your credentials", "login to secure",
    "provide your ssn", "provide your card number", "confirm your pin",
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear valued customer", "dear account holder",
    "dear sir/madam", "hello customer",
]

IMPERSONATED_BRANDS = [
    "paypal", "amazon", "netflix", "apple", "microsoft", "chase bank",
    "bank of america", "wells fargo", "instagram", "facebook", "office 365",
    "dropbox", "google", "linkedin",
]

URL_PATTERN = re.compile(r"https?://[^\s)>\]]+", re.IGNORECASE)
DISPLAY_LINK_PATTERN = re.compile(
    r"<a[^>]*href=[\"']([^\"']+)[\"'][^>]*>([^<]+)</a>", re.IGNORECASE
)


def _find_urls(text: str):
    return URL_PATTERN.findall(text)


def _find_mismatched_links(text: str):
    """Detects <a href="X">Y</a> where Y looks like a different domain than X."""
    mismatches = []
    for href, display in DISPLAY_LINK_PATTERN.findall(text):
        display_url_match = URL_PATTERN.search(display)
        if display_url_match:
            display_domain = re.sub(r"^https?://", "", display_url_match.group()).split("/")[0]
            href_domain = re.sub(r"^https?://", "", href).split("/")[0]
            if display_domain.lower() != href_domain.lower():
                mismatches.append((display, href))
    return mismatches


def analyze_email(raw_text: str) -> dict:
    text = raw_text.strip()
    lower = text.lower()

    findings = []
    score = 0

    urgency_hits = [p for p in URGENCY_PHRASES if p in lower]
    if urgency_hits:
        score += min(30, 10 * len(urgency_hits))
        findings.append({
            "category": "Urgency Language",
            "detail": f"{len(urgency_hits)} urgency phrase(s) found",
            "examples": urgency_hits[:5],
        })

    cred_hits = [p for p in CREDENTIAL_HARVEST_PHRASES if p in lower]
    if cred_hits:
        score += min(30, 12 * len(cred_hits))
        findings.append({
            "category": "Credential Harvesting Language",
            "detail": f"{len(cred_hits)} credential-related phrase(s) found",
            "examples": cred_hits[:5],
        })

    greeting_hits = [p for p in GENERIC_GREETINGS if p in lower]
    if greeting_hits:
        score += 10
        findings.append({
            "category": "Generic Greeting",
            "detail": "Email does not address recipient by name — common in mass phishing",
            "examples": greeting_hits[:3],
        })

    brand_hits = [b for b in IMPERSONATED_BRANDS if b in lower]
    if brand_hits:
        score += 10
        findings.append({
            "category": "Possible Brand Impersonation",
            "detail": "Email references well-known brand(s); verify sender domain matches",
            "examples": brand_hits[:5],
        })

    urls = _find_urls(text)
    if urls:
        findings.append({
            "category": "Embedded Links",
            "detail": f"{len(urls)} URL(s) found in the message — inspect each separately with the URL Scanner",
            "examples": urls[:10],
        })
        score += min(15, 3 * len(urls))

    mismatches = _find_mismatched_links(text)
    if mismatches:
        score += 25
        findings.append({
            "category": "Mismatched Link Text",
            "detail": "Displayed link text does not match the actual destination URL",
            "examples": [f"shown: {d} -> actual: {h}" for d, h in mismatches[:5]],
        })

    # crude reply-to / sender spoof hint (works if user pasted headers)
    reply_to = re.search(r"reply-to:\s*(.+)", lower)
    from_addr = re.search(r"from:\s*(.+)", lower)
    if reply_to and from_addr:
        reply_domain = reply_to.group(1).split("@")[-1].strip()
        from_domain = from_addr.group(1).split("@")[-1].strip()
        if reply_domain and from_domain and reply_domain[:15] != from_domain[:15]:
            score += 15
            findings.append({
                "category": "Reply-To / From Mismatch",
                "detail": "Reply-To domain differs from From domain — common spoofing tactic",
                "examples": [f"From: {from_addr.group(1).strip()[:60]}",
                             f"Reply-To: {reply_to.group(1).strip()[:60]}"],
            })

    score = max(0, min(100, score))
    if score >= 60:
        verdict = "Likely Phishing"
    elif score >= 30:
        verdict = "Suspicious"
    else:
        verdict = "Likely Legitimate"

    return {
        "verdict": verdict,
        "risk_score": score,
        "findings": findings or [{
            "category": "No strong indicators",
            "detail": "No common phishing patterns detected in the pasted text",
            "examples": [],
        }],
        "url_count": len(urls),
    }
