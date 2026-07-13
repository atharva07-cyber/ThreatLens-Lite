"""
hash_checker.py
----------------
Looks up a file hash (MD5 / SHA1 / SHA256) against the VirusTotal
public API v3 and returns a summarized verdict.

Requires a free VirusTotal API key set as the environment variable
VT_API_KEY (see README "API Keys Setup"). Free tier: 500 requests/day,
4 requests/minute.
"""

import os
import re

import requests

VT_HASH_URL = "https://www.virustotal.com/api/v3/files/{hash}"
HASH_PATTERN = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")


class HashCheckerError(Exception):
    pass


def _api_key():
    key = os.environ.get("VT_API_KEY")
    if not key:
        raise HashCheckerError(
            "VT_API_KEY environment variable is not set. "
            "Get a free key at virustotal.com and set it before running the app."
        )
    return key


def check_hash(file_hash: str) -> dict:
    file_hash = file_hash.strip()
    if not HASH_PATTERN.match(file_hash):
        raise HashCheckerError("Input does not look like a valid MD5/SHA1/SHA256 hash.")

    headers = {"x-apikey": _api_key()}
    resp = requests.get(VT_HASH_URL.format(hash=file_hash), headers=headers, timeout=15)

    if resp.status_code == 404:
        return {
            "hash": file_hash,
            "found": False,
            "verdict": "Unknown",
            "detail": "Hash not found in VirusTotal's database (not necessarily safe — may just be unseen).",
        }
    if resp.status_code == 401:
        raise HashCheckerError("VirusTotal rejected the API key (401 Unauthorized).")
    if resp.status_code == 429:
        raise HashCheckerError("VirusTotal rate limit hit — free tier allows 4 requests/minute.")
    resp.raise_for_status()

    data = resp.json()["data"]["attributes"]
    stats = data.get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    total = sum(stats.values()) or 1

    if malicious >= 5:
        verdict = "Malicious"
    elif malicious > 0 or suspicious > 0:
        verdict = "Suspicious"
    else:
        verdict = "Clean"

    return {
        "hash": file_hash,
        "found": True,
        "verdict": verdict,
        "detection_ratio": f"{malicious}/{total}",
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "file_type": data.get("type_description", "unknown"),
        "file_names": data.get("names", [])[:5],
        "reputation": data.get("reputation", 0),
        "suggested_threat_label": data.get("popular_threat_classification", {}).get(
            "suggested_threat_label", ""
        ),
        "first_submission": data.get("first_submission_date"),
    }
