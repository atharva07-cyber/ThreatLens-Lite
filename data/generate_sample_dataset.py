"""
generate_sample_dataset.py
---------------------------
Creates data/urls.csv — a synthetic but realistic labeled dataset of
phishing vs. legitimate URLs, so you can train a working model
immediately without downloading anything.

For a portfolio-grade model, swap this out later for the real
"Web Page Phishing Detection Dataset" on Kaggle (see README) and rerun
train_model.py — the feature extractor (scanner/url_features.py) is
already compatible with that dataset's structure.
"""

import csv
import random

random.seed(42)

LEGIT_DOMAINS = [
    "github.com", "google.com", "wikipedia.org", "amazon.com",
    "microsoft.com", "stackoverflow.com", "python.org", "mozilla.org",
    "nytimes.com", "bbc.com", "linkedin.com", "reddit.com",
    "cloudflare.com", "apple.com", "spotify.com", "dropbox.com",
    "notion.so", "figma.com", "slack.com", "zoom.us",
]

LEGIT_PATHS = [
    "", "/", "/about", "/docs/intro", "/pricing", "/blog/2026/update",
    "/user/settings", "/search?q=cybersecurity", "/careers",
    "/products/overview",
]

PHISH_BRANDS = [
    "paypal", "amazon", "netflix", "apple", "microsoft", "chase",
    "bankofamerica", "wellsfargo", "instagram", "facebook", "hdfcbank",
    "icicibank", "sbi", "office365", "dropbox",
]

PHISH_TLDS = [".xyz", ".top", ".club", ".info", ".buzz", ".tk", ".online"]

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "confirm",
    "suspend", "unlock", "wallet", "billing", "reset-password",
]


def random_ip():
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def make_legit_url():
    domain = random.choice(LEGIT_DOMAINS)
    path = random.choice(LEGIT_PATHS)
    return f"https://{domain}{path}"


def make_phishing_url():
    brand = random.choice(PHISH_BRANDS)
    style = random.choice(["ip", "subdomain", "hyphen_tld", "at_symbol"])

    if style == "ip":
        return f"http://{random_ip()}/{brand}/{random.choice(SUSPICIOUS_WORDS)}"
    if style == "subdomain":
        tld = random.choice(PHISH_TLDS)
        return (
            f"http://{brand}-{random.choice(SUSPICIOUS_WORDS)}"
            f".secure-{random.randint(100,999)}{tld}/login.php"
        )
    if style == "hyphen_tld":
        tld = random.choice(PHISH_TLDS)
        return f"http://{brand}-account-verification{tld}/{random.choice(SUSPICIOUS_WORDS)}"
    # at_symbol trick
    return f"http://{brand}.com@malicious-{random.randint(10,99)}.ru/{random.choice(SUSPICIOUS_WORDS)}"


def generate(n_per_class=600):
    rows = []
    for _ in range(n_per_class):
        rows.append((make_legit_url(), 0))
    for _ in range(n_per_class):
        rows.append((make_phishing_url(), 1))
    random.shuffle(rows)
    return rows


if __name__ == "__main__":
    rows = generate()
    with open("data/urls.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])  # label: 1 = phishing, 0 = legit
        writer.writerows(rows)
    print(f"Wrote {len(rows)} rows to data/urls.csv")
