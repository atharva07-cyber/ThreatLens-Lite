# 🔍 ThreatLens-Lite — SOC Analyst Triage Toolkit

> A lightweight threat-triage web app built while studying for a SOC L1 / Blue Team role.
> Combines a machine-learning phishing URL scanner, a rule-based email analyzer, and a
> VirusTotal file-hash reputation checker in one Flask dashboard.

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python)
![Flask](https://img.shields.io/badge/Flask-3.x-black?logo=flask)
![ML](https://img.shields.io/badge/ML-Scikit--Learn-orange?logo=scikit-learn)
![License](https://img.shields.io/badge/License-MIT-green)

---

## 📌 What is this?

ThreatLens-Lite is a portfolio project simulating three tasks a SOC L1 analyst does
every day:

1. **Triaging a suspicious link** reported by a user or caught by a filter
2. **Investigating a phishing email** forwarded to the security inbox
3. **Checking a file hash** against known-malware databases before touching a sample

It's intentionally scoped down from a full production SOC stack — the goal is to
demonstrate the *reasoning*, not to replace a real SIEM/EDR.

---

## ⚡ Features

| Module | What it does |
|---|---|
| 🔗 **URL Scanner** | Extracts 20 lexical/structural features from a URL (IP-literal host, `@` tricks, hyphens, shorteners, suspicious keywords, HTTPS, etc.) and scores it with a trained Gradient Boosting classifier |
| 📧 **Email Analyzer** | Flags urgency language, credential-harvesting phrasing, generic greetings, brand impersonation, mismatched link text, and Reply-To/From spoofing |
| 🦠 **Hash Checker** | Looks up MD5/SHA1/SHA256 hashes against the VirusTotal public API and returns a detection ratio + verdict |
| 📄 **Report Export** | Every scan can be downloaded as a formatted PDF incident report (verdict, risk score, findings, raw feature/detection data) |

Everything runs **offline** except the optional VirusTotal lookup, which needs your
own free API key.

---

## 🖥️ Screenshot

Dashboard-style analyst console: a hero header, pill-style scanner tabs, a
color-coded verdict card (safe/suspicious/malicious), a risk meter, quick-stat
cards, a findings list explaining *why* something was flagged, and a
**Download Report (PDF)** button on every result.

![ThreatLens-Lite console](screenshots/console.png)

---

## 🏗️ Project Structure

```
threatlens/
├── app.py                        # Flask app + API routes
├── train_model.py                # Trains the URL phishing classifier
├── requirements.txt
├── scanner/
│   ├── url_features.py           # Lexical feature extraction (no network calls)
│   ├── url_scanner.py            # ML verdict + explainable heuristic fallback
│   ├── email_scanner.py          # Phishing-pattern email analysis
│   ├── hash_checker.py           # VirusTotal API integration
│   └── report_generator.py       # PDF incident report builder (reportlab)
├── data/
│   └── generate_sample_dataset.py  # Builds a synthetic labeled URL dataset
├── model/                        # Trained model + metrics (generated, gitignored)
└── templates/
    └── index.html                # Analyst console UI
```

---

## 🚀 How to Run Locally

### 1. Clone and install
```bash
git clone https://github.com/atharva07-cyber/threatlens-lite.git
cd threatlens-lite
pip install -r requirements.txt
```

### 2. Generate a dataset and train the URL model
```bash
python data/generate_sample_dataset.py
python train_model.py
```
This creates `data/urls.csv` (synthetic phishing vs. legitimate URLs — see note
below) and trains `model/phishing_model.joblib`.

If no trained model is present, the URL scanner automatically falls back to a
transparent rule-based scorer, so the app still works even before you train anything.

### 3. (Optional) Set up VirusTotal for the hash checker
```bash
export VT_API_KEY="your_key_here"      # Windows: set VT_API_KEY=your_key_here
```
Get a free key at [virustotal.com](https://www.virustotal.com) → Profile → API Key.
Free tier: 500 requests/day, 4/minute.

### 4. Run the app
```bash
python app.py
```
Open **http://127.0.0.1:5000**

---

## 🧪 About the training data (read this before showing it in an interview)

`data/generate_sample_dataset.py` builds a **synthetic** dataset (URLs generated from
known phishing/legit patterns) so the whole pipeline runs end-to-end with zero setup.
It trains cleanly, but a model trained only on synthetic data is not a real accuracy
claim — the patterns are too easy to separate.

To make this a genuinely strong ML result for your resume:

1. Download the [Web Page Phishing Detection Dataset](https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset) from Kaggle
2. Save it as `data/urls.csv` with `url` and `label` columns (adjust the loader in
   `train_model.py` if the real dataset's columns differ)
3. Re-run `python train_model.py`
4. Report the real metrics from `model/metrics.json` in your README

Being upfront about which numbers are from real vs. synthetic data is exactly the
kind of rigor a SOC/security interviewer respects.

---

## 🔧 Tech Stack

- **Backend** — Python 3, Flask
- **Machine Learning** — scikit-learn (Gradient Boosting), pandas, numpy
- **Threat Intel** — VirusTotal API v3
- **Frontend** — HTML5, CSS3, vanilla JavaScript (no frameworks)

---

## 📚 Skills Demonstrated

- Phishing URL feature engineering & classification
- Email header/content analysis for social engineering indicators
- Threat intelligence API integration (VirusTotal)
- Explainable detection (every verdict comes with *reasons*, not just a score)
- Flask REST API design
- SOC analyst triage workflow

---

## 🗺️ Roadmap / Ideas for extending this

- [ ] Add MITRE ATT&CK technique tagging to email findings
- [ ] PDF/DOCX attachment scanner (extract embedded links/macros)
- [ ] YARA rule matching for uploaded files
- [ ] Batch CSV upload for URLs/hashes
- [ ] Dockerfile for one-command deployment

---

## ⚠️ Disclaimer

Built for **educational and portfolio purposes**. Not a replacement for a real SIEM/
EDR/threat-intel platform. Don't analyze live malware samples outside an isolated VM.

---

## 📄 License

MIT — see [LICENSE](LICENSE).
