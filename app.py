"""
app.py
------
ThreatLens-Lite: Flask web app tying together the URL phishing scanner,
email analyzer, and VirusTotal hash checker.

Run: python app.py
Then open http://127.0.0.1:5000
"""

from flask import Flask, jsonify, render_template, request, send_file

from scanner.email_scanner import analyze_email
from scanner.hash_checker import HashCheckerError, check_hash
from scanner.report_generator import (
    build_email_report,
    build_hash_report,
    build_url_report,
)
from scanner.url_scanner import scan_url

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan-url", methods=["POST"])
def api_scan_url():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400
    result = scan_url(url)
    return jsonify(result)


@app.route("/api/analyze-email", methods=["POST"])
def api_analyze_email():
    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()
    if not text:
        return jsonify({"error": "No email text provided"}), 400
    result = analyze_email(text)
    return jsonify(result)


@app.route("/api/check-hash", methods=["POST"])
def api_check_hash():
    data = request.get_json(silent=True) or {}
    file_hash = (data.get("hash") or "").strip()
    if not file_hash:
        return jsonify({"error": "No hash provided"}), 400
    try:
        result = check_hash(file_hash)
        return jsonify(result)
    except HashCheckerError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/report/url", methods=["POST"])
def api_report_url():
    result = request.get_json(silent=True) or {}
    pdf = build_url_report(result)
    return send_file(
        pdf, mimetype="application/pdf", as_attachment=True,
        download_name="threatlens_url_report.pdf",
    )


@app.route("/api/report/email", methods=["POST"])
def api_report_email():
    data = request.get_json(silent=True) or {}
    result = data.get("result", {})
    raw_text = data.get("raw_text", "")
    pdf = build_email_report(result, raw_text)
    return send_file(
        pdf, mimetype="application/pdf", as_attachment=True,
        download_name="threatlens_email_report.pdf",
    )


@app.route("/api/report/hash", methods=["POST"])
def api_report_hash():
    result = request.get_json(silent=True) or {}
    pdf = build_hash_report(result)
    return send_file(
        pdf, mimetype="application/pdf", as_attachment=True,
        download_name="threatlens_hash_report.pdf",
    )


if __name__ == "__main__":
    app.run(debug=True)
