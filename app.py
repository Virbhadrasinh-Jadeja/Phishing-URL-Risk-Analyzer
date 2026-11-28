#!/usr/bin/env python3
"""Phishing URL Risk Analyzer - local, rule-based educational security tool.

This tool analyzes URL structure only. It does not visit the URL, contact the
website, or guarantee whether a URL is safe or malicious.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, quote
import html
import re
import socket

SUSPICIOUS_WORDS = {
    "login", "verify", "update", "secure", "account", "password",
    "banking", "wallet", "signin", "confirm", "support"
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
    "cutt.ly", "rebrand.ly", "shorturl.at"
}
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def analyze_url(raw_url: str) -> dict:
    """Return a transparent heuristic score and findings for a URL."""
    raw_url = raw_url.strip()
    findings = []
    score = 0

    if not raw_url:
        return {"url": raw_url, "score": 0, "level": "Unknown",
                "findings": ["Enter a URL to analyze."]}

    candidate = raw_url if "://" in raw_url else "http://" + raw_url
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    full_lower = candidate.lower()

    if parsed.scheme not in ("http", "https"):
        findings.append("Unexpected URL scheme.")
        score += 20

    if parsed.scheme == "http":
        findings.append("Uses HTTP rather than encrypted HTTPS.")
        score += 10

    if "@" in parsed.netloc:
        findings.append("Contains '@' in the network location, which can disguise the actual host.")
        score += 25

    if host and IPV4_RE.match(host):
        findings.append("Uses an IP address instead of a recognizable domain name.")
        score += 20

    if host in SHORTENERS:
        findings.append("Uses a known URL-shortening domain, which hides the destination.")
        score += 20

    if len(raw_url) > 75:
        findings.append("Unusually long URL.")
        score += 10

    if raw_url.count("-") >= 3:
        findings.append("Many hyphens appear in the URL.")
        score += 10

    if host and host.count(".") >= 3:
        findings.append("Many subdomains appear in the hostname.")
        score += 10

    if parsed.query:
        findings.append("Contains a query string; inspect any redirect or tracking parameters carefully.")
        score += 5

    matched_words = sorted(word for word in SUSPICIOUS_WORDS if word in full_lower)
    if matched_words:
        findings.append("Contains sensitive-action terms: " + ", ".join(matched_words) + ".")
        score += min(20, 5 * len(matched_words))

    if not host or "." not in host:
        findings.append("Hostname is missing or does not look like a fully qualified domain.")
        score += 20

    score = min(score, 100)
    if score >= 50:
        level = "High"
    elif score >= 25:
        level = "Medium"
    else:
        level = "Low"

    if not findings:
        findings.append("No obvious indicators were found by these basic checks.")

    return {
        "url": raw_url,
        "score": score,
        "level": level,
        "findings": findings,
    }


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Phishing URL Risk Analyzer</title>
<style>
:root{font-family:Arial,sans-serif;color:#eaf1ff;background:#0b1220}
body{margin:0;padding:32px 16px}
main{max-width:820px;margin:auto}
header,.panel{background:#121e32;border:1px solid #263954;border-radius:16px;padding:24px;margin-bottom:18px}
h1{margin:0 0 8px;font-size:28px}
.sub{color:#b5c4dc;line-height:1.5}
label{display:block;margin:20px 0 8px;font-weight:bold}
input{box-sizing:border-box;width:100%;padding:14px;border-radius:9px;border:1px solid #486080;background:#08111f;color:white;font-size:16px}
button{margin-top:14px;padding:13px 20px;border:0;border-radius:9px;background:#2878e5;color:white;font-weight:bold;font-size:16px;cursor:pointer}
.score{font-size:34px;font-weight:bold}
.low{color:#52d69a}.medium{color:#ffca61}.high{color:#ff7777}
li{margin:9px 0;line-height:1.45}
.note{font-size:13px;color:#a9b9d1;line-height:1.5}
footer{color:#9eafc8;font-size:12px;text-align:center}
</style>
</head>
<body><main>
<header>
<h1>Phishing URL Risk Analyzer</h1>
<p class="sub">A local, rule-based educational tool that checks URL patterns for common phishing indicators.</p>
<form method="post" action="/analyze">
<label for="url">Website URL</label>
<input id="url" name="url" placeholder="https://example.com/login" required>
<button type="submit">Analyze URL</button>
</form>
</header>
{result}
<section class="panel">
<strong>Important limitation</strong>
<p class="note">This tool examines URL text only. It does not open the website, check domain reputation, inspect page content, or prove that a site is safe. A low score does not guarantee safety. Do not enter passwords or personal information on an unfamiliar website.</p>
</section>
<footer>Cybersecurity learning project | Runs locally on your computer</footer>
</main></body></html>"""


def result_html(result):
    if result is None:
        return ""
    level_class = result["level"].lower()
    items = "".join("<li>" + html.escape(x) + "</li>" for x in result["findings"])
    return f"""<section class="panel">
<h2>Analysis result</h2>
<p><strong>URL:</strong> {html.escape(result['url'])}</p>
<p class="score {level_class}">{result['level']} Risk — {result['score']}/100</p>
<h3>Findings</h3><ul>{items}</ul>
</section>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGE.replace("{result}", "")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"))
        raw_url = form.get("url", [""])[0][:2048]
        result = analyze_url(raw_url)
        body = PAGE.replace("{result}", result_html(result))
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args))


if __name__ == "__main__":
    host, port = "127.0.0.1", 8000
    print(f"Starting Phishing URL Risk Analyzer at http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    HTTPServer((host, port), Handler).serve_forever()
