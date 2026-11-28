# Phishing URL Risk Analyzer

## Project overview
A small defensive cybersecurity project that analyzes the text structure of a URL and flags common phishing indicators. It provides a local browser interface and a transparent risk score.

## Features
- Local web interface (no external packages required)
- Detects HTTP (non-HTTPS), IP-address hosts, URL shorteners, unusually long URLs, many hyphens, many subdomains, `@` in the network location, query strings, and sensitive-action words
- Shows a risk level (Low / Medium / High) and explains each finding
- Includes basic unit tests

## Requirements
- Python 3.9 or newer
- No third-party Python packages

## Run
1. Extract the ZIP file.
2. Open a terminal in the project folder.
3. Run: `python app.py`
4. Open `http://127.0.0.1:8000` in your browser.
5. Enter a URL such as `https://example.com/login` and click **Analyze URL**.
6. Stop the server with `Ctrl+C`.

## Run tests
Run: `python -m unittest discover -s tests -v`

## Scoring method
The program adds points for each indicator and caps the score at 100:
- HTTP instead of HTTPS: +10
- `@` in network location: +25
- IP address host: +20
- Known URL shortener: +20
- URL longer than 75 characters: +10
- Three or more hyphens: +10
- Three or more dots in hostname: +10
- Query string: +5
- Sensitive-action terms: +5 each, maximum +20
- Missing or malformed-looking hostname: +20

Risk bands:
- Low: 0–24
- Medium: 25–49
- High: 50–100

## Responsible-use note and limitations
This is an educational heuristic, not a production anti-phishing product and not an AI/ML model. It does not visit URLs, query threat-intelligence services, verify certificates, inspect website content, or determine whether a domain is malicious. A low score does not mean a URL is safe. Attackers can evade simple rules, and legitimate URLs can trigger warnings. Never enter credentials on an unfamiliar site.

## Suggested future improvements
- Integrate a reputable threat-intelligence API (with an API key and privacy review)
- Add domain age and certificate checks
- Use a labeled dataset to train and evaluate an ML classifier
- Add more test cases and a downloadable report
