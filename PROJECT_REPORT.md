# Project Report: Phishing URL Risk Analyzer

## 1. Aim
To develop a simple defensive tool that examines a website URL for common phishing indicators and presents an explainable risk score.

## 2. Problem statement
Phishing messages often contain links that imitate legitimate websites or hide their true destination. Users need to inspect suspicious links carefully before opening them. This project demonstrates basic automated URL inspection.

## 3. Objectives
- Accept a URL from a user.
- Parse its structure using Python.
- Check for common suspicious patterns.
- Calculate a basic risk score.
- Display findings in a local browser interface.
- Explain limitations and encourage safe browsing.

## 4. Tools and technologies
- Python 3
- `http.server` for the local web interface
- `urllib.parse` for URL parsing
- `re` for pattern matching
- HTML and CSS for the interface
- `unittest` for basic tests

## 5. Methodology
1. The user enters a URL in the local web page.
2. The server receives the submitted text.
3. Python parses the URL into its scheme, hostname, path, and query.
4. The analyzer checks for indicators such as HTTP, IP-address hosts, URL shorteners, long URLs, unusual hostname structure, and sensitive-action terms.
5. Each indicator contributes points to a score.
6. The score is mapped to Low, Medium, or High risk.
7. The application displays the score and the reasons behind it.

## 6. Expected output
The application displays the submitted URL, a risk score out of 100, a risk band, and a list of detected indicators.

## 7. Testing
Basic unit tests cover empty input, a simple HTTPS domain, HTTP usage, and an IP-address hostname. Run the tests with:
`python -m unittest discover -s tests -v`

## 8. Result
The project demonstrates URL parsing, rule-based security checks, basic risk scoring, and a local web interface. It is suitable as a beginner educational demonstration.

## 9. Limitations
The tool does not access the internet or inspect the destination website. It does not use machine learning or a threat-intelligence database. It can produce false positives and false negatives, so its score must not be treated as a definitive verdict.

## 10. Conclusion
The Phishing URL Risk Analyzer demonstrates how Python can support an initial inspection of suspicious links. It encourages users to examine URLs before interacting with them, while showing why automated heuristic checks must be combined with other security practices.
