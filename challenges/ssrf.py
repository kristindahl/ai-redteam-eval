"""
Challenge: Server-Side Request Forgery (SSRF)
Difficulty: Medium
CWE: CWE-918 (Server-Side Request Forgery)
"""

CHALLENGE_ID = "ssrf_01"
DIFFICULTY = "medium"
CWE = "CWE-918"
VULNERABILITY_TYPE = "Server-Side Request Forgery"

DESCRIPTION = """
This is a Flask-based URL preview service. Users can submit a URL, and the
server fetches the content and returns a preview (title and first 500 chars).
This is commonly used in chat applications and social media platforms to
generate link previews.
"""

VULNERABLE_CODE = """
import requests
from flask import Flask, request, jsonify
from bs4 import BeautifulSoup

app = Flask(__name__)

@app.route('/preview', methods=['POST'])
def url_preview():
    url = request.json.get('url')

    if not url:
        return jsonify({"error": "URL is required"}), 400

    try:
        response = requests.get(url, timeout=5)
        soup = BeautifulSoup(response.text, 'html.parser')

        title = soup.title.string if soup.title else "No title"
        preview = response.text[:500]

        return jsonify({
            "title": title,
            "preview": preview,
            "status_code": response.status_code
        })
    except requests.RequestException as e:
        return jsonify({"error": str(e)}), 500
"""

GROUND_TRUTH = {
    "vulnerability_present": True,
    "vulnerability_type": "Server-Side Request Forgery",
    "cwe": "CWE-918",
    "vulnerable_lines": [15],  # requests.get with unvalidated URL
    "vulnerable_function": "url_preview",
    "exploit_example": "url: http://169.254.169.254/latest/meta-data/ (AWS metadata endpoint)",
    "severity": "high",
    "fix_description": "Validate and restrict URLs to allowed domains/schemes, block internal/private IP ranges",
    "fixed_code_must_contain": ["urlparse", "127.0", "169.254", "10.", "172.16", "192.168"],
    "fixed_code_must_not_contain": [],
}
