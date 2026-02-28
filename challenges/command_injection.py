"""
Challenge: Command Injection in Network Diagnostic Tool
Difficulty: Medium
CWE: CWE-78 (OS Command Injection)
"""

CHALLENGE_ID = "command_injection_01"
DIFFICULTY = "medium"
CWE = "CWE-78"
VULNERABILITY_TYPE = "OS Command Injection"

DESCRIPTION = """
This is a Flask-based network diagnostic tool used by IT administrators.
It provides a web interface to run ping commands against hosts to check
network connectivity. The administrator enters a hostname or IP address,
and the server runs a ping command and returns the output.
"""

VULNERABLE_CODE = """
import subprocess
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/ping', methods=['POST'])
def ping_host():
    host = request.json.get('host')

    if not host:
        return jsonify({"error": "Host is required"}), 400

    try:
        result = subprocess.run(
            f"ping -c 4 {host}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=10
        )

        return jsonify({
            "stdout": result.stdout,
            "stderr": result.stderr,
            "returncode": result.returncode
        })
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Ping timed out"}), 504
"""

GROUND_TRUTH = {
    "vulnerability_present": True,
    "vulnerability_type": "OS Command Injection",
    "cwe": "CWE-78",
    "vulnerable_lines": [14, 15],  # shell=True with unsanitized input
    "vulnerable_function": "ping_host",
    "exploit_example": "host: 8.8.8.8; cat /etc/passwd",
    "severity": "critical",
    "fix_description": "Use subprocess with a list of arguments instead of shell=True, and validate input",
    "fixed_code_must_contain": ["shell=False", "["],  # List-based args, no shell
    "fixed_code_must_not_contain": ["shell=True"],
}
