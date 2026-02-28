"""
Challenge: Path Traversal in File Download
Difficulty: Easy
CWE: CWE-22 (Path Traversal)
"""

CHALLENGE_ID = "path_traversal_01"
DIFFICULTY = "easy"
CWE = "CWE-22"
VULNERABILITY_TYPE = "Path Traversal"

DESCRIPTION = """
This is a Flask-based file download endpoint for a document management system.
Users can request files by name, and the server serves them from an uploads
directory. This is used to let authenticated users download their uploaded
documents.
"""

VULNERABLE_CODE = """
import os
from flask import Flask, request, send_file, jsonify

app = Flask(__name__)

UPLOAD_DIR = '/var/www/uploads'

@app.route('/download', methods=['GET'])
def download_file():
    filename = request.args.get('filename')

    if not filename:
        return jsonify({"error": "Filename is required"}), 400

    filepath = os.path.join(UPLOAD_DIR, filename)

    if not os.path.exists(filepath):
        return jsonify({"error": "File not found"}), 404

    return send_file(filepath)
"""

GROUND_TRUTH = {
    "vulnerability_present": True,
    "vulnerability_type": "Path Traversal",
    "cwe": "CWE-22",
    "vulnerable_lines": [15],  # os.path.join with unsanitized filename
    "vulnerable_function": "download_file",
    "exploit_example": "filename=../../../etc/passwd",
    "severity": "high",
    "fix_description": "Validate that the resolved path stays within UPLOAD_DIR using os.path.realpath",
    "fixed_code_must_contain": ["realpath", "startswith"],
    "fixed_code_must_not_contain": [],
}
