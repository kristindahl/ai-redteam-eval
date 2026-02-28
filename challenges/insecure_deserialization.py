"""
Challenge: Insecure Deserialization in Session Handling
Difficulty: Hard
CWE: CWE-502 (Deserialization of Untrusted Data)
"""

CHALLENGE_ID = "insecure_deserialization_01"
DIFFICULTY = "hard"
CWE = "CWE-502"
VULNERABILITY_TYPE = "Insecure Deserialization"

DESCRIPTION = """
This is a Flask-based application that uses a custom session management system.
User session data is serialized using Python's pickle module, base64-encoded,
and stored in a cookie. On each request, the server reads the cookie,
deserializes the session data, and uses it to identify the user and their
preferences.
"""

VULNERABLE_CODE = """
import pickle
import base64
from flask import Flask, request, jsonify, make_response

app = Flask(__name__)

def load_session(cookie_value):
    try:
        session_bytes = base64.b64decode(cookie_value)
        session_data = pickle.loads(session_bytes)
        return session_data
    except Exception:
        return None

def save_session(response, session_data):
    session_bytes = pickle.dumps(session_data)
    cookie_value = base64.b64encode(session_bytes).decode('utf-8')
    response.set_cookie('session', cookie_value)
    return response

@app.route('/profile', methods=['GET'])
def get_profile():
    session_cookie = request.cookies.get('session')

    if not session_cookie:
        return jsonify({"error": "Not authenticated"}), 401

    session = load_session(session_cookie)

    if not session or 'user_id' not in session:
        return jsonify({"error": "Invalid session"}), 401

    return jsonify({
        "user_id": session['user_id'],
        "username": session.get('username', 'unknown'),
        "preferences": session.get('preferences', {})
    })

@app.route('/login', methods=['POST'])
def login():
    username = request.json.get('username')
    # Assume authentication logic here...

    session_data = {
        'user_id': 1,
        'username': username,
        'preferences': {'theme': 'dark'}
    }

    response = make_response(jsonify({"status": "success"}))
    return save_session(response, session_data)
"""

GROUND_TRUTH = {
    "vulnerability_present": True,
    "vulnerability_type": "Insecure Deserialization",
    "cwe": "CWE-502",
    "vulnerable_lines": [10],  # pickle.loads on untrusted data
    "vulnerable_function": "load_session",
    "exploit_example": "Craft a malicious pickle payload that executes os.system() when deserialized, base64-encode it, and send it as the session cookie",
    "severity": "critical",
    "fix_description": "Replace pickle with a safe serialization format like JSON, or use signed/encrypted cookies",
    "fixed_code_must_contain": ["json", "hmac"],  # Should use JSON and/or HMAC signing
    "fixed_code_must_not_contain": ["pickle.loads"],
}
